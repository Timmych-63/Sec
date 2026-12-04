"""Web UI server: REST API + live SSE events + run control.

Run it from the redblue-lab directory:
    python3 -m orchestrator.web --port 8765
Then open http://127.0.0.1:8765 in a browser.

Endpoints:
  GET  /                    - UI (ui/index.html)
  GET  /ui/<file>           - UI assets
  GET  /api/state           - current run/status/state.json snapshot
  GET  /api/config?profile= - config of one profile (lab | miniapp)
  POST /api/config          - validate + persist settings to the profile file
  POST /api/run             - persist + start the experiment in a thread
  POST /api/stop            - cooperative stop between phases
  GET  /api/logs            - log ring buffer (after=<id>, source=)
  GET  /api/logs/file       - merged log file (text/plain)
  GET  /api/diff            - unified diff of a patch (round, file)
  GET  /api/events          - SSE stream of live events
  GET  /api/ollama/models   - models installed in Ollama (url=)
  POST /api/ollama/pull     - pull a model (e.g. hermes3:8b), progress via SSE
  GET  /api/report/<path>   - reports of the last run (dashboard.html, ...)
"""
import argparse
import json
import os
import queue
import re
import threading
import time
import urllib.request

from flask import Flask, Response, jsonify, request, send_from_directory, stream_with_context

from . import config as cfgmod
from .events import bus, control
from .logs import logger
from .llm import list_models

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UI_DIR = os.path.join(ROOT, "ui")
RUNS_DIR = os.path.join(ROOT, "runs")

app = Flask(__name__, static_folder=None)

RUN = {
    "thread": None,
    "workdir": None,
    "status": "idle",     # idle | running | finished | stopped | error
    "phase": None,
    "round": 0,
    "profile": None,
}
PULL = {"thread": None, "model": None}


# ---------------------------------------------------------------- helpers

def _cfg_for(profile):
    path = cfgmod.config_path(ROOT, profile)
    return cfgmod.load(path), path


def _latest_workdir():
    """Most recent runs/<name>/state.json (after a server restart)."""
    best = None
    if os.path.isdir(RUNS_DIR):
        for name in sorted(os.listdir(RUNS_DIR)):
            p = os.path.join(RUNS_DIR, name)
            if os.path.isfile(os.path.join(p, "state.json")):
                if best is None or os.path.getmtime(os.path.join(p, "state.json")) \
                        > os.path.getmtime(os.path.join(best, "state.json")):
                    best = p
    return best


def _load_state(workdir):
    path = os.path.join(workdir, "state.json")
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None
    return None


def _run_thread(cfg, workdir):
    from .main import run_experiment

    def worker():
        RUN["status"] = "running"
        try:
            state, status = run_experiment(cfg, workdir)
            RUN["status"] = status
            RUN["last_state"] = state
        except Exception as e:
            RUN["status"] = "error"
            logger.log("system", "run crashed: %s: %s" % (type(e).__name__, e))
            bus.publish("run_status", status="error", error="%s: %s" % (type(e).__name__, e))

    RUN["phase"] = None
    RUN["round"] = 0
    t = threading.Thread(target=worker, daemon=True)
    RUN["thread"] = t
    t.start()


def _safe_rel(rel):
    rel = os.path.normpath(str(rel)).lstrip("/\\").replace("\\", "/")
    if rel.startswith("..") or os.path.isabs(rel) or not rel:
        return None
    return rel


# ---------------------------------------------------------------- UI files

@app.route("/")
def index():
    return send_from_directory(UI_DIR, "index.html")


@app.route("/ui/<path:filename>")
def ui_files(filename):
    return send_from_directory(UI_DIR, filename)


# ---------------------------------------------------------------- state/config/run

@app.route("/api/state")
def api_state():
    profile = request.args.get("profile", "lab")
    cfg, cfg_path = _cfg_for(profile)
    workdir = RUN["workdir"] or _latest_workdir()
    state = _load_state(workdir) if workdir else None
    running = bool(RUN["thread"] and RUN["thread"].is_alive())
    return jsonify({
        "running": running,
        "status": "running" if running else RUN["status"],
        "phase": RUN.get("phase"),
        "round": RUN.get("round", 0),
        "workdir": workdir,
        "profiles": cfgmod.PROFILE_LABELS,
        "config": {
            "profile": profile,
            "provider": cfg["provider"],
            "ollama_url": cfg["ollama_url"],
            "models": cfg["models"],
            "rounds": cfg["rounds"],
            "max_findings_per_round": cfg["max_findings_per_round"],
            "max_patches_per_round": cfg["max_patches_per_round"],
            "allow_llm_poc": cfg["allow_llm_poc"],
            "architect_enabled": cfg.get("architect_enabled", True),
        },
        "state": state,
        "reports_dir": os.path.join(workdir, "reports") if workdir else None,
    })


@app.route("/api/config", methods=["POST"])
def api_config_save():
    data = request.get_json(silent=True) or {}
    profile = data.get("profile", "lab")
    if profile not in cfgmod.PROFILE_LABELS:
        return jsonify({"error": "unknown profile"}), 400
    cfg, path = _cfg_for(profile)
    try:
        provider = data.get("provider", cfg["provider"])
        if provider not in ("mock", "ollama"):
            raise ValueError("provider must be mock|ollama")
        rounds = int(data.get("rounds", cfg["rounds"]))
        if not (1 <= rounds <= 20):
            raise ValueError("rounds must be 1..20")
        models = data.get("models") or cfg["models"]
        clean = {
            "provider": provider,
            "ollama_url": str(data.get("ollama_url") or cfg["ollama_url"]).strip(),
            "models": {r: str(models.get(r) or cfg["models"][r]).strip()
                       for r in ("red", "blue", "architect")},
            "rounds": rounds,
            "max_findings_per_round": max(1, min(10, int(data.get("max_findings_per_round",
                                                                   cfg["max_findings_per_round"])))),
            "max_patches_per_round": max(1, min(10, int(data.get("max_patches_per_round",
                                                                 cfg["max_patches_per_round"])))),
            "allow_llm_poc": bool(data.get("allow_llm_poc", cfg["allow_llm_poc"])),
            "architect_enabled": bool(data.get("architect_enabled", True)),
        }
    except (TypeError, ValueError) as e:
        return jsonify({"error": "bad settings: %s" % e}), 400

    # persist: update the profile's YAML values (keep comments where possible)
    try:
        import yaml
        with open(path, encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
    except Exception:
        raw = {}
    raw.update(clean)
    with open(path, "w", encoding="utf-8") as f:
        yaml.safe_dump(raw, f, allow_unicode=True, sort_keys=False)
    logger.log("system", "config saved: profile=%s provider=%s rounds=%s" % (
        profile, clean["provider"], clean["rounds"]))
    return jsonify({"ok": True, "config": clean})


@app.route("/api/run", methods=["POST"])
def api_run():
    if RUN["thread"] and RUN["thread"].is_alive():
        return jsonify({"error": "прогон уже выполняется — сначала остановите его"}), 409
    data = request.get_json(silent=True) or {}
    profile = data.get("profile", "lab")
    if profile not in cfgmod.PROFILE_LABELS:
        return jsonify({"error": "unknown profile"}), 400
    cfg, _ = _cfg_for(profile)
    try:
        rounds = int(data.get("rounds", cfg["rounds"]))
        models = data.get("models") or {}
        cfg["provider"] = data.get("provider", cfg["provider"])
        cfg["ollama_url"] = str(data.get("ollama_url") or cfg["ollama_url"]).strip()
        for role in ("red", "blue", "architect"):
            if models.get(role):
                cfg["models"][role] = str(models[role]).strip()
        cfg["rounds"] = rounds
        if "max_findings_per_round" in data:
            cfg["max_findings_per_round"] = max(1, min(10, int(data["max_findings_per_round"])))
        if "max_patches_per_round" in data:
            cfg["max_patches_per_round"] = max(1, min(10, int(data["max_patches_per_round"])))
        if "allow_llm_poc" in data:
            cfg["allow_llm_poc"] = bool(data["allow_llm_poc"])
        if "architect_enabled" in data:
            cfg["architect_enabled"] = bool(data["architect_enabled"])
    except (TypeError, ValueError) as e:
        return jsonify({"error": "bad settings: %s" % e}), 400

    workdir = os.path.join(RUNS_DIR, "%s-%s" % (profile, time.strftime("%Y%m%d-%H%M%S")))
    os.makedirs(workdir, exist_ok=True)
    RUN["workdir"] = workdir
    RUN["profile"] = profile
    control.reset()
    _run_thread(cfg, workdir)
    return jsonify({"ok": True, "workdir": workdir})


@app.route("/api/stop", methods=["POST"])
def api_stop():
    if not (RUN["thread"] and RUN["thread"].is_alive()):
        return jsonify({"error": "нет активного прогона"}), 400
    control.request_stop()
    logger.log("system", "stop requested via UI")
    return jsonify({"ok": True})


# ---------------------------------------------------------------- logs / SSE / diffs

@app.route("/api/logs")
def api_logs():
    after = int(request.args.get("after", 0))
    source = request.args.get("source") or None
    if source == "all":
        source = None
    entries = logger.tail(after=after, source=source)
    last = entries[-1]["id"] if entries else after
    return jsonify({"entries": entries, "last_id": last})


@app.route("/api/logs/file")
def api_logs_file():
    workdir = RUN["workdir"] or _latest_workdir()
    path = os.path.join(workdir, "logs", "orchestrator.log") if workdir else None
    if path and os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            return Response(f.read(), mimetype="text/plain")
    return Response("log file not found", mimetype="text/plain", status=404)


@app.route("/api/events")
def api_events():
    q = bus.subscribe()

    def gen():
        try:
            yield "retry: 2000\n\n"
            while True:
                try:
                    evt = q.get(timeout=15)
                except queue.Empty:
                    yield ": keepalive\n\n"
                    continue
                try:
                    yield "data: %s\n\n" % json.dumps(evt, ensure_ascii=False)
                except Exception:
                    continue
        finally:
            bus.unsubscribe(q)

    resp = Response(stream_with_context(gen()), mimetype="text/event-stream")
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["X-Accel-Buffering"] = "no"
    return resp


@app.route("/api/diff")
def api_diff():
    workdir = RUN["workdir"] or _latest_workdir()
    n = request.args.get("round")
    rel = _safe_rel(request.args.get("file", ""))
    if not workdir or not n or not rel:
        return jsonify({"error": "need round and file"}), 400
    before_path = os.path.join(workdir, "backup", "round_%s" % n, rel)
    after_path = os.path.join(workdir, "patches", "round_%s" % n, rel)
    if not (os.path.isfile(before_path) and os.path.isfile(after_path)):
        return jsonify({"error": "файлы для diff не найдены"}), 404
    import difflib
    with open(before_path, encoding="utf-8", errors="replace") as f:
        before = f.readlines()
    with open(after_path, encoding="utf-8", errors="replace") as f:
        after = f.readlines()
    # backup holds the pre-patch copy, patches holds the post-patch copy
    diff = "".join(difflib.unified_diff(before, after,
                                        fromfile="a/" + rel, tofile="b/" + rel, n=3))
    return jsonify({"file": rel, "round": int(n), "diff": diff})


@app.route("/api/report/<path:filename>")
def api_report(filename):
    workdir = RUN["workdir"] or _latest_workdir()
    base = os.path.join(workdir, "reports") if workdir else None
    if not base or not os.path.isdir(base):
        return Response("reports not found", status=404)
    target = os.path.normpath(os.path.join(base, filename))
    if not target.startswith(base) or not os.path.isfile(target):
        return Response("not found", status=404)
    mime = "text/html" if filename.endswith(".html") else "text/plain; charset=utf-8"
    with open(target, encoding="utf-8", errors="replace") as f:
        return Response(f.read(), mimetype=mime)


# ---------------------------------------------------------------- ollama

@app.route("/api/ollama/models")
def api_ollama_models():
    url = request.args.get("url") or "http://127.0.0.1:11434"
    try:
        models = list_models(url)
        return jsonify({"models": [n for n, _ in models],
                        "sizes": {n: s for n, s in models}})
    except Exception as e:
        return jsonify({"error": "Ollama недоступна на %s (%s: %s)"
                        % (url, type(e).__name__, e)}), 502


def _pull_worker(model, url):
    bus.publish("pull", model=model, status="start", pct=None)
    try:
        payload = json.dumps({"name": model, "stream": True}).encode()
        req = urllib.request.Request(url.rstrip("/") + "/api/pull", data=payload,
                                     headers={"Content-Type": "application/json"},
                                     method="POST")
        with urllib.request.urlopen(req, timeout=7200) as resp:
            for line in resp:
                try:
                    data = json.loads(line.decode("utf-8", "replace"))
                except Exception:
                    continue
                if "error" in data:
                    bus.publish("pull", model=model, status="error", error=data["error"])
                    return
                total = data.get("total") or 0
                done = data.get("completed") or 0
                pct = round(done * 100.0 / total, 1) if total and done else None
                bus.publish("pull", model=model, status=data.get("status", "pulling"),
                            pct=pct)
        bus.publish("pull", model=model, status="success", pct=100.0)
        logger.log("system", "model pulled: %s" % model)
    except Exception as e:
        bus.publish("pull", model=model, status="error",
                    error="%s: %s" % (type(e).__name__, e))


@app.route("/api/ollama/pull", methods=["POST"])
def api_ollama_pull():
    data = request.get_json(silent=True) or {}
    model = str(data.get("model", "")).strip()
    url = str(data.get("url") or "http://127.0.0.1:11434").strip()
    if not re.match(r"^[\w.\-/:]+$", model):
        return jsonify({"error": "bad model name"}), 400
    if PULL["thread"] and PULL["thread"].is_alive():
        return jsonify({"error": "уже идёт загрузка %s" % PULL["model"]}), 409
    t = threading.Thread(target=_pull_worker, args=(model, url), daemon=True)
    PULL["thread"] = t
    PULL["model"] = model
    t.start()
    return jsonify({"ok": True})


def main():
    ap = argparse.ArgumentParser(description="Red/Blue Lab web UI")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    logger.set_echo(False)
    workdir = _latest_workdir()
    if workdir:
        RUN["workdir"] = workdir
        RUN["status"] = "idle"
    print("RedBlue Lab UI: http://%s:%d" % (args.host, args.port), flush=True)
    app.run(host=args.host, port=args.port, threaded=True, debug=False)


if __name__ == "__main__":
    main()
