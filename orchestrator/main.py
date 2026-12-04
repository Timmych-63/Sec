"""Red/Blue security experiment orchestrator.

Usage (from the redblue-lab directory):
    python3 -m orchestrator.main --config config.yaml --workdir ./run1 [--rounds 3]

The same experiment loop is used by the web UI (orchestrator.web); the CLI
entry point exists for headless runs.
"""
import argparse
import os
import shutil
import sys
import time

from . import agents, config as cfgmod, mock_agents, patcher, report, report_html, runner
from . import architect as architect_mod
from . import state as st
from . import testing, verifier
from .events import StopRun, bus, check_stop, control
from .llm import list_models, make_client
from .logs import logger


def _fmt_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return "%.1f %s" % (n, unit)
        n /= 1024.0
    return "%.1f TB" % n


def _installed(cfg):
    try:
        return list_models(cfg["ollama_url"])
    except Exception as e:
        logger.log("system", "Ollama недоступна (%s: %s) на %s"
                   % (type(e).__name__, e, cfg["ollama_url"]))
        logger.log("system", "Запустите: ollama serve (или поправьте ollama_url)")
        raise RuntimeError("ollama unreachable") from e


def validate_models(cfg):
    """Fail fast: with provider=ollama every selected model must be installed."""
    if cfg["provider"] != "ollama":
        return
    installed = _installed(cfg)
    names = [n for n, _ in installed]
    wanted = sorted(set(cfg["models"].values()))
    missing = [m for m in wanted if m not in names]
    if missing:
        logger.log("system", "Модели не установлены в Ollama: %s" % ", ".join(missing))
        if names:
            logger.log("system", "Установлены: " + ", ".join(
                "%s (%s)" % (n, _fmt_size(s)) for n, s in installed))
        raise RuntimeError("missing models: %s" % ", ".join(missing))


def _phase(name, n=None):
    if n is None:
        bus.publish("phase", phase=name)
    else:
        bus.publish("phase", phase=name, round=n)


def run_round(n, cfg, client, state, target_dir, workdir, services):
    t0 = time.time()
    round_data = {"n": n, "findings": [], "patches": [], "reverify": [],
                  "tests_after": "не запускались", "rolled_back": False,
                  "architect": None}

    _phase("baseline", n)
    ok, out = testing.run_functional(cfg)
    logger.log("tests", "baseline: %s" % ("PASS" if ok else "FAIL\n" + out))
    if not ok:
        raise RuntimeError("baseline functional tests failed; target is not usable")

    # ---- RED ----
    _phase("red", n)
    logger.log("orchestrator", "ROUND %d: red agent hunting..." % n)
    bus.publish("run_status", status="running")
    if cfg["provider"] == "mock":
        findings = mock_agents.red(cfg, state, target_dir)
    else:
        findings = agents.red(cfg, client, state, target_dir)
    logger.log("orchestrator", "red reported %d finding(s)" % len(findings))
    for f in findings:
        bus.publish("finding", round=n, finding=f)

    # ---- VERIFY ----
    _phase("verify", n)
    confirmed = []
    seen_checks = set()
    for f in findings:
        check_stop()
        cid = verifier.map_check(f)
        if cid is None or cid in seen_checks:
            f["status"] = "unverified" if cid is None else "duplicate"
            f["check_tail"] = "нет объективной проверки" if cid is None else "дубль проверки"
            bus.publish("check_result", round=n, finding_id=f.get("id", ""),
                        check_id=None, status=f["status"], tail=f["check_tail"])
            round_data["findings"].append(f)
            continue
        seen_checks.add(cid)
        status, tail = verifier.run_check(cid, cfg)
        logger.log("verify", "check %s -> %s (%s): %s" % (cid, status, f["id"], tail))
        f["check_id"] = cid
        f["status"] = {"present": "confirmed", "fixed": "already_fixed"}[status] \
            if status in ("present", "fixed") else "unverified"
        f["check_tail"] = tail
        round_data["findings"].append(f)
        bus.publish("check_result", round=n, finding_id=f.get("id", ""),
                    check_id=cid, status=f["status"], tail=tail)
        if status == "present":
            confirmed.append(f)

    for f in confirmed:
        reg = state["registry"]
        if f["check_id"] not in reg:
            reg[f["check_id"]] = {
                "title": f["title"], "severity": f["severity"], "cwe": f.get("cwe", ""),
                "file": f.get("file", ""), "status": "open", "round_found": n,
                "round_fixed": None,
            }
        elif reg[f["check_id"]].get("status") == "fixed":
            # re-opened: regression by blue
            reg[f["check_id"]]["status"] = "open"
            reg[f["check_id"]]["round_fixed"] = None
            state["regressions"].append({"round": n, "check": f["check_id"], "kind": "reopened"})

    # ---- BLUE ----
    if confirmed:
        _phase("blue", n)
        logger.log("orchestrator", "blue agent fixing %d confirmed finding(s)..." % len(confirmed))
        if cfg["provider"] == "mock":
            patches = mock_agents.blue(cfg, confirmed, target_dir)
        else:
            patches = agents.blue(cfg, client, confirmed, target_dir)
        logger.log("orchestrator", "blue proposed %d patch(es)" % len(patches))
        backup_dir = os.path.join(workdir, "backup", "round_%d" % n)
        patches_dir = os.path.join(workdir, "patches", "round_%d" % n)
        applied = patcher.apply(patches, target_dir, backup_dir, patches_dir)
        round_data["patches"] = applied
        diffs = patcher.collect_diffs(applied, target_dir, backup_dir, patches_dir)
        bus.publish("patches", round=n, files=applied,
                    diffs=[{"file": d["file"], "diff": d["diff"]} for d in diffs])
        logger.log("orchestrator", "applied patches to: %s" % (applied or "nothing"))

        if applied:
            _phase("tests", n)
            services.restart_all()
            ok, out = testing.run_functional(cfg)
            logger.log("tests", "after patch: %s" % ("PASS" if ok else "FAIL\n" + out))
            round_data["tests_after"] = "PASS" if ok else "FAIL"
            bus.publish("tests", round=n, ok=ok, output=out[-1500:])
            if ok:
                # ---- ARCHITECT: do the edits match the documented base logic? ----
                if cfg.get("architect_enabled", True):
                    _phase("architect", n)
                    if cfg["provider"] == "mock":
                        verdict = mock_agents.architect(diffs, confirmed)
                    else:
                        verdict = architect_mod.review(
                            cfg, client, confirmed, diffs, target_dir)
                    round_data["architect"] = verdict
                    logger.log("architect", "verdict: %s; violations: %s; notes: %s" % (
                        verdict["verdict"], verdict["violations"] or "нет",
                        verdict.get("notes", "")))
                    bus.publish("architect", round=n, verdict=verdict["verdict"],
                                violations=verdict["violations"],
                                notes=verdict.get("notes", ""),
                                rules_checked=verdict.get("rules_checked", []))
                    if verdict["verdict"] == "reject":
                        logger.log("orchestrator",
                                   "ARCHITECT REJECT — patches violate base logic, rolling back")
                        patcher.rollback(applied, target_dir, backup_dir)
                        services.restart_all()
                        round_data["rolled_back"] = True
                        round_data["tests_after"] = "PASS (rolled back by architect)"
                        bus.publish("rollback", round=n, reason="architect")
                else:
                    bus.publish("architect", round=n, verdict="skipped",
                                violations=[], notes="architect_disabled", rules_checked=[])

            if ok and not round_data["rolled_back"]:
                # ---- RE-VERIFY (regressions too) ----
                _phase("reverify", n)
                for cid, entry in sorted(state["registry"].items()):
                    check_stop()
                    status, tail = verifier.run_check(cid, cfg)
                    round_data["reverify"].append((cid, status))
                    logger.log("verify", "reverify %s -> %s" % (cid, status))
                    bus.publish("reverify_one", round=n, check=cid, status=status)
                    if status == "fixed" and entry.get("status") == "open":
                        entry["status"] = "fixed"
                        entry["round_fixed"] = n
                    elif status == "present" and entry.get("status") == "fixed":
                        entry["status"] = "open"
                        entry["round_fixed"] = None
                        state["regressions"].append(
                            {"round": n, "check": cid, "kind": "regression"})
                        logger.log("orchestrator", "REGRESSION: %s is vulnerable again" % cid)
                        bus.publish("regression", round=n, check=cid)
            elif not ok:
                logger.log("orchestrator",
                           "functional tests FAILED after patch — rolling back:\n%s" % out)
                patcher.rollback(applied, target_dir, backup_dir)
                services.restart_all()
                round_data["rolled_back"] = True
                round_data["tests_after"] = "FAIL (rolled back)"
                bus.publish("rollback", round=n, reason="tests")
        else:
            bus.publish("tests", round=n, ok=True, output="патчей не было — тесты не меняли код")

    round_data["findings_total"] = len(findings)
    round_data["confirmed"] = len(confirmed)
    round_data["rejected"] = sum(1 for f in findings if f.get("status") == "already_fixed")
    round_data["unverified"] = sum(1 for f in findings if f.get("status") in ("unverified", "duplicate"))
    round_data["elapsed_s"] = round(time.time() - t0, 1)
    round_data["metrics"] = {
        "findings_total": round_data["findings_total"],
        "confirmed": round_data["confirmed"],
        "rejected": round_data["rejected"],
        "unverified": round_data["unverified"],
        "precision": (round_data["confirmed"] / round_data["findings_total"]) if findings else 0.0,
        "fixed_this_round": sum(
            1 for v in state["registry"].values()
            if v.get("round_fixed") == n and v.get("status") == "fixed"),
        "open_total": st.open_count(state["registry"]),
        "score": st.score(state["registry"]),
        "regressions": any(r.get("round") == n for r in state["regressions"]),
    }
    state["rounds"].append(round_data)
    state["rounds_done"] = n
    _phase("report", n)
    report.round_report(workdir, cfg, n, round_data)
    report_html.dashboard(workdir, cfg, state)
    bus.publish("score", round=n, score=round_data["metrics"]["score"],
                open=round_data["metrics"]["open_total"],
                fixed=round_data["metrics"]["fixed_this_round"])
    bus.publish("round_done", round=n, metrics=round_data["metrics"],
                elapsed_s=round_data["elapsed_s"])
    logger.log("orchestrator", "ROUND %d done in %.1fs: confirmed=%d fixed_total=%d score=%d" % (
        n, round_data["elapsed_s"], round_data["confirmed"],
        round_data["metrics"]["fixed_this_round"], round_data["metrics"]["score"]))


def run_experiment(cfg, workdir):
    """The full multi-round loop; shared by the CLI and the web UI."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    workdir = os.path.abspath(workdir)
    os.makedirs(workdir, exist_ok=True)
    logger.bind(workdir)
    control.reset()
    target_dir = os.path.join(workdir, "target")
    if os.path.exists(target_dir):
        shutil.rmtree(target_dir)
    shutil.copytree(os.path.join(root, cfg["target_dir"]), target_dir)
    for stale in ("state.json", "metrics.csv", "orchestrator.log", "target.log"):
        p = os.path.join(workdir, stale)
        if os.path.exists(p):
            os.remove(p)
    for d in ("reports", "logs", "backup", "patches"):
        shutil.rmtree(os.path.join(workdir, d), ignore_errors=True)

    state = st.load(workdir)
    client = make_client(cfg)
    services = runner.Services(cfg, target_dir, os.path.join(workdir, "target.log"))

    logger.log("orchestrator", "experiment start: profile=%s provider=%s red=%s blue=%s "
               "architect=%s rounds=%d workdir=%s" % (
                   cfg.get("profile", "lab"), cfg["provider"], cfg["models"]["red"],
                   cfg["models"]["blue"], cfg["models"]["architect"], cfg["rounds"], workdir))
    bus.publish("run_status", status="running", workdir=workdir,
                provider=cfg["provider"], rounds=cfg["rounds"])
    status = "finished"
    try:
        try:
            validate_models(cfg)
        except Exception as e:
            status = "error"
            bus.publish("run_error", error=str(e))
            return state, status
        services.start_all()
        for n in range(state["rounds_done"] + 1, cfg["rounds"] + 1):
            try:
                run_round(n, cfg, client, state, target_dir, workdir, services)
            except StopRun:
                status = "stopped"
                logger.log("orchestrator", "stop requested between phases — ending run")
                break
            except Exception as e:
                status = "error"
                logger.log("orchestrator", "round %d crashed: %s: %s"
                           % (n, type(e).__name__, e))
                bus.publish("run_error", round=n, error="%s: %s" % (type(e).__name__, e))
                break
            st.save(workdir, state)
    finally:
        services.stop_all()
        st.save(workdir, state)
        report.summary(workdir, state)
        report_html.dashboard(workdir, cfg, state)
    logger.log("orchestrator", "experiment %s; reports: %s" % (
        status, os.path.join(workdir, "reports")))
    bus.publish("run_status", status=status, workdir=workdir,
                rounds_done=state["rounds_done"])
    return state, status


def main():
    ap = argparse.ArgumentParser(description="Red/Blue LLM security experiment")
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--workdir", default=None, help="working copy + state + reports")
    ap.add_argument("--rounds", type=int, default=None)
    ap.add_argument("--model", default=None,
                    help="override model for ALL roles (red/blue/architect)")
    ap.add_argument("--model-red", default=None,
                    help="override model for the red (attack) agent only")
    ap.add_argument("--model-blue", default=None,
                    help="override model for the blue (fix) agent only")
    ap.add_argument("--model-architect", default=None,
                    help="override model for the architect (base-logic reviewer)")
    ap.add_argument("--list-models", action="store_true",
                    help="print models installed in Ollama and exit")
    args = ap.parse_args()

    if args.list_models:
        cfg_probe = {"ollama_url": cfgmod.DEFAULTS["ollama_url"]}
        try:
            installed = _installed(cfg_probe)
        except RuntimeError:
            sys.exit(2)
        if not installed:
            print("В Ollama нет моделей. Пример: ollama pull qwen2.5-coder:14b")
            sys.exit(1)
        print("Модели в Ollama (%s):" % cfg_probe["ollama_url"])
        for n, s in installed:
            print("  %-34s %s" % (n, _fmt_size(s)))
        return

    if not args.workdir:
        ap.error("--workdir is required (unless --list-models)")

    logger.set_echo(True)  # CLI runs also print the stream to stdout

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cfg = cfgmod.load(os.path.join(root, args.config) if not os.path.isabs(args.config) else args.config)
    if args.rounds:
        cfg["rounds"] = args.rounds
    if args.model:
        for role in ("red", "blue", "architect"):
            cfg["models"][role] = args.model
    if args.model_red:
        cfg["models"]["red"] = args.model_red
    if args.model_blue:
        cfg["models"]["blue"] = args.model_blue
    if args.model_architect:
        cfg["models"]["architect"] = args.model_architect

    run_experiment(cfg, args.workdir)


if __name__ == "__main__":
    main()
