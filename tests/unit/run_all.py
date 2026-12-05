#!/usr/bin/env python3
"""
Automatic tests of the orchestrator components (plan item 10).

Plain Python, no test frameworks required. Covers the pure logic of every
mechanism added by the hardening plan:

  config       - defaults merge, profile replacement;
  llm          - strict JSON extraction + role schemas;
  codeindex    - scan, ranking, budget packing, symbol slicing;
  patcher      - hunk application, guards (syntax / change-ratio / paths),
                 rollback, whole-file fallback;
  verifier     - finding -> check mapping, evidence files, profile coverage;
  state        - score / max_score / coverage / run_meta;
  isolation    - backend factory (host fallback without docker);
  report       - conclusion logic (no findings vs no confirmed vulns);
  end-to-end   - two full mock runs (lab + miniapp) through run_experiment.

Usage:  python3 tests/unit/run_all.py
Exit codes: 0 = all pass, 1 = failures.
"""
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

RESULTS = []


def test(name):
    def deco(fn):
        def wrapper():
            try:
                fn()
                RESULTS.append((name, True, ""))
            except AssertionError as e:
                RESULTS.append((name, False, str(e)))
            except Exception as e:
                RESULTS.append((name, False, "%s: %s" % (type(e).__name__, e)))
        return wrapper
    return deco


# ------------------------------------------------------------ config (№2)

@test("config: defaults merged, profile args replaced")
def t_config():
    from orchestrator import config as cfgmod
    cfg = cfgmod.load(os.path.join(ROOT, "config-miniapp.yaml"))
    assert cfg["profile"] == "miniapp"
    assert cfg["functional_args"] == {"--app": "app"}, cfg["functional_args"]
    assert cfg["llm"]["temperature"] == 0.2
    assert cfg["isolation"]["mode"] in ("host", "docker", "auto")
    assert cfg["patching"]["mode"] == "auto"
    assert cfg["base_logic_test"] == "tests/base_logic_miniapp.py"
    lab = cfgmod.load(os.path.join(ROOT, "config.yaml"))
    assert "--api" in lab["functional_args"]
    assert "check_args_docker" in lab


# ------------------------------------------------------------ llm (№2)

@test("llm: strict JSON parse + role schemas")
def t_llm():
    from orchestrator.llm import parse_json_strict, validate_schema
    obj, err = parse_json_strict('{"findings": []}')
    assert err is None and obj == {"findings": []}
    obj, err = parse_json_strict('Sure! Here you go:\n```json\n{"findings": [{"id": "x"}]}\n```')
    assert err is None and obj["findings"][0]["id"] == "x"
    obj, err = parse_json_strict("no json at all")
    assert err and obj == {}
    obj, err = parse_json_strict("")
    assert err == "empty answer"
    assert validate_schema({"findings": [{"id": "a", "severity": "high"}]}, "red") is None
    assert validate_schema({"findings": [{"id": "a", "severity": "huge"}]}, "red") is not None
    assert validate_schema({"findings": "no"}, "red") is not None
    good_blue = {"patches": [{"file": "a.py", "hunks": [{"search": "x", "replace": "y"}]}]}
    assert validate_schema(good_blue, "blue") is None
    assert validate_schema({"patches": [{"file": "a.py"}]}, "blue") is not None
    assert validate_schema({"patches": [{"file": "a.py", "content": "code"}]}, "blue") is None
    assert validate_schema({"verdict": "approve"}, "architect") is None
    assert validate_schema({"verdict": "maybe"}, "architect") is not None


# ------------------------------------------------------------ codeindex (№3)

@test("codeindex: scan + budget packing + symbol slicing")
def t_codeindex():
    from orchestrator.codeindex import scan, render_files, index_line
    d = tempfile.mkdtemp()
    try:
        big = "\n".join("def filler_%d():\n    return %d\n" % (i, i) for i in range(400))
        with open(os.path.join(d, "app.py"), "w") as f:
            f.write("SECRET_TOKEN = 'x'\n\nimport subprocess\n" + big)
        with open(os.path.join(d, "readme.md"), "w") as f:
            f.write("# docs\nnothing risky here\n")
        index = scan(d)
        paths = {f["path"] for f in index["files"]}
        assert paths == {"app.py", "readme.md"}, paths
        appf = [f for f in index["files"] if f["path"] == "app.py"][0]
        assert appf["risk"] > 0 and appf["entry"] and appf["symbols"]
        # budget forces slicing of the big file
        block, stats = render_files(index, set(), budget_chars=3000, file_max_chars=500)
        assert stats["sliced"] >= 1, stats
        assert ("[... " in block) or ("truncated by budget" in block) or ("lines skipped" in block)
        assert "subprocess" in block, "risk-adjacent fragment must survive slicing"
        assert stats["chars"] <= 3000
        assert "path | lang | lines | symbols" in index_line(index)
    finally:
        shutil.rmtree(d)


# ------------------------------------------------------------ patcher (№5)

@test("patcher: hunk apply, guards, rollback")
def t_patcher():
    from orchestrator.patcher import apply, rollback, syntax_check, node_available
    d = tempfile.mkdtemp()
    try:
        os.makedirs(os.path.join(d, "workdir"))
        src = "import sqlite3\n\n\ndef query(q):\n    sql = \"SELECT * FROM t WHERE x = '%s'\" % q\n    return sql\n"
        with open(os.path.join(d, "workdir", "app.py"), "w") as f:
            f.write(src)
        backup = os.path.join(d, "backup")
        patches_dir = os.path.join(d, "patches")
        good = [{"file": "app.py", "hunks": [{"search": "\"SELECT * FROM t WHERE x = '%s'\" % q",
                                              "replace": "\"SELECT * FROM t WHERE x = ?\", (q,)"}]}]
        applied, rejected = apply(good, os.path.join(d, "workdir"), backup, patches_dir,
                                  {"mode": "hunks", "max_change_ratio": 0.6})
        assert applied == ["app.py"] and not rejected
        with open(os.path.join(d, "workdir", "app.py")) as f:
            assert "(q,)" in f.read()
        # rollback restores the original
        rollback(applied, os.path.join(d, "workdir"), backup)
        with open(os.path.join(d, "workdir", "app.py")) as f:
            assert f.read() == src
        # syntax guard rejects broken python
        bad = [{"file": "app.py", "hunks": [{"search": "return sql",
                                             "replace": "return sql) broken("}]}]
        applied, rejected = apply(bad, os.path.join(d, "workdir"), backup, None,
                                  {"mode": "hunks", "max_change_ratio": 0.6})
        assert not applied and rejected and "syntax" in rejected[0]["reason"].lower()
        # search-not-found guard
        stale = [{"file": "app.py", "hunks": [{"search": "NOT THERE", "replace": "x"}]}]
        applied, rejected = apply(stale, os.path.join(d, "workdir"), backup, None,
                                  {"mode": "hunks", "max_change_ratio": 0.6})
        assert not applied and "not found" in rejected[0]["reason"]
        # change-ratio guard rejects a rewrite
        rewrite = [{"file": "app.py", "content": "# wiped\n"}]
        applied, rejected = apply(rewrite, os.path.join(d, "workdir"), backup, None,
                                  {"mode": "whole_file", "max_change_ratio": 0.6})
        assert not applied and "rewrite" in rejected[0]["reason"]
        # unsafe path rejected
        evil = [{"file": "../outside.py", "content": "x = 1\n"}]
        applied, rejected = apply(evil, os.path.join(d, "workdir"), backup, None, {})
        assert not applied and rejected
        # syntax_check sanity
        ok, err = syntax_check("x.py", "def f():\n    return 1\n")
        assert ok and err is None
        ok, err = syntax_check("x.py", "def f(:\n")
        assert not ok
        ok, err = syntax_check("x.txt", "anything goes")
        assert ok
        node_available()  # smoke: must not raise
    finally:
        shutil.rmtree(d)


# ------------------------------------------------------------ verifier (№4)

@test("verifier: mapping, evidence files, profile checks")
def t_verifier():
    from orchestrator.verifier import map_check, PROFILE_CHECKS, save_evidence
    assert map_check({"id": "sql_injection_search"}) == "sqli_search", \
        map_check({"id": "sql_injection_search"})
    # profile-aware XSS mapping (realistic finding slugs)
    assert map_check({"id": "review_xss"}, "miniapp") == "xss_reviews"
    assert map_check({"id": "stored_xss"}, "lab") == "xss_comments"
    assert map_check({"id": "prototype pollution"}) == "proto_pollution"
    assert map_check({"id": "totally_unrelated_thing"}) is None
    # a lab-only check id never maps for the miniapp profile
    assert map_check({"id": "ssti"}, "miniapp") is None
    assert len(PROFILE_CHECKS["lab"]) == 12 and len(PROFILE_CHECKS["miniapp"]) == 3
    d = tempfile.mkdtemp()
    try:
        f = {"id": "sqli_search", "title": "SQLi", "severity": "high"}
        res = {"check_id": "sqli_search", "status": "present", "exit_code": 0,
               "stdout_tail": "VULN PRESENT", "stderr_tail": "",
               "started_at": "now", "duration_s": 0.1, "cmd": "run_check.py"}
        path = save_evidence(d, 3, f, res)
        assert path and os.path.isfile(path)
        rec = json.load(open(path, encoding="utf-8"))
        assert rec["status"] == "present" and rec["finding"]["id"] == "sqli_search"
    finally:
        shutil.rmtree(d)


# ------------------------------------------------------------ state (№9)

@test("state: score, max_score, coverage, run_meta")
def t_state():
    from orchestrator import state as st
    reg = {
        "a": {"severity": "high", "status": "open"},
        "b": {"severity": "medium", "status": "fixed"},
        "c": {"severity": "critical", "status": "open"},
        "d": {"severity": "low", "status": "fixed"},
    }
    assert st.score(reg) == 7 + 10
    assert st.max_score(reg) == 7 + 4 + 10 + 1
    assert st.open_count(reg) == 2
    cov, known = st.coverage(reg, {"a", "b", "c", "d", "e"})
    assert abs(cov - 0.8) < 1e-9 and known == 4
    # a refuted hypothesis (already_fixed, never in registry) counts as covered
    cov2, known2 = st.coverage({}, {"a", "b", "c"}, checks_seen=["a"])
    assert abs(cov2 - 1 / 3) < 1e-9 and known2 == 1
    s = st.new_state()
    st.set_run_meta(s, stop_reason="completed", profile="lab")
    assert s["run_meta"]["stop_reason"] == "completed" and "updated_at" in s["run_meta"]


# ------------------------------------------------------------ isolation (№1)

@test("isolation: factory picks host without docker; docker guard raises")
def t_isolation():
    from orchestrator import isolation
    assert isinstance(isolation.docker_available(), bool)
    cfg = {"isolation": {"mode": "host"}, "services": []}
    svc = isolation.make_services(cfg, "/tmp", "/tmp/t.log")
    assert svc.mode == "host"
    cfg = {"isolation": {"mode": "docker"}, "services": []}
    if not isolation.docker_available():
        try:
            isolation.make_services(cfg, "/tmp", "/tmp/t.log")
            raise AssertionError("docker backend must raise without docker")
        except RuntimeError as e:
            assert "Docker" in str(e) or "docker" in str(e)
    # auto falls back to host when docker is missing
    cfg = {"isolation": {"mode": "auto"}, "services": []}
    svc = isolation.make_services(cfg, "/tmp", "/tmp/t.log")
    assert svc.mode == ("docker" if isolation.docker_available() else "host")


# ------------------------------------------------------------ report (№9)

@test("report: conclusion separates no-findings from no-confirmed")
def t_report():
    from orchestrator.report import _conclusion
    # empty registry + low coverage -> explicit warning
    lines = []
    _conclusion({}, {"c1", "c2", "c3"}, lines)
    assert any("НЕ доказывает безопасность" in ln for ln in lines)
    # no open findings + every check refuted (seen) -> "no confirmed vulns"
    lines = []
    _conclusion({}, {"c1", "c2"}, lines, checks_seen=["c1", "c2"])
    assert any("не воспроизводятся" in ln for ln in lines)
    # open findings -> counted
    lines = []
    _conclusion({"c1": {"status": "open", "severity": "high", "title": "X"}},
                {"c1"}, lines)
    assert any("Открытых подтверждённых" in ln for ln in lines)


# ------------------------------------------------------------ events

@test("events: bus fan-out and control flags")
def t_events():
    from orchestrator.events import bus, control
    q = bus.subscribe()
    evt = bus.publish("x", a=1)
    got = q.get(timeout=2)
    assert got["type"] == "x" and got["a"] == 1 and got["seq"] == evt["seq"]
    bus.unsubscribe(q)
    control.reset()
    assert not control.stop_requested
    control.request_stop()
    assert control.stop_requested
    control.reset()


# ------------------------------------------------- end-to-end mock runs (№10)

@test("e2e: mock run lab profile (hunks -> architect -> tests -> reverify)")
def t_e2e_lab():
    from orchestrator.main import run_experiment
    workdir = tempfile.mkdtemp(prefix="rb_unit_lab_")
    try:
        cfg_path = os.path.join(ROOT, "config.yaml")
        from orchestrator import config as cfgmod
        cfg = cfgmod.load(cfg_path)
        cfg["rounds"] = 2
        cfg["provider"] = "mock"            # hermetic: no GPU/Ollama
        cfg.setdefault("isolation", {})["mode"] = "host"
        state, status = run_experiment(cfg, workdir)
        assert status == "finished", status
        assert state["rounds_done"] == 2
        reg = state["registry"]
        assert reg.get("sqli_search", {}).get("status") == "fixed"
        assert reg.get("idor_invoice", {}).get("status") == "fixed"
        assert state["run_meta"]["stop_reason"] == "completed"
        # evidence files exist for both rounds
        for n, cid in ((1, "sqli_search"), (2, "idor_invoice")):
            p = os.path.join(workdir, "evidence", "round_%d" % n, "%s.json" % cid)
            assert os.path.isfile(p), p
        # round metrics carry coverage
        m = state["rounds"][0]["metrics"]
        assert m["checks_total"] == 12 and m["coverage_pct"] > 0
        assert os.path.isfile(os.path.join(workdir, "reports", "summary.md"))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


@test("e2e: mock run miniapp profile")
def t_e2e_miniapp():
    from orchestrator.main import run_experiment
    from orchestrator import config as cfgmod
    workdir = tempfile.mkdtemp(prefix="rb_unit_mini_")
    try:
        cfg = cfgmod.load(os.path.join(ROOT, "config-miniapp.yaml"))
        cfg["rounds"] = 2
        cfg["provider"] = "mock"            # hermetic: no GPU/Ollama
        cfg.setdefault("isolation", {})["mode"] = "host"
        state, status = run_experiment(cfg, workdir)
        assert status == "finished", status
        reg = state["registry"]
        assert reg.get("idor_order", {}).get("status") == "fixed"
        assert reg.get("xss_reviews", {}).get("status") == "fixed"
        # targeted hunks really were applied: import html present, escape on output
        app_path = os.path.join(workdir, "target", "app.py")
        with open(app_path, encoding="utf-8") as f:
            src = f.read()
        assert "import html" in src and "html.escape(text)" in src
        assert "row[0] != username" in src
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


@test("e2e: resume continues a stopped run")
def t_e2e_resume():
    from orchestrator.main import run_experiment
    from orchestrator import config as cfgmod
    from orchestrator.events import control
    workdir = tempfile.mkdtemp(prefix="rb_unit_res_")
    try:
        cfg = cfgmod.load(os.path.join(ROOT, "config-miniapp.yaml"))
        cfg["rounds"] = 2
        cfg["provider"] = "mock"            # hermetic: no GPU/Ollama
        cfg.setdefault("isolation", {})["mode"] = "host"
        # stop right after the first round starts red phase
        import threading
        def stopper():
            control.request_stop()
        t = threading.Timer(1.2, stopper)
        t.start()
        state, status = run_experiment(cfg, workdir)
        t.join()
        assert status == "stopped", status
        assert state["run_meta"]["stop_reason"] == "stopped_by_user"
        assert os.path.isfile(os.path.join(workdir, "state.json"))
        first_done = state["rounds_done"]
        assert first_done >= 0
        # resume to the end
        state2, status2 = run_experiment(cfg, workdir, resume=True)
        assert status2 == "finished", status2
        assert state2["rounds_done"] == 2
        assert state2["run_meta"]["resumed"] is True
        assert state2["registry"].get("idor_order", {}).get("status") == "fixed"
    finally:
        control.reset()
        shutil.rmtree(workdir, ignore_errors=True)


def main():
    for fn in [t_config, t_llm, t_codeindex, t_patcher, t_verifier, t_state,
               t_isolation, t_report, t_events, t_e2e_lab, t_e2e_miniapp,
               t_e2e_resume]:
        fn()
    failed = 0
    for name, ok, err in RESULTS:
        print("PASS  %s" % name if ok else "FAIL  %s  (%s)" % (name, err))
        failed += 0 if ok else 1
    print("%d/%d passed" % (len(RESULTS) - failed, len(RESULTS)))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
