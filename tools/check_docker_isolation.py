"""Live acceptance test for private Docker targets and trusted test runner.
No model calls are made. Only the selected repository-owned functional suite runs.
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from orchestrator import testing
from orchestrator.config import load as load_config          # noqa: E402
from orchestrator.isolation import (docker_available,        # noqa: E402
                                    docker_bin, DockerServices)

RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print("[%s] %-42s %s" % ("PASS" if ok else "FAIL", name, detail))


def sh(args, timeout=60):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def port_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def inspect_container(name):
    cp = sh([docker_bin(), "inspect", name,
             "--format", "{{json .HostConfig}}"], timeout=30)
    if cp.returncode != 0:
        return None
    return json.loads(cp.stdout.strip().splitlines()[-1])


def main():
    ap = argparse.ArgumentParser(description="Verify Docker isolation end-to-end")
    ap.add_argument("--config", default="config-miniapp.yaml")
    args = ap.parse_args()

    cfg_path = args.config if os.path.isabs(args.config) else os.path.join(ROOT, args.config)
    cfg = load_config(cfg_path)
    iso = cfg.setdefault("isolation", {})
    forced = iso.get("mode") != "docker"
    iso["mode"] = "docker"  # the test MUST exercise the docker path

    print("Sec Docker isolation check")
    print("  profile : %s (%s)" % (cfg.get("profile"), args.config))
    print("  image   : %s" % iso.get("image"))
    if forced:
        print("  mode    : docker (forced for this test; config value ignored)")
    print()

    if not docker_available():
        db = docker_bin()
        record("docker CLI + daemon reachable", False, "CLI: %s" % db)
        print("\nVerdict: FAIL - start Docker Desktop and re-run.")
        sys.exit(2)
    cp = sh([docker_bin(), "info", "--format", "{{.ServerVersion}} "
             "{{.OperatingSystem}}"], timeout=15)
    record("docker CLI + daemon reachable", True,
           "server %s" % cp.stdout.strip().splitlines()[-1].strip() if cp.stdout else "")

    workdir = tempfile.mkdtemp(prefix="redblue-iso-check-")
    services = None
    try:
        shutil.copytree(os.path.join(ROOT, cfg["target_dir"]),
                        os.path.join(workdir, "target"))
        services = DockerServices(cfg, os.path.join(workdir, "target"),
                                  os.path.join(workdir, "target.log"))
        t0 = time.time()
        services.start_all()
        record("services healthy in containers",
               True, "startup %.1fs (%d service(s))"
               % (time.time() - t0, len(cfg["services"])))

        names = {key: name for key, (name, _cid) in services.containers.items()}
        names["trusted-runner"] = services.runner
        net_info = json.loads(sh([docker_bin(), "network", "inspect", services.net]).stdout)[0]
        record("network internal and gateway isolated",
               net_info.get("Internal") is True and not net_info.get("EnableIPv6") and net_info.get("Options", {}).get(
                    "com.docker.network.bridge.gateway_mode_ipv4") == "isolated")
        for key, name in names.items():
            cp = sh([docker_bin(), "inspect", name], timeout=30)
            info = json.loads(cp.stdout)[0]
            hc = info["HostConfig"]
            limits_ok = (hc.get("CapDrop") == ["ALL"] and
                         hc.get("Memory") == 512 * 1024 * 1024 and
                         hc.get("NanoCpus") == int(float(iso.get("cpus", 1.0)) * 1e9) and
                         hc.get("PidsLimit") == int(iso.get("pids_limit", 256)) and
                         any("no-new-privileges" in str(o) for o in hc.get("SecurityOpt") or []))
            record("limits applied (" + key + ")", limits_ok)
            record("no published ports (" + key + ")", not hc.get("PortBindings"))
            record("only private network (" + key + ")",
                   set(info["NetworkSettings"]["Networks"]) == {services.net})
            if key == "trusted-runner":
                mounts = {m["Destination"]: m["RW"] for m in info["Mounts"] if m["Type"] == "bind"}
                record("runner read-only trusted mounts",
                       mounts == {"/trusted/tests": False, "/trusted/checks": False}
                       and hc.get("ReadonlyRootfs") is True)
        ok, out = testing.run_functional(cfg)
        record("functional suite from trusted runner", ok, out)
        # Direct IP test does not depend on DNS. A docker CLI failure is NOT a pass.
        probe = """import socket
try:
    with socket.create_connection(('1.1.1.1',443),timeout=5): pass
except OSError:
    print('BLOCKED')
else:
    print('REACHABLE')
"""
        cp = sh([docker_bin(), "exec", services.runner, "python3", "-I", "-c", probe], timeout=20)
        record("direct internet TCP blocked", cp.returncode == 0 and cp.stdout.strip() == "BLOCKED",
               (cp.stdout + cp.stderr).strip()[-200:])
        probe = """import socket
try:
    socket.getaddrinfo('example.com',443)
except OSError:
    print('BLOCKED')
else:
    print('RESOLVED')
"""
        cp = sh([docker_bin(), "exec", services.runner, "python3", "-I", "-c", probe], timeout=20)
        record("external DNS blocked", cp.returncode == 0 and cp.stdout.strip() == "BLOCKED",
               (cp.stdout + cp.stderr).strip()[-200:])
    except Exception as e:
        record("isolation stack came up", False,
               "%s: %s" % (type(e).__name__, str(e)[:200]))
    finally:
        if services:
            try:
                services.stop_all()
            except Exception:
                pass
        shutil.rmtree(workdir, ignore_errors=True)

    print("\nSummary:")
    for name, ok, _d in RESULTS:
        print("  %-4s %s" % ("PASS" if ok else "FAIL", name))
    ok = all(ok for _n, ok, _d in RESULTS)
    print("\nVerdict: %s" % ("PASS - Docker isolation works as configured"
                             if ok else "FAIL - see the lines above"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
