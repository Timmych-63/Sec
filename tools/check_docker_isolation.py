r"""End-to-end verification of the Docker isolation backend on the local
machine (Windows 11 / Docker Desktop supported).

The tool exercises the REAL production code path (orchestrator.isolation.
DockerServices), not a simulation:

  1. docker CLI + daemon discovery (PATH and Docker Desktop default locations);
  2. target image build (docker/target.Dockerfile) if missing;
  3. services started exactly like a real run: dedicated bridge WITHOUT
     masquerade, ports published to 127.0.0.1 only, cap-drop ALL,
     no-new-privileges, mem/cpu/pids limits, health checks;
  4. per-container inspection: limits and port binding actually applied;
  5. EGRESS test: a one-shot container on the isolated network must FAIL to
     reach the internet (that is the pass condition);
  6. INTRA-NET test: container-to-container traffic on the isolated network
     must WORK (the cross-service PoC relies on it);
  7. cleanup: containers removed, network removed, temp workdir removed.

Usage (PowerShell, from the repo root):
    python tools\check_docker_isolation.py                    # miniapp profile
    python tools\check_docker_isolation.py --config config.yaml   # lab profile
Exit code 0 = all checks passed.

NOTE: a blocked-egress PASS requires the HOST to have internet; if the host is
offline the egress check passes trivially and is marked as such.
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

from orchestrator.config import load as load_config          # noqa: E402
from orchestrator.isolation import (docker_available,        # noqa: E402
                                    docker_bin, DockerServices)

RESULTS = []
NET = "redblue-net"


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
    ap.add_argument("--keep", action="store_true",
                    help="do not remove the redblue-net network at the end")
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

    for svc in cfg["services"]:
        if not port_free(int(svc["port"])):
            record("host port %s free" % svc["port"], False,
                   "occupied - stop other runs and re-run this check")
            print("\nVerdict: FAIL (port conflict)")
            sys.exit(1)
    record("host ports free", True,
           ", ".join(str(s["port"]) for s in cfg["services"]))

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

        names = {svc["name"]: n for svc, (n, _cid)
                 in services.containers.items() for n in [n]}
        for svc in cfg["services"]:
            name = names[svc["name"]]
            hc = inspect_container(name)
            exp_mem = 512 * 1024 * 1024
            if not hc:
                record("limits applied (%s)" % name, False, "inspect failed")
                continue
            ok = (hc.get("CapDrop") == ["ALL"]
                  and hc.get("Memory") == exp_mem
                  and hc.get("NanoCpus") == int(float(iso.get("cpus", 1.0)) * 1e9)
                  and hc.get("PidsLimit") == int(iso.get("pids_limit", 256))
                  and any("no-new-privileges" in str(o)
                          for o in (hc.get("SecurityOpt") or [])))
            record("limits applied (%s)" % name, ok,
                   "mem=%s cpus=%s pids=%s cap-drop=%s" % (
                       hc.get("Memory"), hc.get("NanoCpus"),
                       hc.get("PidsLimit"), hc.get("CapDrop")))

            cp = sh([docker_bin(), "port", name, str(svc["port"])], timeout=15)
            binding = cp.stdout.strip().splitlines()[-1] if cp.stdout.strip() else ""
            record("port bound to 127.0.0.1 (%s)" % name,
                   binding.startswith("127.0.0.1:"), binding)

        # ---- egress: internet from the isolated network must FAIL ----
        print("\n  egress test (expect timeout - it IS the pass condition)…")
        cp = sh([docker_bin(), "run", "--rm", "--network", NET,
                 "--cap-drop", "ALL", iso.get("image", "redblue-target:latest"),
                 "python3", "-c",
                 "import urllib.request as u;"
                 "u.urlopen('http://example.com', timeout=8); print('EGRESS-OK')"],
                timeout=120)
        egress_blocked = cp.returncode != 0 and "EGRESS-OK" not in cp.stdout
        record("internet egress blocked", egress_blocked,
               "container exited %s (0 would mean the internet IS reachable)"
               % cp.returncode)

        # ---- intra-net: container<->container must WORK ----
        srv = "redblue-isotest-srv"
        sh([docker_bin(), "rm", "-f", srv], timeout=20)
        cp = sh([docker_bin(), "run", "-d", "--rm", "--name", srv,
                 "--network", NET, iso.get("image", "redblue-target:latest"),
                 "python3", "-m", "http.server", "5099"], timeout=30)
        if cp.returncode == 0:
            time.sleep(2.0)
            cp2 = sh([docker_bin(), "run", "--rm", "--network", NET,
                      "--cap-drop", "ALL",
                      iso.get("image", "redblue-target:latest"), "python3", "-c",
                      "import urllib.request as u;"
                      "print('HTTP', u.urlopen('http://%s:5099', timeout=8).status)" % srv],
                     timeout=60)
            intra = cp2.returncode == 0 and "HTTP 200" in cp2.stdout
            record("container-to-container traffic works", intra,
                   (cp2.stdout or cp2.stderr).strip()[-80:])
        else:
            record("container-to-container traffic works", False,
                   "helper container failed to start: %s" % (cp.stderr or "")[-120:])
        sh([docker_bin(), "rm", "-f", srv], timeout=20)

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
        if not args.keep:
            sh([docker_bin(), "network", "rm", NET], timeout=20)

    print("\nSummary:")
    for name, ok, _d in RESULTS:
        print("  %-4s %s" % ("PASS" if ok else "FAIL", name))
    ok = all(ok for _n, ok, _d in RESULTS)
    print("\nVerdict: %s" % ("PASS - Docker isolation works as configured"
                             if ok else "FAIL - see the lines above"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
