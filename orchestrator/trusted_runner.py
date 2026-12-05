"""Route only repository-owned, prewritten checks to the isolated test runner."""
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .isolation import docker_bin

ROOT = Path(__file__).resolve().parent.parent


def trusted_command(cfg, cmd):
    runner = cfg.get("_docker_runner")
    if not runner:
        if (cfg.get("isolation") or {}).get("mode") == "docker":
            raise RuntimeError("isolated test runner is not active")
        return cmd
    script = Path(cmd[1]).resolve()
    rel = script.relative_to(ROOT)
    if len(rel.parts) != 2 or rel.parts[0] not in ("tests", "checks") or script.suffix != ".py":
        raise ValueError("only prewritten repo test scripts are permitted")
    aliases = {"redblue-" + s["name"]: int(s["port"]) for s in cfg["services"]}
    ports = {port: alias for alias, port in aliases.items()}
    argv = []
    for arg in cmd[2:]:
        if arg.startswith(("http://", "https://")):
            u = urlsplit(arg)
            if u.scheme != "http" or u.username or u.password:
                raise ValueError("only internal HTTP target URLs are permitted")
            if u.hostname in ("127.0.0.1", "localhost") and u.port in ports:
                arg = urlunsplit((u.scheme, "%s:%d" % (ports[u.port], u.port),
                                  u.path, u.query, u.fragment))
            elif u.hostname not in aliases or aliases[u.hostname] != u.port:
                raise ValueError("URL outside configured lab services")
        argv.append(arg)
    return [docker_bin(), "exec", runner,
            "python3", "-I", "/trusted/" + rel.as_posix()] + argv
