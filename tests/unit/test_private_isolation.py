import sys
import unittest
from pathlib import Path
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from orchestrator.config import load
from orchestrator import isolation, testing
from orchestrator.trusted_runner import trusted_command

class PrivateIsolationTests(unittest.TestCase):
    def setUp(self):
        self.cfg = load(str(ROOT / "config-miniapp.yaml"))
        self.cfg["_docker_runner"] = "test-runner"

    def test_local_url_routes_inside(self):
        cmd = testing.build_cmd(self.cfg)
        result = trusted_command(self.cfg, cmd)
        self.assertEqual(result[1:5], ["exec", "test-runner", "python3", "-I"])
        self.assertIn("/trusted/tests/functional_miniapp.py", result)
        self.assertIn("http://redblue-miniapp:5055", result)

    def test_external_url_rejected(self):
        cmd = testing.build_cmd(self.cfg)
        cmd[-1] = "http://example.com:5055"
        with self.assertRaises(ValueError):
            trusted_command(self.cfg, cmd)

    def test_missing_runner_fails_closed(self):
        del self.cfg["_docker_runner"]
        with self.assertRaises(RuntimeError):
            trusted_command(self.cfg, testing.build_cmd(self.cfg))

    def test_auto_no_host_for_real_model(self):
        self.cfg["isolation"]["mode"] = "auto"
        with patch.object(isolation, "docker_available", return_value=False):
            with self.assertRaises(RuntimeError):
                isolation.make_services(self.cfg, "target", "log")

    def test_unique_network(self):
        a = isolation.DockerServices(self.cfg, "target", "log")
        b = isolation.DockerServices(self.cfg, "target", "log")
        self.assertNotEqual(a.net, b.net)

    def test_miniapp_check_args(self):
        self.assertEqual(self.cfg["check_args_docker"], {"--app": "app"})

if __name__ == "__main__":
    unittest.main(verbosity=2)
