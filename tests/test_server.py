import os
import unittest
from unittest.mock import patch

from pr_guard import server


class ServerTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("PR_GUARD_HOST", None)
        os.environ.pop("PORT", None)

    def test_local_defaults(self):
        self.assertEqual(server.bind_address(), ("127.0.0.1", 8000))

    def test_cloud_startup(self):
        os.environ["PR_GUARD_HOST"] = "0.0.0.0"
        os.environ["PORT"] = "10000"
        with patch.object(server.uvicorn, "run") as run:
            server.main()
            run.assert_called_once_with(
                "pr_guard.webhook:create_app",
                factory=True,
                host="0.0.0.0",
                port=10000,
            )

    def test_blank_host_is_rejected(self):
        os.environ["PR_GUARD_HOST"] = "   "
        with self.assertRaisesRegex(ValueError, "PR_GUARD_HOST"):
            server.bind_address()

    def test_invalid_ports_are_rejected(self):
        for port in ("", "abc", "-1", "0", "65536"):
            with self.subTest(port=port):
                os.environ["PORT"] = port
                with self.assertRaisesRegex(ValueError, "PORT"):
                    server.bind_address()
