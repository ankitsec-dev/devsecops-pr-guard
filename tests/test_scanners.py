import json
import unittest
from unittest.mock import Mock

import requests
from test_flow import response

from pr_guard.scanners.dependencies import DependencyScanner, parse_packages
from pr_guard.scanners.osv import OsvClient, Package
from pr_guard.scanners.sast import SastScanner
from pr_guard.scanners.secrets import SecretScanner


def new_file(path, source):
    lines = source.splitlines()
    added = "\n".join("+" + line for line in lines)
    return (
        f"diff --git a/{path} b/{path}\n--- /dev/null\n+++ b/{path}\n"
        f"@@ -0,0 +1,{len(lines)} @@\n{added}\n"
    )


class SecretTests(unittest.TestCase):
    def test_provider_patterns_entropy_and_redaction(self):
        aws_id = "AKIA" + "1A2B3C4D5E6F7G8H"
        aws_secret = "aB3dE6gH9jK2mN5pR8sT1uV4wX7yZ0cD3fG6hI9k"
        github_token = "ghp_" + ("aB3dE6fG9hI2" * 3)
        token = "tK7d4pFn6Xx1CqR8z"
        password = "R3dF0x!Puzzle"
        patch = new_file(
            "example.env",
            "\n".join(
                [
                    f"AWS_ACCESS_KEY_ID={aws_id}",
                    f"AWS_SECRET_ACCESS_KEY={aws_secret}",
                    f"GITHUB_TOKEN={github_token}",
                    f"AUTH_TOKEN={token}",
                    f"DB_PASSWORD={password}",
                    "TOKEN=aaaaaaaaaaaaaaaa",
                    "PASSWORD=changeme",
                    "PASSWORD=${DB_PASSWORD}",
                ]
            ),
        )
        result = SecretScanner().scan(patch)
        self.assertEqual(
            {finding.label: finding.matches for finding in result.findings},
            {
                "AWS access key ID": 1,
                "AWS secret access key": 1,
                "Provider access token": 1,
                "Potential hardcoded password": 1,
                "Potential high-entropy token": 1,
            },
        )
        for secret in (aws_id, aws_secret, github_token, token, password):
            self.assertNotIn(secret, repr(result))


class DependencyTests(unittest.TestCase):
    def test_exact_versions_across_manifest_formats(self):
        requirements, partial = parse_packages(
            "requirements-dev.txt",
            """Some_Package[x]==1.2.3 \\
    --hash=sha256:deadbeef
Other>=2
Source @ https://example.org/source.tar.gz
""",
        )
        self.assertEqual(requirements, {Package("PyPI", "some-package", "1.2.3")})
        self.assertTrue(partial)
        npm = {
            "packages": {
                "": {"version": "1.0.0"},
                "node_modules/@scope/package": {"version": "2.1.0"},
                "node_modules/outer/node_modules/inner": {"version": "1.2.3-beta.1"},
            }
        }
        self.assertEqual(
            parse_packages("package-lock.json", json.dumps(npm)),
            (
                {
                    Package("npm", "@scope/package", "2.1.0"),
                    Package("npm", "inner", "1.2.3-beta.1"),
                },
                False,
            ),
        )
        manifest = '[project]\ndependencies = ["demo==2.0", "other>=1"]'
        self.assertEqual(
            parse_packages("pyproject.toml", manifest), ({Package("PyPI", "demo", "2.0")}, True)
        )

    def test_osv_pagination_alias_deduplication_and_withdrawn_record(self):
        session = Mock(spec=requests.Session)
        session.request.side_effect = [
            response(
                200,
                {
                    "results": [
                        {"vulns": [{"id": "CVE-2099-1234"}], "next_page_token": "more"},
                    ]
                },
            ),
            response(
                200, {"results": [{"vulns": [{"id": "GHSA-demo-one"}, {"id": "GHSA-demo-two"}]}]}
            ),
            response(200, {"aliases": ["CVE-2099-1234"]}),
            response(200, {"withdrawn": "2099-01-01T00:00:00Z"}),
        ]
        result = DependencyScanner(osv=OsvClient(session)).scan(
            new_file("requirements.txt", "demo==1")
        )
        self.assertEqual(
            [(item.label, item.matches) for item in result.findings], [("CVE-2099-1234", 1)]
        )
        self.assertEqual(result.notes, ())
        self.assertEqual(
            session.request.call_args_list[1].kwargs["json"]["queries"][0]["page_token"], "more"
        )

    def test_api_failure_reports_partial_coverage(self):
        session = Mock(spec=requests.Session)
        session.request.return_value = response(503, {})
        result = DependencyScanner(osv=OsvClient(session)).scan(
            new_file("requirements.txt", "demo==1")
        )
        self.assertEqual(result.findings, ())
        self.assertIn("OSV lookup incomplete", result.notes)


class SastTests(unittest.TestCase):
    def test_uses_ast_and_resolves_subprocess_import_aliases(self):
        source = """import subprocess as sp
from subprocess import run as invoke
from builtins import exec as execute
sp.run("command", shell=True)
invoke("command", shell=True)
execute(source)
sp.run(["command"], shell=False)
message = 'eval(value)'
# exec(data)
"""
        result = SastScanner().scan(new_file("example.py", source))
        self.assertEqual(
            {item.label: item.matches for item in result.findings},
            {
                "Use of subprocess with shell=True": 2,
                "Use of exec()": 1,
            },
        )

    def test_only_calls_intersecting_added_lines_in_existing_file(self):
        patch = """diff --git a/example.py b/example.py
--- a/example.py
+++ b/example.py
@@ -3,3 +3,3 @@
 subprocess.run(
-    "command", shell=False
+    "command", shell=True
 )
"""
        read = Mock(
            return_value="import subprocess\neval(value)\nsubprocess.run(\n"
            '    "command", shell=True\n)\n'
        )
        result = SastScanner(read).scan(patch)
        read.assert_called_once_with("example.py")
        self.assertEqual(
            [(item.label, item.matches) for item in result.findings],
            [("Use of subprocess with shell=True", 1)],
        )

    def test_unparseable_source_is_reported(self):
        result = SastScanner().scan(new_file("example.py", "eval("))
        self.assertFalse(result.findings)
        self.assertIn("1 Python file(s) could not be read or parsed", result.notes)
