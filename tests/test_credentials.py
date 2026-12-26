import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from pr_guard.github import AppCredentials

KEY_ENV = "GITHUB_APP_PRIVATE_KEY"


def to_pem(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


class AppCredentialsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inline_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.file_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.inline_pem = to_pem(cls.inline_key).decode("ascii")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.key_path = Path(directory.name) / "test.pem"
        self.key_path.write_bytes(to_pem(self.file_key))

        env = patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(KEY_ENV, None)

    def load_credentials(self):
        return AppCredentials.load("12345", "seclock[bot]", str(self.key_path))

    def assert_loaded_key(self, expected):
        actual = self.load_credentials().private_key
        self.assertEqual(
            actual.public_key().public_numbers(),
            expected.public_key().public_numbers(),
        )

    def test_unset_inline_key_uses_file(self):
        self.assert_loaded_key(self.file_key)

    def test_blank_inline_key_uses_file(self):
        os.environ[KEY_ENV] = "   "
        self.assert_loaded_key(self.file_key)

    def test_multiline_inline_key_takes_priority(self):
        os.environ[KEY_ENV] = self.inline_pem
        self.assert_loaded_key(self.inline_key)

    def test_inline_key_accepts_escaped_newlines(self):
        os.environ[KEY_ENV] = self.inline_pem.replace("\n", "\\n")
        self.assert_loaded_key(self.inline_key)

    def test_invalid_inline_key_is_rejected_without_exposing_its_value(self):
        os.environ[KEY_ENV] = "invalid-test-key"
        with self.assertRaises(ValueError) as raised:
            self.load_credentials()
        message = str(raised.exception)
        self.assertIn(KEY_ENV, message)
        self.assertNotIn("invalid-test-key", message)
