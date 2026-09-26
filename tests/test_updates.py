from __future__ import annotations

import unittest

from secretsweep.updates import install_arguments, newer_release


class UpdateTests(unittest.TestCase):
    def test_only_strictly_newer_published_tags_are_offered(self) -> None:
        self.assertEqual(newer_release(b'{"tag_name":"v0.0.2"}', "0.0.1"), "v0.0.2")
        self.assertIsNone(newer_release(b'{"tag_name":"v0.0.1"}', "0.0.1"))
        self.assertIsNone(newer_release(b'{"tag_name":"v0.0.1"}', "0.1.0"))

    def test_untrusted_tags_and_prereleases_are_rejected(self) -> None:
        for payload in (
            b'{"tag_name":"v0.0.2; echo danger"}',
            b'{"tag_name":"v0.0.2-beta"}',
            b'{"tag_name":"v0.0.2","prerelease":true}',
            b'{"tag_name":"v0.0.2","draft":true}',
            b'{"tag_name":null}',
            b'[]',
            b'not json',
        ):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                newer_release(payload, "0.0.1")
        with self.assertRaises(ValueError):
            install_arguments("v0.0.2; echo danger")

    def test_installer_uses_fixed_repository_without_shell(self) -> None:
        self.assertEqual(
            install_arguments("v0.0.2"),
            [
                "-m", "pip", "install", "--upgrade",
                "secretsweep[gui] @ git+https://github.com/appatalks/SecretSweep.git@v0.0.2",
            ],
        )