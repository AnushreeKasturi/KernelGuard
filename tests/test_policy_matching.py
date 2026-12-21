
import unittest

from kernelguard.policy import SecurityPolicy


class TestPolicyMatching(unittest.TestCase):

    def setUp(self):
        self.data = {
            "network": {
                "default": "deny",
                "allow": [
                    "127.0.0.1",
                    "192.168.1.0/24"
                ],
                "deny": [
                    "192.168.1.100"
                ]
            },
            "filesystem": {
                "default": "deny",
                "allow": [
                    "/tmp/safe"
                ],
                "deny": [
                    "/tmp/safe/private",
                    "/etc/shadow"
                ]
            }
        }

        self.policy = SecurityPolicy(self.data)

    # Network matching tests

    def test_exact_ip_match(self):
        self.assertEqual(
            self.policy.check_ip("127.0.0.1"), "allow"
        )

    def test_cidr_ip_match(self):
        self.assertEqual(
            self.policy.check_ip("192.168.1.50"), "allow"
        )

    def test_ip_outside_cidr(self):
        self.assertEqual(
            self.policy.check_ip("192.168.2.50"), "deny"
        )

    def test_deny_rule_overrides_allow_rule(self):
        self.assertEqual(
            self.policy.check_ip("192.168.1.100"), "deny"
        )

    def test_unlisted_ip_uses_default(self):
        self.assertEqual(
            self.policy.check_ip("8.8.8.8"), "deny"
        )

    # Filesystem matching tests

    def test_allowed_directory(self):
        self.assertEqual(
            self.policy.check_path("/tmp/safe/file.txt"), "allow"
        )

    def test_exact_allowed_directory(self):
        self.assertEqual(
            self.policy.check_path("/tmp/safe"), "allow"
        )

    def test_denied_directory(self):
        self.assertEqual(
            self.policy.check_path("/tmp/safe/private"), "deny"
        )

    def test_denied_file_inside_directory(self):
        self.assertEqual(
            self.policy.check_path("/tmp/safe/private/secret.txt"), "deny"
        )

    def test_sensitive_file_denied(self):
        self.assertEqual(
            self.policy.check_path("/etc/shadow"), "deny"
        )

    def test_unlisted_path_uses_default(self):
        self.assertEqual(
            self.policy.check_path("/home/user/document.txt"), "deny"
        )

    def test_similar_directory_name_not_allowed(self):
        self.assertEqual(
            self.policy.check_path("/tmp/safe-backup/file.txt"), "deny"
        )


if __name__ == "__main__":
    unittest.main()

