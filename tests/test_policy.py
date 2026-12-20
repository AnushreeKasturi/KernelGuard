
import json
import tempfile
import unittest

from kernelguard.policy import SecurityPolicy, PolicyError


class TestSecurityPolicy(unittest.TestCase):

    def setUp(self):
        self.data = {
            "network": {
                "default": "deny",
                "allow": ["127.0.0.1", "::1"],
                "deny": ["192.168.1.100"]
            },
            "filesystem": {
                "default": "allow",
                "allow": ["/tmp/safe"],
                "deny": ["/etc/shadow"]
            }
        }

        self.policy = SecurityPolicy(self.data)

    def test_localhost_allowed(self):
        self.assertEqual(
            self.policy.check_ip("127.0.0.1"), "allow"
        )

    def test_external_ip_denied(self):
        self.assertEqual(
            self.policy.check_ip("8.8.8.8"), "deny"
        )

    def test_explicit_deny(self):
        self.assertEqual(
            self.policy.check_ip("192.168.1.100"), "deny"
        )

    def test_safe_path_allowed(self):
        self.assertEqual(
            self.policy.check_path("/tmp/safe/file.txt"), "allow"
        )

    def test_sensitive_path_denied(self):
        self.assertEqual(
            self.policy.check_path("/etc/shadow"), "deny"
        )

    def test_invalid_ip(self):
        with self.assertRaises(PolicyError):
            self.policy.check_ip("not-an-ip")

    def test_invalid_json_policy(self):
        with self.assertRaises(PolicyError):
            SecurityPolicy({"network": {}})

    def test_load_json_file(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8"
        ) as file:
            json.dump(self.data, file)
            file.flush()

            policy = SecurityPolicy.load(file.name)

            self.assertEqual(
                policy.check_ip("127.0.0.1"), "allow"
            )
    
    def test_ipv6_localhost_allowed(self):
        self.assertEqual(
            self.policy.check_ip("::1"), "allow"
        )

    def test_network_cidr_matching(self):
        data = {
            "network": {
                "default": "deny",
                "allow": ["192.168.1.0/24"],
                "deny": []
            },
            "filesystem": {
                "default": "allow",
                "allow": [],
                "deny": []
            }
        }

        policy = SecurityPolicy(data)

        self.assertEqual(
            policy.check_ip("192.168.1.50"), "allow"
        )

    def test_network_deny_priority(self):
        data = {
            "network": {
                "default": "deny",
                "allow": ["192.168.1.0/24"],
                "deny": ["192.168.1.100"]
            },
            "filesystem": {
                "default": "allow",
                "allow": [],
                "deny": []
            }
        }

        policy = SecurityPolicy(data)

        self.assertEqual(
            policy.check_ip("192.168.1.100"), "deny"
        )

    def test_filesystem_default_allow(self):
        self.assertEqual(
            self.policy.check_path("/home/test/file.txt"),
            "allow"
        )

    def test_filesystem_deny_priority(self):
        data = {
            "network": {
                "default": "deny",
                "allow": [],
                "deny": []
            },
            "filesystem": {
                "default": "allow",
                "allow": ["/tmp"],
                "deny": ["/tmp/private"]
            }
        }

        policy = SecurityPolicy(data)

        self.assertEqual(
            policy.check_path("/tmp/private/secret.txt"),
            "deny"
        )

    def test_invalid_ip_type(self):
        with self.assertRaises(PolicyError):
            self.policy.check_ip(None)

    def test_invalid_path_type(self):
        with self.assertRaises(PolicyError):
            self.policy.check_path(None)



if __name__ == "__main__":
    unittest.main()
