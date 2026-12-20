
import unittest

from kernelguard.policy import SecurityPolicy, PolicyError


class TestPolicyValidation(unittest.TestCase):

    def setUp(self):
        self.valid_policy = {
            "network": {
                "default": "deny",
                "allow": ["127.0.0.1"],
                "deny": []
            },
            "filesystem": {
                "default": "allow",
                "allow": ["/tmp/safe"],
                "deny": []
            }
        }

    def test_valid_policy(self):
        policy = SecurityPolicy(self.valid_policy)
        self.assertIsInstance(policy, SecurityPolicy)

    def test_missing_network_section(self):
        data = self.valid_policy.copy()
        del data["network"]

        with self.assertRaises(PolicyError):
            SecurityPolicy(data)

    def test_missing_filesystem_section(self):
        data = self.valid_policy.copy()
        del data["filesystem"]

        with self.assertRaises(PolicyError):
            SecurityPolicy(data)

    def test_invalid_network_default(self):
        data = {
            **self.valid_policy,
            "network": {
                "default": "block",
                "allow": [],
                "deny": []
            }
        }

        with self.assertRaises(PolicyError):
            SecurityPolicy(data)

    def test_invalid_filesystem_default(self):
        data = {
            **self.valid_policy,
            "filesystem": {
                "default": "block",
                "allow": [],
                "deny": []
            }
        }

        with self.assertRaises(PolicyError):
            SecurityPolicy(data)

    def test_invalid_ip_in_allow_list(self):
        data = {
            **self.valid_policy,
            "network": {
                "default": "deny",
                "allow": ["invalid-ip"],
                "deny": []
            }
        }

        with self.assertRaises(PolicyError):
            SecurityPolicy(data)

    def test_invalid_ip_in_deny_list(self):
        data = {
            **self.valid_policy,
            "network": {
                "default": "deny",
                "allow": [],
                "deny": ["invalid-ip"]
            }
        }

        with self.assertRaises(PolicyError):
            SecurityPolicy(data)

    def test_invalid_filesystem_path_type(self):
        data = {
            **self.valid_policy,
            "filesystem": {
                "default": "allow",
                "allow": [123],
                "deny": []
            }
        }

        with self.assertRaises(PolicyError):
            SecurityPolicy(data)

    def test_invalid_allow_list_type(self):
        data = {
            **self.valid_policy,
            "network": {
                "default": "deny",
                "allow": "127.0.0.1",
                "deny": []
            }
        }

        with self.assertRaises(PolicyError):
            SecurityPolicy(data)


if __name__ == "__main__":
    unittest.main()
