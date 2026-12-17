
import unittest

from kernelguard.cli import create_parser


class TestKernelGuardCLI(unittest.TestCase):

    def setUp(self):
        self.parser = create_parser()

    def test_run_command(self):
        args = self.parser.parse_args([
            "run", "untrusted.py"
        ])

        self.assertEqual(args.command, "run")
        self.assertEqual(args.script, "untrusted.py")

    def test_policy_argument(self):
        args = self.parser.parse_args([
            "run", "untrusted.py",
            "--policy", "policies/allow-only-localhost.json"
        ])

        self.assertEqual(
            args.policy,
            "policies/allow-only-localhost.json"
        )

    def test_block_network_argument(self):
        args = self.parser.parse_args([
            "run", "untrusted.py", "--block-network"
        ])

        self.assertTrue(args.block_network)

    def test_block_filesystem_argument(self):
        args = self.parser.parse_args([
            "run", "untrusted.py", "--block-filesystem"
        ])

        self.assertTrue(args.block_filesystem)

    def test_isolation_argument(self):
        args = self.parser.parse_args([
            "run", "untrusted.py", "--isolation", "pid"
        ])

        self.assertEqual(args.isolation, "pid")


if __name__ == "__main__":
    unittest.main()
