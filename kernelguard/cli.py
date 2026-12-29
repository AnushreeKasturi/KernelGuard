
import argparse
import logging
import sys
from pathlib import Path

from .daemon import KernelGuardDaemon, DaemonError
from .policy import SecurityPolicy, PolicyError


# ANSI terminal colors
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"

# Default network-deny policy
DEFAULT_NETWORK_POLICY = (
    Path(__file__).resolve().parent.parent
    / "policies"
    / "block_all_network.json"
)


def display_event(event):
    """Display daemon events with readable colors."""
    action = str(event.action).upper()

    if "BLOCK" in action:
        color = RED
        label = "BLOCK"
    else:
        color = GREEN
        label = "EVENT"

    print(f"{color}[{label}] {event}{RESET}", flush=True)


def create_parser():
    parser = argparse.ArgumentParser(
        prog="kernelguard",
        description="KernelGuard - Runtime Security Sandbox"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    run_parser = subparsers.add_parser(
        "run",
        help="Run an untrusted Python script"
    )

    run_parser.add_argument(
        "script",
        help="Python script to execute"
    )

    run_parser.add_argument(
        "--policy",
        help="Path to the JSON security policy"
    )

    run_parser.add_argument(
        "--block-network",
        action="store_true",
        help="Report network access according to a deny-network policy"
    )

    run_parser.add_argument(
        "--block-filesystem",
        action="store_true",
        help="Request filesystem policy reporting"
    )

    run_parser.add_argument(
        "--isolation",
        choices=("cgroup", "pid"),
        default="cgroup",
        help="Process isolation mode"
    )

    return parser


def run_script(args):
    script = Path(args.script)

    if not script.is_file():
        print(
            f"{RED}[ERROR] Script not found: {script}{RESET}",
            file=sys.stderr
        )
        return 1

    # Select and load the policy
    policy_path = args.policy

    if not policy_path and args.block_network:
        policy_path = str(DEFAULT_NETWORK_POLICY)

    policy = None

    if policy_path:
        try:
            policy = SecurityPolicy.load(policy_path)
            print(f"{GREEN}[OK] Policy loaded and validated{RESET}")

        except (PolicyError, OSError) as exc:
            print(
                f"{RED}[POLICY ERROR] {exc}{RESET}",
                file=sys.stderr
            )
            return 1

    command = [sys.executable, str(script.resolve())]

    try:
        print(f"{CYAN}[INFO] Starting KernelGuard...{RESET}")

        # Avoid displaying the daemon's duplicate audit-only warning.
        logging.getLogger("kernelguard.daemon").setLevel(logging.ERROR)

        with KernelGuardDaemon(on_event=display_event) as daemon:

            # Load policy rules into the kernel maps
            if policy is not None:
                daemon.load_policy(policy)

            # Display enforcement status only when a policy is loaded
            if policy is not None and not daemon.enforcing:
                print(
                    f"{YELLOW}[AUDIT-ONLY] "
                    f"{daemon.enforcement_problem}{RESET}"
                )

            # Execute the target script
            exit_code = daemon.run_target(
                command,
                isolation=args.isolation
            )

        if exit_code == 0:
            print(f"{GREEN}[OK] Script completed{RESET}")
        else:
            print(
                f"{YELLOW}[ALERT] Script exited with code "
                f"{exit_code}{RESET}"
            )

        return exit_code

    except (DaemonError, OSError, ValueError) as exc:
        print(f"{RED}[ERROR] {exc}{RESET}", file=sys.stderr)
        return 1


def main(argv=None):
    parser = create_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        return run_script(args)

    return 0


if __name__ == "__main__":
    sys.exit(main())
