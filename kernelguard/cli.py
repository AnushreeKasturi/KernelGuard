
import argparse
import sys
from pathlib import Path

from .daemon import KernelGuardDaemon, DaemonError
from .policy import SecurityPolicy, PolicyError


# ANSI terminal colors (no external package required)
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"


def display_event(event):
    """Display daemon events with readable colors."""
    action = str(event.action).upper()

    if "BLOCK" in action:
        color = RED
        label = "BLOCKED"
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
        help="Request network blocking"
    )

    run_parser.add_argument(
        "--block-filesystem",
        action="store_true",
        help="Request filesystem blocking"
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

    if args.policy:
        try:
            policy = SecurityPolicy.load(args.policy)
            print(f"{GREEN}[OK] Policy loaded and validated{RESET}")
        except PolicyError as exc:
            print(f"{RED}[POLICY ERROR] {exc}{RESET}", file=sys.stderr)
            return 1

    if args.block_network or args.block_filesystem:
        print(
            f"{YELLOW}[NOTICE] Blocking flags accepted. "
            "Kernel enforcement requires policy-map integration "
            "with the daemon and eBPF code.{RESET}"
        )

    command = [sys.executable, str(script.resolve())]

    try:
        print(f"{CYAN}[INFO] Starting KernelGuard...{RESET}")

        with KernelGuardDaemon(on_event=display_event) as daemon:
            exit_code = daemon.run_target(
                command,
                isolation=args.isolation
            )

        if exit_code == 0:
            print(f"{GREEN}[OK] Script completed{RESET}")
        else:
            print(
                f"{YELLOW}[ALERT] Script exited with code {exit_code}{RESET}"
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

