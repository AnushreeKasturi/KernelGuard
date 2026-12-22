
import json
import ipaddress
import os


class PolicyError(Exception):
    """Raised when a security policy is invalid."""
    pass


class SecurityPolicy:
    def __init__(self, data):
        self.data = data
        self.validate()

    @classmethod
    def load(cls, file_path):
        """Load a security policy from a JSON file."""
        try:
            with open(file_path, "r", encoding="utf-8") as file:
                data = json.load(file)

        except FileNotFoundError as exc:
            raise PolicyError(
                f"Policy file not found: {file_path}"
            ) from exc

        except json.JSONDecodeError as exc:
            raise PolicyError(
                f"Invalid JSON: {exc}"
            ) from exc

        except OSError as exc:
            raise PolicyError(
                f"Unable to read policy file: {exc}"
            ) from exc

        return cls(data)

    def validate(self):
        """Validate policy structure and values."""

        if not isinstance(self.data, dict):
            raise PolicyError("Policy must be a JSON object")

        if set(self.data) != {"network", "filesystem"}:
            raise PolicyError(
                "Policy must contain network and filesystem sections"
            )

        for section in ("network", "filesystem"):
            rules = self.data[section]

            if not isinstance(rules, dict):
                raise PolicyError(f"{section} must be an object")

            if set(rules) != {"default", "allow", "deny"}:
                raise PolicyError(
                    f"{section} must contain default, allow and deny"
                )

            if rules["default"] not in ("allow", "deny"):
                raise PolicyError(
                    f"{section}.default must be allow or deny"
                )

            for key in ("allow", "deny"):
                values = rules[key]

                if not isinstance(values, list):
                    raise PolicyError(
                        f"{section}.{key} must be a list"
                    )

                if not all(
                    isinstance(value, str) and value.strip()
                    for value in values
                ):
                    raise PolicyError(
                        f"{section}.{key} must contain non-empty strings"
                    )

        # Validate IP addresses and network ranges.
        for key in ("allow", "deny"):
            for value in self.data["network"][key]:
                try:
                    ipaddress.ip_network(value, strict=False)
                except ValueError as exc:
                    raise PolicyError(
                        f"Invalid IP address or network: {value}"
                    ) from exc

        # Validate filesystem paths.
        for key in ("allow", "deny"):
            for value in self.data["filesystem"][key]:
                try:
                    os.path.abspath(value)
                except (OSError, ValueError) as exc:
                    raise PolicyError(
                        f"Invalid filesystem path: {value}"
                    ) from exc

        return True

    def check_ip(self, address):
        """Return allow or deny for an IP address."""

        try:
            ip = ipaddress.ip_address(address)
        except (ValueError, TypeError) as exc:
            raise PolicyError(
                f"Invalid IP address: {address}"
            ) from exc

        rules = self.data["network"]

        # Deny rules take priority.
        for value in rules["deny"]:
            if ip in ipaddress.ip_network(value, strict=False):
                return "deny"

        for value in rules["allow"]:
            if ip in ipaddress.ip_network(value, strict=False):
                return "allow"

        return rules["default"]

    def check_path(self, path):
        """Return allow or deny for a filesystem path."""

        if not isinstance(path, (str, os.PathLike)):
            raise PolicyError("Filesystem path must be a string or path-like value")

        try:
            target = os.path.realpath(os.path.abspath(path))
        except (OSError, ValueError, TypeError) as exc:
            raise PolicyError(
                f"Invalid filesystem path: {path}"
            ) from exc

        rules = self.data["filesystem"]

        def matches(configured):
            base = os.path.realpath(os.path.abspath(configured))

            try:
                return os.path.commonpath(
                    [target, base]
                ) == base
            except ValueError:
                return False

        # Deny rules take priority.
        for value in rules["deny"]:
            if matches(value):
                return "deny"

        for value in rules["allow"]:
            if matches(value):
                return "allow"

        return rules["default"]
