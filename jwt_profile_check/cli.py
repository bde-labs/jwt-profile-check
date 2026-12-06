"""Command-line interface for offline JWT checks."""
import argparse
import json
import sys
from typing import BinaryIO, Callable, Optional, Sequence, TextIO

from .policy import PolicyError, load_policy
from .rules import MAX_LEEWAY, check_token, result_of


class UsageError(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # Preserve an escaped control character without exposing argument values.
        detail = "invalid arguments\n" if "\n" in message else "invalid arguments"
        raise UsageError(detail)

    def exit(self, status: int = 0, message: Optional[str] = None) -> None:
        raise UsageError("invalid arguments")


def _parser() -> Parser:
    parser = Parser(add_help=False, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", parser_class=Parser)
    check = commands.add_parser("check", add_help=False, allow_abbrev=False)
    check.add_argument("token_file", nargs="?")
    check.add_argument("--policy")
    check.add_argument("--now")
    check.add_argument("--leeway", default="0")
    check.add_argument("--json", action="store_true")
    check.add_argument("--strict", action="store_true")
    return parser


def _digits(value: str, limit: int) -> bool:
    return 1 <= len(value) <= limit and all("0" <= char <= "9" for char in value)


def _read(path: str, kind: str, opener: Callable[..., BinaryIO]) -> str:
    try:
        with opener(path, "rb") as handle:
            data = handle.read(65537)
    except OSError:
        raise UsageError("cannot read the %s file" % kind)
    if len(data) > 65536:
        raise UsageError("the %s file is larger than 65536 bytes" % kind)
    try:
        text = data.decode("ascii" if kind == "token" else "utf-8")
    except UnicodeDecodeError:
        raise UsageError("the %s file is not %s" % (kind, "ASCII" if kind == "token" else "UTF-8"))
    if kind == "token":
        text = text.strip(" \t\r\n")
        if not text:
            raise UsageError("the token file is empty")
    return text


def main(argv: Optional[Sequence[str]] = None, stdout: Optional[TextIO] = None,
         stderr: Optional[TextIO] = None, opener: Callable[..., BinaryIO] = open) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if stdout is None:
        stdout = sys.stdout
    if stderr is None:
        stderr = sys.stderr
    try:
        args = _parser().parse_args(argv)
        if args.command is None:
            raise UsageError("a command is required: check")
        if args.token_file is None:
            raise UsageError("TOKEN_FILE is required")
        if args.policy is None:
            raise UsageError("--policy is required")
        if args.now is None:
            raise UsageError("--now is required")
        if not _digits(args.now, 12):
            raise UsageError("--now must be a whole number of seconds (1 to 12 digits)")
        if not _digits(args.leeway, 3) or int(args.leeway) > MAX_LEEWAY:
            raise UsageError("--leeway must be a whole number from 0 to 300")
        text = _read(args.token_file, "token", opener)
        policy_text = _read(args.policy, "policy", opener)
        try:
            policy = load_policy(policy_text)
        except PolicyError as exc:
            raise UsageError("policy: %s" % exc)
        findings = check_token(text, policy, int(args.now), int(args.leeway))
        result = result_of(findings, args.strict)
        errors = sum(f.severity == "error" for f in findings)
        warnings = sum(f.severity == "warning" for f in findings)
        if args.json:
            document = {"findings": [f._asdict() for f in findings], "result": result,
                        "summary": {"errors": errors, "warnings": warnings}}
            stdout.write(json.dumps(document, sort_keys=True) + "\n")
        else:
            for finding in findings:
                stdout.write("%s %s: %s\n" % finding)
            stdout.write("result: %s\nsummary: %d errors, %d warnings\n" % (result, errors, warnings))
        return 0 if result == "pass" else 1
    except UsageError as exc:
        stderr.write("jwt-profile-check: error: %s\n" % json.dumps(str(exc))[1:-1])
        return 2


if __name__ == "__main__":
    sys.exit(main())
