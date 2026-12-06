import io
import json
import os
import subprocess
import sys
import unittest

from jwt_profile_check.cli import main

from tests.jwtkit import NOW, RFC_EXP, access_policy, b64url, base_policy, make_jwt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, "samples")
RFC_POLICY = os.path.join(SAMPLES, "rfc7519-policy.json")
ACCESS_POLICY = os.path.join(SAMPLES, "access-policy.json")


def sample(name):
    return os.path.join(SAMPLES, name)


def call(argv, files=None):
    """Run main() and return (exit code, stdout, stderr).

    files maps a path to bytes; any other path is read from disk.
    """
    stdout = io.StringIO()
    stderr = io.StringIO()
    files = files or {}

    def opener(path, mode):
        if path in files:
            data = files[path]
            if isinstance(data, Exception):
                raise data
            return io.BytesIO(data)
        return open(path, mode)

    code = main(argv, stdout=stdout, stderr=stderr, opener=opener)
    return code, stdout.getvalue(), stderr.getvalue()


class SampleTests(unittest.TestCase):
    def test_rfc7519_samples(self):
        before = str(RFC_EXP - 1)
        self.assertEqual(
            call(["check", sample("rfc7519-hs256.jwt"), "--policy", RFC_POLICY, "--now", before]),
            (0, "result: pass\nsummary: 0 errors, 0 warnings\n", ""),
        )
        self.assertEqual(
            call(["check", sample("rfc7519-hs256.jwt"), "--policy", RFC_POLICY, "--now", str(RFC_EXP)]),
            (
                1,
                "error EXPIRED: the token has expired: now is not before exp plus 0 seconds of leeway\n"
                "result: fail\nsummary: 1 errors, 0 warnings\n",
                "",
            ),
        )
        self.assertEqual(
            call(["check", sample("rfc7519-lf-signature.jwt"), "--policy", RFC_POLICY, "--now", before]),
            (
                1,
                "error BAD_SIGNATURE: the HS256 signature does not match\n"
                "result: fail\nsummary: 1 errors, 0 warnings\n",
                "",
            ),
        )
        self.assertEqual(
            call(["check", sample("rfc7519-unsecured.jwt"), "--policy", RFC_POLICY, "--now", before]),
            (
                1,
                "error ALG_NONE: alg none is not allowed by the policy (RFC 8725 Section 3.2)\n"
                "result: fail\nsummary: 1 errors, 0 warnings\n",
                "",
            ),
        )

    def test_access_samples(self):
        self.assertEqual(
            call(["check", sample("access-token.jwt"), "--policy", ACCESS_POLICY, "--now", str(NOW)]),
            (0, "result: pass\nsummary: 0 errors, 0 warnings\n", ""),
        )
        self.assertEqual(
            call(["check", sample("id-token.jwt"), "--policy", ACCESS_POLICY, "--now", str(NOW)]),
            (
                1,
                'error BAD_TYP: the typ "JWT" is not at+jwt (RFC 9068 Section 4)\n'
                'error MISSING_CLAIM: the payload has no "client_id" claim\n'
                'error MISSING_CLAIM: the payload has no "jti" claim\n'
                "warning LOOKS_LIKE_ID_TOKEN: this looks like an OpenID Connect ID token,"
                " not an access token (RFC 9068 Section 2.1)\n"
                "result: fail\nsummary: 3 errors, 1 warnings\n",
                "",
            ),
        )

    def test_samples_are_lf_only_ascii(self):
        names = sorted(os.listdir(SAMPLES))
        self.assertEqual(
            names,
            [
                "access-policy.json",
                "access-token.jwt",
                "id-token.jwt",
                "rfc7519-hs256.jwt",
                "rfc7519-lf-signature.jwt",
                "rfc7519-policy.json",
                "rfc7519-unsecured.jwt",
            ],
        )
        for name in names:
            with open(sample(name), "rb") as handle:
                data = handle.read()
            self.assertNotIn(b"\r", data, name)
            self.assertTrue(data.endswith(b"\n"), name)
            data.decode("ascii")


class OptionTests(unittest.TestCase):
    def test_json_output(self):
        code, out, err = call(
            ["check", sample("id-token.jwt"), "--policy", ACCESS_POLICY, "--now", str(NOW), "--json"]
        )
        self.assertEqual((code, err), (1, ""))
        self.assertTrue(out.endswith("}\n"))
        self.assertEqual(out.count("\n"), 1)
        document = json.loads(out)
        self.assertEqual(sorted(document), ["findings", "result", "summary"])
        self.assertEqual(document["result"], "fail")
        self.assertEqual(document["summary"], {"errors": 3, "warnings": 1})
        self.assertEqual(
            document["findings"][0],
            {"code": "BAD_TYP", "message": 'the typ "JWT" is not at+jwt (RFC 9068 Section 4)', "severity": "error"},
        )
        self.assertEqual(out, json.dumps(document, sort_keys=True) + "\n")
        code, out, err = call(
            ["check", sample("access-token.jwt"), "--policy", ACCESS_POLICY, "--now", str(NOW), "--json"]
        )
        self.assertEqual(
            (code, out, err),
            (0, '{"findings": [], "result": "pass", "summary": {"errors": 0, "warnings": 0}}\n', ""),
        )

    def test_strict(self):
        files = {
            "t": make_jwt({"alg": "RS256"}, {}, signature="c2ln").encode("ascii"),
            "p": json.dumps({"allowed_algs": ["RS256"], "keys": [{"alg": "RS256"}]}).encode("ascii"),
        }
        warning = "warning SIGNATURE_NOT_VERIFIED: the signature was not verified (this tool verifies HS256 only)\n"
        self.assertEqual(
            call(["check", "t", "--policy", "p", "--now", "1"], files),
            (0, warning + "result: pass\nsummary: 0 errors, 1 warnings\n", ""),
        )
        self.assertEqual(
            call(["check", "t", "--policy", "p", "--now", "1", "--strict"], files),
            (1, warning + "result: fail\nsummary: 0 errors, 1 warnings\n", ""),
        )

    def test_leeway_option(self):
        files = {"t": make_jwt({"alg": "HS256"}, {"exp": 100}).encode("ascii"), "p": base_policy().encode("ascii")}
        self.assertEqual(call(["check", "t", "--policy", "p", "--now", "100"], files)[0], 1)
        self.assertEqual(call(["check", "t", "--policy", "p", "--now", "100", "--leeway", "1"], files)[0], 0)
        self.assertEqual(call(["check", "t", "--policy", "p", "--now", "399", "--leeway", "300"], files)[0], 0)
        self.assertEqual(call(["check", "t", "--policy", "p", "--now", "400", "--leeway", "300"], files)[0], 1)

    def test_token_file_whitespace(self):
        text = make_jwt({"alg": "HS256"}, {})
        policy = base_policy().encode("ascii")
        for data in [text, " \t" + text + "\r\n", "\n\n" + text]:
            files = {"t": data.encode("ascii"), "p": policy}
            self.assertEqual(call(["check", "t", "--policy", "p", "--now", "1"], files)[0], 0)
        files = {"t": (text[:10] + "\n" + text[10:]).encode("ascii"), "p": policy}
        self.assertEqual(
            call(["check", "t", "--policy", "p", "--now", "1"], files),
            (
                1,
                "error BAD_BASE64URL: the header part is not unpadded base64url\n"
                "result: fail\nsummary: 1 errors, 0 warnings\n",
                "",
            ),
        )

    def test_key_is_never_printed(self):
        marker = b"MARKER-made-up-key-material-0123456789"
        key_text = b64url(marker)
        policies = [
            json.dumps({"allowed_algs": ["HS256"], "keys": [{"alg": "HS256", "k": key_text, "x": 1}]}),
            json.dumps({"allowed_algs": ["RS256"], "keys": [{"alg": "RS256", "k": key_text}]}),
            json.dumps({"allowed_algs": ["HS256"], "keys": [{"alg": "HS256", "k": key_text}]}),
        ]
        tokens = [make_jwt({"alg": "HS256"}, {}), make_jwt({"alg": "HS256"}, {}, key=marker)]
        for policy in policies:
            for text in tokens:
                for extra in [[], ["--json"]]:
                    files = {"t": text.encode("ascii"), "p": policy.encode("ascii")}
                    code, out, err = call(["check", "t", "--policy", "p", "--now", "1"] + extra, files)
                    for shown in (out, err):
                        self.assertNotIn(key_text, shown)
                        self.assertNotIn("MARKER", shown)


    def test_claim_values_are_never_printed(self):
        marker = "MARKERVALUE"
        claims = {
            "iss": marker,
            "sub": [marker],
            "aud": [marker],
            "client_id": {"x": marker},
            "jti": 9876543210,
            "nonce": marker,
            "exp": 1,
            "nbf": 9999999999,
            "iat": marker,
        }
        header = {"typ": "JWT", "alg": "HS256", "kid": marker}
        texts = [make_jwt(header, claims), make_jwt(dict(header, kid=5), claims)]
        for text in texts:
            for extra in [[], ["--json"]]:
                files = {"t": text.encode("ascii"), "p": access_policy().encode("ascii")}
                code, out, err = call(["check", "t", "--policy", "p", "--now", "1767225900"] + extra, files)
                self.assertEqual(code, 1)
                for shown in (out, err):
                    self.assertNotIn(marker, shown)
                    self.assertNotIn("9876543210", shown)
                    self.assertNotIn("9999999999", shown)


class UsageErrorTests(unittest.TestCase):
    def test_usage_errors(self):
        files = {"t": make_jwt({"alg": "HS256"}, {}).encode("ascii"), "p": base_policy().encode("ascii")}
        ok = ["check", "t", "--policy", "p", "--now", "1"]
        self.assertEqual(call(ok, files)[0], 0)
        cases = [
            ([], "a command is required: check"),
            (["verify"], None),
            (["check", "--policy", "p", "--now", "1"], "TOKEN_FILE is required"),
            (["check", "t", "--now", "1"], "--policy is required"),
            (["check", "t", "--policy", "p"], "--now is required"),
            (ok + ["extra"], None),
            (ok + ["--polic", "p"], None),
            (ok + ["--help"], None),
            (["check", "t", "--policy", "p", "--now", ""], "--now must be a whole number of seconds (1 to 12 digits)"),
            (["check", "t", "--policy", "p", "--now", "-1"], None),
            (["check", "t", "--policy", "p", "--now", "1.5"], "--now must be a whole number of seconds (1 to 12 digits)"),
            (["check", "t", "--policy", "p", "--now", "1" * 13], "--now must be a whole number of seconds (1 to 12 digits)"),
            (["check", "t", "--policy", "p", "--now", "\u0661"], "--now must be a whole number of seconds (1 to 12 digits)"),
            (ok + ["--leeway", "301"], "--leeway must be a whole number from 0 to 300"),
            (ok + ["--leeway", "0300"], "--leeway must be a whole number from 0 to 300"),
            (ok + ["--leeway", "+5"], "--leeway must be a whole number from 0 to 300"),
        ]
        for argv, message in cases:
            code, out, err = call(argv, files)
            self.assertEqual(code, 2, argv)
            self.assertEqual(out, "", argv)
            self.assertTrue(err.startswith("jwt-profile-check: error: "), argv)
            self.assertEqual(err.count("\n"), 1, argv)
            self.assertTrue(err.endswith("\n"), argv)
            if message is not None:
                self.assertEqual(err, "jwt-profile-check: error: %s\n" % message, argv)
        self.assertEqual(call(ok + ["--leeway", "300"], files)[0], 0)
        self.assertEqual(call(["check", "t", "--policy", "p", "--now", "9" * 12], files)[0], 0)

    def test_file_errors(self):
        text = make_jwt({"alg": "HS256"}, {}).encode("ascii")
        policy = base_policy().encode("ascii")
        cases = [
            ({"t": OSError("x"), "p": policy}, "cannot read the token file"),
            ({"t": text, "p": OSError("x")}, "cannot read the policy file"),
            ({"t": b"a" * 65537, "p": policy}, "the token file is larger than 65536 bytes"),
            ({"t": text, "p": b" " * 65537}, "the policy file is larger than 65536 bytes"),
            ({"t": text + b"\xc3\xa9", "p": policy}, "the token file is not ASCII"),
            ({"t": b" \r\n\t", "p": policy}, "the token file is empty"),
            ({"t": text, "p": b'{"allowed_algs":["\xff"]}'}, "the policy file is not UTF-8"),
            ({"t": text, "p": b'{"allowed_algs":[]}'}, "policy: allowed_algs must be a non-empty array of strings"),
            ({"t": text, "p": b"{"}, "policy: the policy is not valid JSON"),
        ]
        for files, message in cases:
            code, out, err = call(["check", "t", "--policy", "p", "--now", "1"], files)
            self.assertEqual((code, out, err), (2, "", "jwt-profile-check: error: %s\n" % message), message)
        code, out, err = call(["check", "t", "--policy", "p", "--now", "1"], {"t": b"a" * 65536, "p": policy})
        self.assertEqual(code, 1)
        self.assertIn("BAD_SEGMENT_COUNT", out)

    def test_messages_are_escaped(self):
        files = {"t\nx": OSError("x"), "p": base_policy().encode("ascii")}
        code, out, err = call(["check", "t\nx", "--policy", "p", "--now", "1"], files)
        self.assertEqual((code, err), (2, "jwt-profile-check: error: cannot read the token file\n"))
        code, out, err = call(["check", "t", "--policy", "p", "--now", "1", "--bad\nflag"], files)
        self.assertEqual((code, out, err.count("\n")), (2, "", 1))
        self.assertIn("\\n", err)


class PackagingTests(unittest.TestCase):
    def test_readme(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
            text = handle.read()
        self.assertFalse(text.startswith("Run "))
        for needed in [
            "https://github.com/bde-labs/jwt-profile-check/actions/workflows/checks.yml/badge.svg",
            "uvx --from git+https://github.com/bde-labs/jwt-profile-check jwt-profile-check",
            "pipx install git+https://github.com/bde-labs/jwt-profile-check",
            "python3 -B -m jwt_profile_check",
            "RFC 7519",
            "RFC 8725",
            "RFC 9068",
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "RJVB43UNCkaDVDMvUPwBBqnvDDUps7RBNA9dIskhBc4",
            "## What it checks",
            "## Scope and non-goals",
            "## Contributing",
        ]:
            self.assertIn(needed, text)

    def test_pyproject(self):
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as handle:
            text = handle.read()
        for needed in [
            'name = "jwt-profile-check"',
            'requires-python = ">=3.9"',
            'license = "MIT"',
            'jwt-profile-check = "jwt_profile_check.cli:main"',
            "https://github.com/bde-labs/jwt-profile-check/issues",
        ]:
            self.assertIn(needed, text)

    def test_python_m_entry_points(self):
        env = dict(os.environ)
        env.pop("PYTHONSAFEPATH", None)
        argv = ["check", sample("rfc7519-hs256.jwt"), "--policy", RFC_POLICY, "--now", str(RFC_EXP - 1)]
        for module in ["jwt_profile_check", "jwt_profile_check.cli"]:
            done = subprocess.run(
                [sys.executable, "-B", "-m", module] + argv,
                cwd=ROOT,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
            )
            self.assertEqual(
                (done.returncode, done.stdout, done.stderr),
                (0, "result: pass\nsummary: 0 errors, 0 warnings\n", ""),
                module,
            )
        done = subprocess.run(
            [sys.executable, "-B", "-m", "jwt_profile_check"],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(
            (done.returncode, done.stdout, done.stderr),
            (2, "", "jwt-profile-check: error: a command is required: check\n"),
        )


if __name__ == "__main__":
    unittest.main()
