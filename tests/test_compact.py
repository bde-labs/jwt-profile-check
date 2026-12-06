import unittest

from jwt_profile_check.compact import b64url_decode, parse_token
from jwt_profile_check.jsonguard import JsonGuardError, load_json, nesting_depth

from tests.jwtkit import RFC_JWT, RFC_SIGNATURE, b64url, make_jwt


def codes(findings):
    return [(f.severity, f.code) for f in findings]


class Base64urlTests(unittest.TestCase):
    def test_strict_base64url(self):
        self.assertEqual(b64url_decode(""), b"")
        self.assertEqual(b64url_decode("QQ"), b"A")
        self.assertEqual(b64url_decode("QUI"), b"AB")
        self.assertEqual(b64url_decode("_-8"), b"\xff\xef")
        for text in ["QQ==", "QQ=", "Q", "QUJDR", "QR", "QUJ", "+/8", "Q Q", "Q\nQ", "\u00e9Q"]:
            self.assertIsNone(b64url_decode(text), text)


class StructureTests(unittest.TestCase):
    def test_rfc7519_token_decodes(self):
        token, findings = parse_token(RFC_JWT)
        self.assertEqual(findings, [])
        self.assertEqual(token.header, {"typ": "JWT", "alg": "HS256"})
        self.assertEqual(
            token.payload,
            {"iss": "joe", "exp": 1300819380, "http://example.com/is_root": True},
        )
        self.assertEqual(token.signing_input, RFC_JWT.rsplit(".", 1)[0].encode("ascii"))
        self.assertEqual(b64url(token.signature), RFC_SIGNATURE)

    def test_segment_counts(self):
        token, findings = parse_token("a.b.c.d.e")
        self.assertIsNone(token)
        self.assertEqual(
            findings,
            [("error", "ENCRYPTED_TOKEN", "encrypted token, not supported (5 parts)")],
        )
        self.assertEqual(codes(parse_token("....")[1]), [("error", "ENCRYPTED_TOKEN")])
        for text, count in [("abc", 1), ("a.b", 2), ("a.b.c.d", 4), ("a.b.c.d.e.f", 6)]:
            token, findings = parse_token(text)
            self.assertIsNone(token)
            self.assertEqual(
                findings,
                [
                    (
                        "error",
                        "BAD_SEGMENT_COUNT",
                        "a signed JWT has 3 dot-separated parts; this one has %d" % count,
                    )
                ],
            )

    def test_bad_base64url_parts(self):
        good = make_jwt({"alg": "HS256"}, {})
        header, payload, signature = good.split(".")
        cases = [
            (header + "=." + payload + "." + signature, ["header"]),
            (header + "." + payload + ".a+b", ["signature"]),
            ("e/J." + payload + "." + signature + "=", ["header", "signature"]),
            (header + "." + payload + "QR." + signature, ["payload"]),
            (header + " ." + payload + "." + signature, ["header"]),
        ]
        for text, parts in cases:
            token, findings = parse_token(text)
            self.assertIsNone(token)
            self.assertEqual(
                findings,
                [
                    ("error", "BAD_BASE64URL", "the %s part is not unpadded base64url" % part)
                    for part in parts
                ],
            )

    def test_header_and_payload_must_be_json_objects(self):
        cases = [
            (b"\xff", {}, [("error", "BAD_UTF8", "the header is not valid UTF-8")]),
            ({"alg": "HS256"}, b"\xc3", [("error", "BAD_UTF8", "the payload is not valid UTF-8")]),
            ("{", {}, [("error", "BAD_JSON", "the header is not valid JSON")]),
            ({"alg": "HS256"}, "", [("error", "BAD_JSON", "the payload is not valid JSON")]),
            ({"alg": "HS256"}, '{"exp": NaN}', [("error", "BAD_JSON", "the payload is not valid JSON")]),
            ({"alg": "HS256"}, '{"exp": Infinity}', [("error", "BAD_JSON", "the payload is not valid JSON")]),
            ("\ufeff{}", {}, [("error", "BAD_JSON", "the header is not valid JSON")]),
            ("[]", {}, [("error", "NOT_OBJECT", "the header is not a JSON object")]),
            ({"alg": "HS256"}, "1300819380", [("error", "NOT_OBJECT", "the payload is not a JSON object")]),
            (
                '"x"',
                "null",
                [
                    ("error", "NOT_OBJECT", "the header is not a JSON object"),
                    ("error", "NOT_OBJECT", "the payload is not a JSON object"),
                ],
            ),
        ]
        for header, payload, expected in cases:
            token, findings = parse_token(make_jwt(header, payload))
            self.assertIsNone(token)
            self.assertEqual(findings, expected, (header, payload))

    def test_duplicate_member_names(self):
        token, findings = parse_token(make_jwt('{"alg":"none","alg":"HS256"}', {}))
        self.assertIsNone(token)
        self.assertEqual(
            findings,
            [("error", "DUPLICATE_MEMBER", 'the header has the member name "alg" more than once')],
        )
        token, findings = parse_token(make_jwt({"alg": "HS256"}, '{"a":{"b\\n":1,"b\\n":2}}'))
        self.assertEqual(
            findings,
            [
                (
                    "error",
                    "DUPLICATE_MEMBER",
                    'the payload has the member name "b\\n" more than once',
                )
            ],
        )

    def test_json_limits(self):
        limit_header = (
            "error",
            "JSON_LIMIT",
            "the header nests deeper than 32 levels or has a number longer than 40 characters",
        )
        limit_payload = (
            "error",
            "JSON_LIMIT",
            "the payload nests deeper than 32 levels or has a number longer than 40 characters",
        )
        deep_ok = '{"a":' + "[" * 31 + "]" * 31 + "}"
        deep_bad = '{"a":' + "[" * 32 + "]" * 32 + "}"
        self.assertEqual(parse_token(make_jwt({"alg": "HS256"}, deep_ok))[1], [])
        self.assertEqual(parse_token(make_jwt({"alg": "HS256"}, deep_bad))[1], [limit_payload])
        self.assertEqual(parse_token(make_jwt("[" * 100000, {}))[1], [limit_header])
        forty = "1" * 40
        self.assertEqual(parse_token(make_jwt({"alg": "HS256"}, '{"exp":%s}' % forty))[1], [])
        self.assertEqual(
            parse_token(make_jwt({"alg": "HS256"}, '{"exp":%s}' % ("1" * 41)))[1], [limit_payload]
        )
        self.assertEqual(
            parse_token(make_jwt({"alg": "HS256"}, '{"exp":%s}' % ("9" * 5000)))[1], [limit_payload]
        )
        self.assertEqual(
            parse_token(make_jwt({"alg": "HS256"}, '{"exp":1e400}'))[1], [limit_payload]
        )
        self.assertEqual(
            parse_token(make_jwt({"alg": "HS256"}, '{"exp":-1e400}'))[1], [limit_payload]
        )

    def test_json_guard_seam(self):
        self.assertEqual(nesting_depth('{"[[[":[1]}'), 2)
        self.assertEqual(nesting_depth('"\\"[["'), 0)
        self.assertEqual(load_json('{"a": [1, 2.5, "x", true, null]}'), {"a": [1, 2.5, "x", True, None]})
        for text, kind in [("{", "invalid"), ("NaN", "invalid"), ('{"a":1,"a":1}', "duplicate"), ("[" * 33 + "]" * 33, "limit")]:
            with self.assertRaises(JsonGuardError) as caught:
                load_json(text)
            self.assertEqual(caught.exception.kind, kind)


if __name__ == "__main__":
    unittest.main()
