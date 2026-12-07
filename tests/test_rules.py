import json
import unittest

from jwt_profile_check.compact import Finding
from jwt_profile_check.policy import load_policy
from jwt_profile_check.rules import check_token, result_of, sort_findings

from tests.jwtkit import (
    ACCESS_CLAIMS,
    ACCESS_HEADER,
    AUDIENCE,
    ISSUER,
    LF_SIGNATURE,
    NOW,
    RFC_EXP,
    RFC_HEADER,
    RFC_JWT,
    RFC_KEY_B64,
    RFC_PAYLOAD,
    RFC_UNSECURED,
    SHORT_KEY,
    TEST_KEY,
    access_policy,
    b64url,
    base_policy,
    make_jwt,
)

RFC_POLICY = json.dumps({"allowed_algs": ["HS256"], "issuer": "joe", "keys": [{"alg": "HS256", "k": RFC_KEY_B64}]})
E = "error"
W = "warning"


def run(text, policy, now=NOW, leeway=0):
    return check_token(text, load_policy(policy), now, leeway)


def codes(findings):
    return [(f.severity, f.code) for f in findings]


def access(header=None, drop=(), key=TEST_KEY, signature=None, **claims):
    payload = dict(ACCESS_CLAIMS)
    payload.update(claims)
    for name in drop:
        del payload[name]
    return make_jwt(ACCESS_HEADER if header is None else header, payload, key, signature)


class RfcVectorTests(unittest.TestCase):
    def test_rfc7519_token_verifies_before_exp(self):
        self.assertEqual(run(RFC_JWT, RFC_POLICY, now=RFC_EXP - 1), [])

    def test_rfc7519_token_expires_at_exp(self):
        self.assertEqual(
            run(RFC_JWT, RFC_POLICY, now=RFC_EXP),
            [(E, "EXPIRED", "the token has expired: now is not before exp plus 0 seconds of leeway")],
        )

    def test_lf_signature_fails(self):
        text = RFC_HEADER + "." + RFC_PAYLOAD + "." + LF_SIGNATURE
        self.assertEqual(
            run(text, RFC_POLICY, now=RFC_EXP - 1),
            [(E, "BAD_SIGNATURE", "the HS256 signature does not match")],
        )

    def test_rfc7519_unsecured_token(self):
        self.assertEqual(
            run(RFC_UNSECURED, RFC_POLICY, now=RFC_EXP - 1),
            [(E, "ALG_NONE", "alg none is not allowed by the policy (RFC 8725 Section 3.2)")],
        )
        allowing = json.dumps({"allowed_algs": ["HS256"], "allow_none": True, "issuer": "joe"})
        self.assertEqual(
            run(RFC_UNSECURED, allowing, now=RFC_EXP - 1),
            [(W, "ALG_NONE", "the token is unsecured (alg none); the policy allows it")],
        )
        self.assertEqual(
            run(RFC_UNSECURED + "QQ", allowing, now=RFC_EXP - 1),
            [
                (E, "SIGNATURE_NOT_EMPTY", "an unsecured token must have an empty signature part"),
                (W, "ALG_NONE", "the token is unsecured (alg none); the policy allows it"),
            ],
        )


class HeaderTests(unittest.TestCase):
    def test_unknown_header_parameters_are_ignored(self):
        header = {"alg": "HS256", "x-unknown": {"nested": [1, 2]}, "jku": "https://keys.example"}
        self.assertEqual(run(make_jwt(header, {}), base_policy()), [])

    def test_crit(self):
        cases = [
            ([], [(E, "BAD_CRIT", "crit must be a non-empty array of strings")]),
            ("b64", [(E, "BAD_CRIT", "crit must be a non-empty array of strings")]),
            (["b64", 1], [(E, "BAD_CRIT", "crit must be a non-empty array of strings")]),
            (
                ["exp", "b64", "exp"],
                [
                    (E, "CRIT_NOT_SUPPORTED", 'crit lists "b64", which this tool does not understand'),
                    (E, "CRIT_NOT_SUPPORTED", 'crit lists "exp", which this tool does not understand'),
                ],
            ),
        ]
        for crit, expected in cases:
            header = {"alg": "HS256", "crit": crit, "b64": False, "exp": 1}
            self.assertEqual(run(make_jwt(header, {}), base_policy()), expected, crit)

    def test_bad_alg_still_checks_claims(self):
        for header in [{}, {"alg": 256}, {"alg": None}]:
            self.assertEqual(
                run(make_jwt(header, {"exp": NOW}), base_policy()),
                [
                    (E, "BAD_ALG", "the header has no alg string"),
                    (E, "EXPIRED", "the token has expired: now is not before exp plus 0 seconds of leeway"),
                ],
            )

    def test_bad_kid(self):
        self.assertEqual(
            run(make_jwt({"alg": "HS256", "kid": 1}, {}), base_policy()),
            [(E, "BAD_KID", "the kid header is not a string")],
        )


class AlgorithmTests(unittest.TestCase):
    def test_alg_not_allowed(self):
        for alg, shown in [("RS512", '"RS512"'), ("None", '"None"'), ("hs256", '"hs256"'), ("H\nS", '"H\\nS"')]:
            self.assertEqual(
                run(make_jwt({"alg": alg}, {}), base_policy()),
                [(E, "ALG_NOT_ALLOWED", "the alg %s is not in allowed_algs" % shown)],
            )

    def test_key_selection(self):
        hs = {"alg": "HS256", "k": b64url(TEST_KEY)}
        other = {"alg": "HS256", "k": b64url(b"another-made-up-key-0123456789-abcdef")}
        two = base_policy(keys=[dict(other, kid="a"), dict(hs, kid="b")])
        self.assertEqual(run(make_jwt({"alg": "HS256", "kid": "b"}, {}), two), [])
        self.assertEqual(
            run(make_jwt({"alg": "HS256", "kid": "a"}, {}), two),
            [(E, "BAD_SIGNATURE", "the HS256 signature does not match")],
        )
        self.assertEqual(
            run(make_jwt({"alg": "HS256", "kid": "c"}, {}), two),
            [(E, "KEY_NOT_FOUND", "no policy key has the token's kid")],
        )
        self.assertEqual(
            run(make_jwt({"alg": "HS256"}, {}), two),
            [(E, "KEY_NOT_FOUND", "the token has no kid and the policy has 2 keys")],
        )
        self.assertEqual(
            run(make_jwt({"alg": "HS256"}, {}), base_policy(keys=[])),
            [(E, "KEY_NOT_FOUND", "the policy has no keys")],
        )
        self.assertEqual(run(make_jwt({"alg": "HS256", "kid": "any"}, {}), base_policy()), [])
        self.assertEqual(run(make_jwt({"alg": "HS256"}, {}), base_policy(keys=[dict(hs, kid="b")])), [])
        self.assertEqual(
            run(make_jwt({"alg": "HS256", "kid": "x"}, {}), base_policy(keys=[dict(hs, kid="b")])),
            [(E, "KEY_NOT_FOUND", "no policy key has the token's kid")],
        )

    def test_key_alg_mismatch(self):
        text = make_jwt({"alg": "HS256", "kid": "r1"}, {})
        policy = base_policy(
            allowed_algs=["HS256", "RS256"], keys=[{"kid": "r1", "alg": "RS256"}]
        )
        self.assertEqual(
            run(text, policy),
            [
                (
                    E,
                    "KEY_ALG_MISMATCH",
                    "the token alg is HS256 but the selected key is for RS256 (RFC 8725 Section 3.1)",
                )
            ],
        )

    def test_other_algorithms_are_not_verified(self):
        policy = base_policy(allowed_algs=["RS256"], keys=[{"alg": "RS256"}])
        self.assertEqual(
            run(make_jwt({"alg": "RS256"}, {}, signature="c2lnbmF0dXJl"), policy),
            [(W, "SIGNATURE_NOT_VERIFIED", "the signature was not verified (this tool verifies HS256 only)")],
        )
        self.assertEqual(
            run(make_jwt({"alg": "RS256"}, {}, key=None), policy),
            [(E, "EMPTY_SIGNATURE", "the signature part is empty")],
        )

    def test_hs256_signature(self):
        good = make_jwt({"alg": "HS256"}, {"sub": "a"})
        self.assertEqual(run(good, base_policy()), [])
        header, payload, signature = good.split(".")
        tampered = header + "." + b64url(b'{"sub":"b"}') + "." + signature
        wrong_key = make_jwt({"alg": "HS256"}, {"sub": "a"}, key=b"x" * 40)
        for text in [tampered, wrong_key, header + "." + payload + ".QQ"]:
            self.assertEqual(
                run(text, base_policy()),
                [(E, "BAD_SIGNATURE", "the HS256 signature does not match")],
            )
        self.assertEqual(
            run(header + "." + payload + ".", base_policy()),
            [(E, "EMPTY_SIGNATURE", "the signature part is empty")],
        )

    def test_weak_key(self):
        policy = base_policy(keys=[{"alg": "HS256", "k": b64url(SHORT_KEY)}])
        self.assertEqual(
            run(make_jwt({"alg": "HS256"}, {}, key=SHORT_KEY), policy),
            [(E, "WEAK_KEY", "the HS256 key is shorter than 32 bytes (RFC 7518 Section 3.2)")],
        )
        self.assertEqual(
            run(make_jwt({"alg": "HS256"}, {}, key=TEST_KEY), policy),
            [
                (E, "BAD_SIGNATURE", "the HS256 signature does not match"),
                (E, "WEAK_KEY", "the HS256 key is shorter than 32 bytes (RFC 7518 Section 3.2)"),
            ],
        )
        exact = b"k" * 32
        policy = base_policy(keys=[{"alg": "HS256", "k": b64url(exact)}])
        self.assertEqual(run(make_jwt({"alg": "HS256"}, {}, key=exact), policy), [])


class ClaimTests(unittest.TestCase):
    def test_numeric_dates_must_be_numbers(self):
        payload = {"exp": "1300819380", "nbf": None, "iat": True}
        self.assertEqual(
            run(make_jwt({"alg": "HS256"}, payload), base_policy()),
            [
                (E, "BAD_CLAIM_TYPE", "the exp claim is not a JSON number"),
                (E, "BAD_CLAIM_TYPE", "the iat claim is not a JSON number"),
                (E, "BAD_CLAIM_TYPE", "the nbf claim is not a JSON number"),
            ],
        )
        self.assertEqual(
            run(make_jwt({"alg": "HS256"}, {"exp": NOW + 0.5, "nbf": NOW - 0.5, "iat": 0}), base_policy()),
            [],
        )

    def test_exp_boundary_and_leeway(self):
        expired = [(E, "EXPIRED", "the token has expired: now is not before exp plus 0 seconds of leeway")]
        expired_30 = [(E, "EXPIRED", "the token has expired: now is not before exp plus 30 seconds of leeway")]
        policy = base_policy()
        self.assertEqual(run(make_jwt({"alg": "HS256"}, {"exp": NOW + 1}), policy), [])
        self.assertEqual(run(make_jwt({"alg": "HS256"}, {"exp": NOW}), policy), expired)
        self.assertEqual(run(make_jwt({"alg": "HS256"}, {"exp": NOW - 29}), policy, leeway=30), [])
        self.assertEqual(run(make_jwt({"alg": "HS256"}, {"exp": NOW - 30}), policy, leeway=30), expired_30)

    def test_nbf_boundary_and_leeway(self):
        early = "the token is not valid yet: now plus %d seconds of leeway is before nbf"
        policy = base_policy()
        self.assertEqual(run(make_jwt({"alg": "HS256"}, {"nbf": NOW}), policy), [])
        self.assertEqual(
            run(make_jwt({"alg": "HS256"}, {"nbf": NOW + 1}), policy), [(E, "NOT_YET_VALID", early % 0)]
        )
        self.assertEqual(run(make_jwt({"alg": "HS256"}, {"nbf": NOW + 300}), policy, leeway=300), [])
        self.assertEqual(
            run(make_jwt({"alg": "HS256"}, {"nbf": NOW + 301}), policy, leeway=300),
            [(E, "NOT_YET_VALID", early % 300)],
        )

    def test_issuer(self):
        policy = base_policy(issuer=ISSUER)
        self.assertEqual(run(make_jwt({"alg": "HS256"}, {"iss": ISSUER}), policy), [])
        for iss in [ISSUER + "/", ISSUER.upper(), " " + ISSUER]:
            self.assertEqual(
                run(make_jwt({"alg": "HS256"}, {"iss": iss}), policy),
                [(E, "ISSUER_MISMATCH", "the iss claim does not equal the policy issuer")],
            )
        self.assertEqual(
            run(make_jwt({"alg": "HS256"}, {}), policy),
            [(E, "MISSING_CLAIM", 'the payload has no "iss" claim')],
        )
        self.assertEqual(
            run(make_jwt({"alg": "HS256"}, {"iss": ["x"]}), policy),
            [(E, "BAD_CLAIM_TYPE", "the iss claim is not a string")],
        )

    def test_audience(self):
        policy = base_policy(audience=AUDIENCE)
        mismatch = [(E, "AUDIENCE_MISMATCH", "the aud claim does not contain the policy audience")]
        bad_type = [(E, "BAD_CLAIM_TYPE", "the aud claim is not a string or an array of strings")]
        cases = [
            (AUDIENCE, []),
            (["https://other.example", AUDIENCE], []),
            ([], mismatch),
            ("https://API.example", mismatch),
            ([AUDIENCE + "/"], mismatch),
            (7, bad_type),
            ([AUDIENCE, 7], bad_type),
            ({"aud": AUDIENCE}, bad_type),
        ]
        for aud, expected in cases:
            self.assertEqual(run(make_jwt({"alg": "HS256"}, {"aud": aud}), policy), expected, aud)
        self.assertEqual(
            run(make_jwt({"alg": "HS256"}, {}), policy),
            [(E, "MISSING_CLAIM", 'the payload has no "aud" claim')],
        )
        self.assertEqual(
            run(make_jwt({"alg": "HS256"}, {"aud": AUDIENCE}), base_policy()),
            [
                (
                    E,
                    "AUDIENCE_MISMATCH",
                    "the token has an aud claim but the policy names no audience (RFC 7519 Section 4.1.3)",
                )
            ],
        )

    def test_required_and_string_claims(self):
        policy = base_policy(required_claims=["sub", "scope", "jti"])
        self.assertEqual(
            run(make_jwt({"alg": "HS256"}, {"sub": 5, "jti": None}), policy),
            [
                (E, "BAD_CLAIM_TYPE", "the jti claim is not a string"),
                (E, "BAD_CLAIM_TYPE", "the sub claim is not a string"),
                (E, "MISSING_CLAIM", 'the payload has no "scope" claim'),
            ],
        )
        self.assertEqual(
            run(make_jwt({"alg": "HS256"}, {"sub": "s", "jti": "j", "scope": 1}), policy), []
        )
        self.assertEqual(run(make_jwt({"alg": "HS256"}, {"client_id": 5}), base_policy()), [])

    def test_unknown_claims_are_ignored(self):
        payload = {"http://example.com/is_root": True, "x": {"y": [None]}, "nonce": "n"}
        self.assertEqual(run(make_jwt({"alg": "HS256", "typ": "JWT"}, payload), base_policy()), [])


class ProfileTests(unittest.TestCase):
    def test_good_access_token_passes(self):
        self.assertEqual(run(access(), access_policy()), [])

    def test_typ_forms(self):
        for typ in ["at+jwt", "AT+JWT", "application/at+jwt", "Application/At+Jwt"]:
            header = {"typ": typ, "alg": "HS256", "kid": "k1"}
            self.assertEqual(run(access(header), access_policy()), [], typ)
        for typ, shown in [
            ("JWT", '"JWT"'),
            ("jwt", '"jwt"'),
            ("application/jwt", '"application/jwt"'),
            ("at+jwt; v=1", '"at+jwt; v=1"'),
            ("x/at+jwt", '"x/at+jwt"'),
            ("at+jwt ", '"at+jwt "'),
            ("\u0430t+jwt", '"\\u0430t+jwt"'),
        ]:
            header = {"typ": typ, "alg": "HS256", "kid": "k1"}
            self.assertEqual(
                run(access(header), access_policy()),
                [(E, "BAD_TYP", "the typ %s is not at+jwt (RFC 9068 Section 4)" % shown)],
                typ,
            )
        self.assertEqual(
            run(access({"alg": "HS256", "kid": "k1"}), access_policy()),
            [(E, "BAD_TYP", "the header has no typ; access tokens need typ at+jwt (RFC 9068 Section 2.1)")],
        )
        self.assertEqual(
            run(access({"typ": ["at+jwt"], "alg": "HS256", "kid": "k1"}), access_policy()),
            [(E, "BAD_TYP", "the typ header is not a string")],
        )

    def test_all_profile_claims_are_required(self):
        names = ["aud", "client_id", "exp", "iat", "iss", "jti", "sub"]
        self.assertEqual(
            run(access(drop=names), access_policy()),
            [(E, "MISSING_CLAIM", 'the payload has no "%s" claim' % name) for name in names],
        )
        for name in names:
            self.assertEqual(
                run(access(drop=[name]), access_policy()),
                [(E, "MISSING_CLAIM", 'the payload has no "%s" claim' % name)],
            )

    def test_client_id_must_be_a_string(self):
        self.assertEqual(
            run(access(client_id=["c"]), access_policy()),
            [(E, "BAD_CLAIM_TYPE", "the client_id claim is not a string")],
        )

    def test_none_always_fails_in_profile(self):
        header = {"typ": "at+jwt", "alg": "none"}
        self.assertEqual(
            run(access(header, key=None), access_policy(allow_none=True)),
            [(E, "ALG_NONE", "alg none is never allowed for at+jwt access tokens (RFC 9068 Section 2.1)")],
        )

    def test_id_token_warning(self):
        warning = (
            W,
            "LOOKS_LIKE_ID_TOKEN",
            "this looks like an OpenID Connect ID token, not an access token (RFC 9068 Section 2.1)",
        )
        bad_typ = (E, "BAD_TYP", 'the typ "JWT" is not at+jwt (RFC 9068 Section 4)')
        header = {"typ": "JWT", "alg": "HS256", "kid": "k1"}
        self.assertEqual(run(access(header, nonce="n"), access_policy()), [bad_typ, warning])
        self.assertEqual(run(access(header, at_hash="h"), access_policy()), [bad_typ, warning])
        self.assertEqual(run(access(header), access_policy()), [bad_typ])
        self.assertEqual(run(access(nonce="n"), access_policy()), [])

    def test_rs256_access_token(self):
        header = {"typ": "at+jwt", "alg": "RS256", "kid": "r1"}
        self.assertEqual(
            run(access(header, signature="c2lnbmF0dXJl"), access_policy()),
            [(W, "SIGNATURE_NOT_VERIFIED", "the signature was not verified (this tool verifies HS256 only)")],
        )


class VerdictTests(unittest.TestCase):
    def test_sort_order(self):
        findings = [
            Finding(W, "B", "x"),
            Finding(E, "Z", "b"),
            Finding(E, "Z", "a"),
            Finding(E, "A", "z"),
        ]
        self.assertEqual(
            sort_findings(findings),
            [Finding(E, "A", "z"), Finding(E, "Z", "a"), Finding(E, "Z", "b"), Finding(W, "B", "x")],
        )

    def test_result_of(self):
        warning = [Finding(W, "SIGNATURE_NOT_VERIFIED", "m")]
        error = [Finding(E, "EXPIRED", "m")]
        self.assertEqual(result_of([]), "pass")
        self.assertEqual(result_of([], strict=True), "pass")
        self.assertEqual(result_of(warning), "pass")
        self.assertEqual(result_of(warning, strict=True), "fail")
        self.assertEqual(result_of(error), "fail")


if __name__ == "__main__":
    unittest.main()
