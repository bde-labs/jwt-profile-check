"""Shared test data: RFC 7519 vectors and a small HS256 token maker."""
import base64
import hashlib
import hmac
import json

# RFC 7515 Appendix A.1 HMAC key, as printed (base64url).
RFC_KEY_B64 = (
    "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
)
# RFC 7519 Section 3.1 example, as printed. The header and payload hold CRLF.
RFC_HEADER = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
RFC_PAYLOAD = (
    "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt"
    "cGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
)
RFC_SIGNATURE = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC_JWT = RFC_HEADER + "." + RFC_PAYLOAD + "." + RFC_SIGNATURE
# HMAC-SHA-256 of the same JSON with LF line breaks instead of CRLF.
LF_SIGNATURE = "RJVB43UNCkaDVDMvUPwBBqnvDDUps7RBNA9dIskhBc4"
# RFC 7519 Section 6.1 unsecured example.
RFC_UNSECURED = "eyJhbGciOiJub25lIn0." + RFC_PAYLOAD + "."
RFC_EXP = 1300819380

# Made-up keys. They protect nothing.
TEST_KEY = b"made-up-hs256-key-for-tests-only-0123456789"
SHORT_KEY = b"made-up-short-key"

ISSUER = "https://issuer.example"
AUDIENCE = "https://api.example"
NOW = 1767225900
ACCESS_HEADER = {"typ": "at+jwt", "alg": "HS256", "kid": "k1"}
ACCESS_CLAIMS = {
    "iss": ISSUER,
    "sub": "user-1",
    "aud": AUDIENCE,
    "client_id": "client-1",
    "iat": 1767225600,
    "exp": 1767229200,
    "jti": "jti-1",
}


def b64url(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _segment(part):
    if isinstance(part, dict) or isinstance(part, list):
        part = json.dumps(part, separators=(",", ":"))
    if isinstance(part, str):
        part = part.encode("utf-8")
    return b64url(part)


def make_jwt(header, payload, key=TEST_KEY, signature=None):
    """Build a compact JWS. header and payload may be dict, str or bytes."""
    signing_input = _segment(header) + "." + _segment(payload)
    if signature is None:
        if key is None:
            signature = ""
        else:
            mac = hmac.new(key, signing_input.encode("ascii"), hashlib.sha256)
            signature = b64url(mac.digest())
    return signing_input + "." + signature


def base_policy(**members):
    policy = {"allowed_algs": ["HS256"], "keys": [{"alg": "HS256", "k": b64url(TEST_KEY)}]}
    policy.update(members)
    return json.dumps(policy)


def access_policy(**members):
    policy = {
        "allowed_algs": ["HS256", "RS256"],
        "profile": "at+jwt",
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "keys": [
            {"kid": "k1", "alg": "HS256", "k": b64url(TEST_KEY)},
            {"kid": "r1", "alg": "RS256"},
        ],
    }
    policy.update(members)
    return json.dumps(policy)
