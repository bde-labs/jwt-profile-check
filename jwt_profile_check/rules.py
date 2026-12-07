"""Check token headers, algorithms, claims and access-token profile."""
import hashlib
import hmac
import json
from typing import Any, Dict, List, Sequence

from .compact import Finding, Token, parse_token
from .policy import Policy

MAX_LEEWAY = 300
MIN_HS256_KEY_BYTES = 32
PROFILE_CLAIMS = ("aud", "client_id", "exp", "iat", "iss", "jti", "sub")
SEVERITY_RANK = {"error": 0, "warning": 1}


def sort_findings(findings: Sequence[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_RANK[f.severity], f.code, f.message))


def result_of(findings: Sequence[Finding], strict: bool = False) -> str:
    return "fail" if any(f.severity == "error" or strict for f in findings) else "pass"


def _finding(code: str, message: str, severity: str = "error") -> Finding:
    return Finding(severity, code, message)


def _header(header: Dict[str, Any]) -> List[Finding]:
    findings = []
    if "crit" in header:
        crit = header["crit"]
        if not isinstance(crit, list) or not crit or any(not isinstance(x, str) for x in crit):
            findings.append(_finding("BAD_CRIT", "crit must be a non-empty array of strings"))
        else:
            for name in set(crit):
                findings.append(_finding("CRIT_NOT_SUPPORTED", "crit lists %s, which this tool does not understand" % json.dumps(name)))
    if "kid" in header and not isinstance(header["kid"], str):
        findings.append(_finding("BAD_KID", "the kid header is not a string"))
    return findings


def _algorithm(token: Token, policy: Policy) -> List[Finding]:
    header = token.header
    alg = header.get("alg")
    if not isinstance(alg, str):
        return [_finding("BAD_ALG", "the header has no alg string")]
    if alg == "none":
        if policy.profile:
            message = "alg none is never allowed for at+jwt access tokens (RFC 9068 Section 2.1)"
            severity = "error"
        elif not policy.allow_none:
            message = "alg none is not allowed by the policy (RFC 8725 Section 3.2)"
            severity = "error"
        else:
            message = "the token is unsecured (alg none); the policy allows it"
            severity = "warning"
        findings = [_finding("ALG_NONE", message, severity)]
        if token.signature:
            findings.append(_finding("SIGNATURE_NOT_EMPTY", "an unsecured token must have an empty signature part"))
        return findings
    if alg not in policy.allowed_algs:
        return [_finding("ALG_NOT_ALLOWED", "the alg %s is not in allowed_algs" % json.dumps(alg))]
    if "kid" in header and not isinstance(header["kid"], str):
        return []
    keys = policy.keys
    if not keys:
        return [_finding("KEY_NOT_FOUND", "the policy has no keys")]
    if "kid" in header:
        key = next((k for k in keys if k.kid == header["kid"]), None)
        if key is None and len(keys) == 1 and keys[0].kid is None:
            key = keys[0]
        if key is None:
            return [_finding("KEY_NOT_FOUND", "no policy key has the token's kid")]
    elif len(keys) == 1:
        key = keys[0]
    else:
        return [_finding("KEY_NOT_FOUND", "the token has no kid and the policy has %d keys" % len(keys))]
    if key.alg != alg:
        return [_finding("KEY_ALG_MISMATCH", "the token alg is %s but the selected key is for %s (RFC 8725 Section 3.1)" % (alg, key.alg))]
    if not token.signature:
        return [_finding("EMPTY_SIGNATURE", "the signature part is empty")]
    if alg != "HS256":
        return [_finding("SIGNATURE_NOT_VERIFIED", "the signature was not verified (this tool verifies HS256 only)", "warning")]
    findings = []
    if len(key.secret) < MIN_HS256_KEY_BYTES:
        findings.append(_finding("WEAK_KEY", "the HS256 key is shorter than 32 bytes (RFC 7518 Section 3.2)"))
    expected = hmac.new(key.secret, token.signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, token.signature):
        findings.append(_finding("BAD_SIGNATURE", "the HS256 signature does not match"))
    return findings


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _claims(payload: Dict[str, Any], policy: Policy, now: int, leeway: int) -> List[Finding]:
    findings = []
    required = set(policy.required_claims)
    if policy.profile:
        required.update(PROFILE_CLAIMS)
    if policy.issuer is not None:
        required.add("iss")
    if policy.audience is not None:
        required.add("aud")
    for name in sorted(required - payload.keys()):
        findings.append(_finding("MISSING_CLAIM", "the payload has no %s claim" % json.dumps(name)))
    for name in ("exp", "nbf", "iat"):
        if name in payload and not _number(payload[name]):
            findings.append(_finding("BAD_CLAIM_TYPE", "the %s claim is not a JSON number" % name))
    names = ("iss", "sub", "jti") + (("client_id",) if policy.profile else ())
    for name in names:
        if name in payload and not isinstance(payload[name], str):
            findings.append(_finding("BAD_CLAIM_TYPE", "the %s claim is not a string" % name))
    if _number(payload.get("exp")) and now >= payload["exp"] + leeway:
        findings.append(_finding("EXPIRED", "the token has expired: now is not before exp plus %d seconds of leeway" % leeway))
    if _number(payload.get("nbf")) and now + leeway < payload["nbf"]:
        findings.append(_finding("NOT_YET_VALID", "the token is not valid yet: now plus %d seconds of leeway is before nbf" % leeway))
    if policy.issuer is not None and isinstance(payload.get("iss"), str) and payload["iss"] != policy.issuer:
        findings.append(_finding("ISSUER_MISMATCH", "the iss claim does not equal the policy issuer"))
    if "aud" in payload:
        aud = payload["aud"]
        if isinstance(aud, str):
            aud = [aud]
        if not isinstance(aud, list) or any(not isinstance(x, str) for x in aud):
            findings.append(_finding("BAD_CLAIM_TYPE", "the aud claim is not a string or an array of strings"))
        elif policy.audience is None:
            findings.append(_finding("AUDIENCE_MISMATCH", "the token has an aud claim but the policy names no audience (RFC 7519 Section 4.1.3)"))
        elif policy.audience not in aud:
            findings.append(_finding("AUDIENCE_MISMATCH", "the aud claim does not contain the policy audience"))
    return findings


def _profile(header: Dict[str, Any], payload: Dict[str, Any]) -> List[Finding]:
    if "typ" not in header:
        return [_finding("BAD_TYP", "the header has no typ; access tokens need typ at+jwt (RFC 9068 Section 2.1)")]
    typ = header["typ"]
    if not isinstance(typ, str):
        return [_finding("BAD_TYP", "the typ header is not a string")]
    normalized = typ.lower() if typ.isascii() else typ
    if typ.isascii() and "/" not in normalized:
        normalized = "application/" + normalized
    findings = []
    if normalized != "application/at+jwt":
        findings.append(_finding("BAD_TYP", "the typ %s is not at+jwt (RFC 9068 Section 4)" % json.dumps(typ)))
    if normalized == "application/jwt" and ("nonce" in payload or "at_hash" in payload):
        findings.append(_finding("LOOKS_LIKE_ID_TOKEN", "this looks like an OpenID Connect ID token, not an access token (RFC 9068 Section 2.1)", "warning"))
    return findings


def check_token(text: str, policy: Policy, now: int, leeway: int = 0) -> List[Finding]:
    token, findings = parse_token(text)
    if findings:
        return sort_findings(findings)
    findings = _header(token.header) + _algorithm(token, policy) + _claims(token.payload, policy, now, leeway)
    if policy.profile:
        findings += _profile(token.header, token.payload)
    return sort_findings(findings)
