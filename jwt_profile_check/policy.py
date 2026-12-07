"""Load and validate an offline checking policy."""
from typing import NamedTuple, Optional, Tuple

from .compact import b64url_decode
from .jsonguard import JsonGuardError, load_json

KNOWN_ALGS = ("HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "ES256K", "PS256", "PS384", "PS512", "EdDSA")
PROFILES = ("at+jwt",)
POLICY_MEMBERS = ("allow_none", "allowed_algs", "audience", "issuer", "keys", "profile", "required_claims")
KEY_MEMBERS = ("alg", "k", "kid")


class PolicyError(Exception):
    pass


class Key(NamedTuple):
    kid: Optional[str]
    alg: str
    secret: Optional[bytes]


class Policy(NamedTuple):
    allowed_algs: Tuple[str, ...]
    allow_none: bool
    issuer: Optional[str]
    audience: Optional[str]
    profile: Optional[str]
    required_claims: Tuple[str, ...]
    keys: Tuple[Key, ...]


def _string_list(value, name):
    if not isinstance(value, list) or not value or any(not isinstance(item, str) or not item for item in value):
        raise PolicyError("%s must be a non-empty array of strings" % name)
    if len(set(value)) != len(value):
        raise PolicyError("%s has a repeated value" % name)
    return tuple(value)


def load_policy(text):
    try:
        data = load_json(text)
    except JsonGuardError as exc:
        messages = {"duplicate": "the policy has a member name more than once",
                    "limit": "the policy exceeds a nesting or number limit",
                    "invalid": "the policy is not valid JSON"}
        raise PolicyError(messages[exc.kind]) from exc
    if not isinstance(data, dict):
        raise PolicyError("the policy is not a JSON object")
    if any(name not in POLICY_MEMBERS for name in data):
        raise PolicyError("the policy has an unknown member")
    if "allowed_algs" not in data:
        raise PolicyError("allowed_algs is required")
    allowed = _string_list(data["allowed_algs"], "allowed_algs")
    for alg in allowed:
        if alg == "none":
            raise PolicyError("allowed_algs must not list none; use allow_none")
        if alg not in KNOWN_ALGS:
            raise PolicyError("allowed_algs has an unknown algorithm")
    allow_none = data.get("allow_none", False)
    if not isinstance(allow_none, bool):
        raise PolicyError("allow_none must be true or false")
    for name in ("issuer", "audience", "profile"):
        if name in data and (not isinstance(data[name], str) or not data[name]):
            raise PolicyError("%s must be a non-empty string" % name)
    issuer, audience, profile = (data.get(name) for name in ("issuer", "audience", "profile"))
    if profile is not None and profile not in PROFILES:
        raise PolicyError("profile must be at+jwt")
    if profile is not None and (issuer is None or audience is None):
        raise PolicyError("profile at+jwt requires issuer and audience")
    required = _string_list(data["required_claims"], "required_claims") if "required_claims" in data else ()
    entries = data.get("keys", [])
    if not isinstance(entries, list):
        raise PolicyError("keys must be an array")
    keys = []
    for i, entry in enumerate(entries):
        prefix = "keys[%d]" % i
        if not isinstance(entry, dict):
            raise PolicyError(prefix + " must be an object")
        if any(name not in KEY_MEMBERS for name in entry):
            raise PolicyError(prefix + " has an unknown member")
        alg = entry.get("alg")
        if not isinstance(alg, str) or alg not in allowed:
            raise PolicyError(prefix + ".alg must be one of allowed_algs")
        kid = entry.get("kid")
        if "kid" in entry and (not isinstance(kid, str) or not kid):
            raise PolicyError(prefix + ".kid must be a non-empty string")
        key_bytes = None
        if alg == "HS256":
            if not isinstance(entry.get("k"), str):
                raise PolicyError(prefix + ".k is required for HS256")
            key_bytes = b64url_decode(entry["k"])
            if not key_bytes:
                raise PolicyError(prefix + ".k must be non-empty unpadded base64url")
        elif "k" in entry:
            raise PolicyError(prefix + ".k is only allowed for HS256")
        keys.append(Key(kid, alg, key_bytes))
    if len(keys) > 1:
        if any(key.kid is None for key in keys):
            raise PolicyError("every key needs a kid when there is more than one key")
        if len({key.kid for key in keys}) != len(keys):
            raise PolicyError("two keys have the same kid")
    return Policy(allowed, allow_none, issuer, audience, profile, required, tuple(keys))
