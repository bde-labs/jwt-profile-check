"""Decode compact JWS structure without establishing trust."""
import base64
import json
from typing import NamedTuple

from .jsonguard import JsonGuardError, load_json

B64URL_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
PART_NAMES = ("header", "payload", "signature")


class Finding(NamedTuple):
    severity: str
    code: str
    message: str


class Token(NamedTuple):
    signing_input: bytes
    header: dict
    payload: dict
    signature: bytes


def b64url_decode(text):
    if any(char not in B64URL_CHARS for char in text) or len(text) % 4 == 1:
        return None
    decoded = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=") != text:
        return None
    return decoded


def parse_token(text):
    parts = text.split(".")
    if len(parts) == 5:
        return None, [Finding("error", "ENCRYPTED_TOKEN", "encrypted token, not supported (5 parts)")]
    if len(parts) != 3:
        return None, [Finding("error", "BAD_SEGMENT_COUNT", "a signed JWT has 3 dot-separated parts; this one has %d" % len(parts))]
    decoded = [b64url_decode(part) for part in parts]
    findings = [Finding("error", "BAD_BASE64URL", "the %s part is not unpadded base64url" % name)
                for name, value in zip(PART_NAMES, decoded) if value is None]
    if findings:
        return None, findings
    objects = []
    for name, value in zip(PART_NAMES[:2], decoded[:2]):
        try:
            parsed = load_json(value.decode("utf-8"))
        except UnicodeDecodeError:
            findings.append(Finding("error", "BAD_UTF8", "the %s is not valid UTF-8" % name))
            continue
        except JsonGuardError as exc:
            if exc.kind == "duplicate":
                code = "DUPLICATE_MEMBER"
                message = "the %s has the member name %s more than once" % (name, json.dumps(exc.name))
            elif exc.kind == "limit":
                code = "JSON_LIMIT"
                message = "the %s nests deeper than 32 levels or has a number longer than 40 characters" % name
            else:
                code = "BAD_JSON"
                message = "the %s is not valid JSON" % name
            findings.append(Finding("error", code, message))
            continue
        if not isinstance(parsed, dict):
            findings.append(Finding("error", "NOT_OBJECT", "the %s is not a JSON object" % name))
        else:
            objects.append(parsed)
    if findings:
        return None, findings
    return Token((parts[0] + "." + parts[1]).encode("ascii"), objects[0], objects[1], decoded[2]), []
