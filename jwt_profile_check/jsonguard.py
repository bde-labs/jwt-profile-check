"""Parse JSON with limits and duplicate member detection."""
import json

MAX_DEPTH = 32
MAX_NUMBER_CHARS = 40


class JsonGuardError(Exception):
    def __init__(self, kind, name=None):
        super().__init__(kind)
        self.kind = kind
        self.name = name


class _Duplicate(Exception):
    pass


class _Limit(Exception):
    pass


class _Invalid(Exception):
    pass


def nesting_depth(text):
    depth = 0
    deepest = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif char in "]}":
            depth -= 1
    return deepest


def _pairs(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise _Duplicate(name)
        result[name] = value
    return result


def _int(text):
    if len(text) > MAX_NUMBER_CHARS:
        raise _Limit()
    return int(text)


def _float(text):
    if len(text) > MAX_NUMBER_CHARS:
        raise _Limit()
    value = float(text)
    if value == float('inf') or value == float('-inf'):
        raise _Limit()
    return value


def _constant(text):
    raise _Invalid()


def load_json(text):
    if nesting_depth(text) > MAX_DEPTH:
        raise JsonGuardError("limit")
    try:
        return json.loads(text, object_pairs_hook=_pairs, parse_int=_int,
                          parse_float=_float, parse_constant=_constant)
    except _Duplicate as exc:
        raise JsonGuardError("duplicate", exc.args[0]) from exc
    except (_Limit, RecursionError) as exc:
        raise JsonGuardError("limit") from exc
    except (_Invalid, ValueError) as exc:
        raise JsonGuardError("invalid") from exc
