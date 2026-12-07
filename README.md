# jwt-profile-check

Services that accept JWTs keep accepting alg: none, ID tokens as access tokens and wrong audiences; this tool reports offline whether a saved token passes RFC 7519, RFC 8725 and RFC 9068 rules and why.

![Checks](https://github.com/bde-labs/jwt-profile-check/actions/workflows/checks.yml/badge.svg) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-blue) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## 30-second Quickstart

```sh
uvx --from git+https://github.com/bde-labs/jwt-profile-check jwt-profile-check check token.jwt --policy policy.json --now 1767225900
pipx install git+https://github.com/bde-labs/jwt-profile-check
python3 -B -m jwt_profile_check check samples/access-token.jwt --policy samples/access-policy.json --now 1767225900
```

From a clone, check the sample ID token:

```text
$ python3 -B -m jwt_profile_check check samples/id-token.jwt --policy samples/access-policy.json --now 1767225900
error BAD_TYP: the typ "JWT" is not at+jwt (RFC 9068 Section 4)
error MISSING_CLAIM: the payload has no "client_id" claim
error MISSING_CLAIM: the payload has no "jti" claim
warning LOOKS_LIKE_ID_TOKEN: this looks like an OpenID Connect ID token, not an access token (RFC 9068 Section 2.1)
result: fail
summary: 3 errors, 1 warnings
```

## Usage and policy

`jwt-profile-check check TOKEN_FILE --policy POLICY_FILE --now SECONDS` reads a saved compact token and a JSON policy. Supply the current time as whole Unix seconds with `--now`. Optional `--leeway` sets 0 to 300 seconds of clock tolerance, `--json` emits one JSON line, and `--strict` treats warnings as failures. Exit codes are 0 for pass, 1 for fail, and 2 for usage, file or policy errors.

A policy can contain every member shown here:

```json
{
  "allowed_algs": ["HS256", "RS256"],
  "allow_none": false,
  "issuer": "https://issuer.example",
  "audience": "https://api.example",
  "profile": "at+jwt",
  "required_claims": ["sub"],
  "keys": [
    {"kid": "k1", "alg": "HS256", "k": "bWFkZS11cC1oczI1Ni1rZXktZm9yLXRlc3RzLW9ubHktMDEyMzQ1Njc4OQ"},
    {"kid": "r1", "alg": "RS256"}
  ]
}
```

`allowed_algs` is required and must list known algorithms other than `none`; use `allow_none` to allow unsecured tokens outside the profile. The optional `issuer` and `audience` require exact matches. The `profile` value `at+jwt` needs both `issuer` and `audience`. `required_claims` adds required payload names. Each key names an allowed `alg`; `kid` selects a key and is required on every key when there are several. HS256 keys require `k`, an unpadded base64url encoding of the key bytes. Other algorithms must omit `k`.

## What it checks

- Compact structure, base64url, JSON objects, duplicate members and parsing limits, including Erratum 8060.
- Header parameters, allowed algorithms, key selection, key strength and HS256 signatures.
- Required claims, claim types, expiration, not-before time, issuer and audience.
- The RFC 9068 access-token profile, including type and required claims.

## Signature bytes

The signature is checked over the received encoded header and payload, because changing JSON whitespace changes the signed bytes. The RFC 7519 Section 3.1 signature is `dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk`; the LF-variant signature is `RJVB43UNCkaDVDMvUPwBBqnvDDUps7RBNA9dIskhBc4`.

## Scope and non-goals

HS256 is the only verified algorithm. A non-HS256 token can pass with only a `SIGNATURE_NOT_VERIFIED` warning; use `--strict` to make that a failure. Nested JWTs, JWE, JWK Set fetching, DPoP, token exchange, signing and network calls are outside scope. No key text or claim values are printed. Samples are RFC examples or made up.

## Contributing

Issues, fixtures and pull requests are welcome. Run `bash check` from the project directory.

Report bugs or request checks at https://github.com/bde-labs/jwt-profile-check/issues. Ask questions and share fixtures at https://github.com/bde-labs/jwt-profile-check/discussions.
