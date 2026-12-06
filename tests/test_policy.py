import json
import unittest

from jwt_profile_check.policy import Key, Policy, PolicyError, load_policy

from tests.jwtkit import TEST_KEY, access_policy, b64url

K = b64url(TEST_KEY)


class PolicyTests(unittest.TestCase):
    def test_minimal_policy_defaults(self):
        self.assertEqual(
            load_policy('{"allowed_algs": ["RS256"]}'),
            Policy(("RS256",), False, None, None, None, (), ()),
        )

    def test_access_policy_loads(self):
        policy = load_policy(access_policy(required_claims=["scope"], allow_none=True))
        self.assertEqual(policy.allowed_algs, ("HS256", "RS256"))
        self.assertTrue(policy.allow_none)
        self.assertEqual(policy.issuer, "https://issuer.example")
        self.assertEqual(policy.audience, "https://api.example")
        self.assertEqual(policy.profile, "at+jwt")
        self.assertEqual(policy.required_claims, ("scope",))
        self.assertEqual(
            policy.keys, (Key("k1", "HS256", TEST_KEY), Key("r1", "RS256", None))
        )

    def test_policy_errors(self):
        hs = {"alg": "HS256", "k": K}
        cases = [
            ("{", "the policy is not valid JSON"),
            ('{"allowed_algs":["HS256"],"allowed_algs":["HS256"]}', "the policy has a member name more than once"),
            ('{"a":' + "[" * 40 + "]" * 40 + "}", "the policy exceeds a nesting or number limit"),
            ("[]", "the policy is not a JSON object"),
            ({"allowed_algs": ["HS256"], "algs": []}, "the policy has an unknown member"),
            ({}, "allowed_algs is required"),
            ({"allowed_algs": []}, "allowed_algs must be a non-empty array of strings"),
            ({"allowed_algs": "HS256"}, "allowed_algs must be a non-empty array of strings"),
            ({"allowed_algs": ["HS256", 5]}, "allowed_algs must be a non-empty array of strings"),
            ({"allowed_algs": [""]}, "allowed_algs must be a non-empty array of strings"),
            ({"allowed_algs": ["HS256", "HS256"]}, "allowed_algs has a repeated value"),
            ({"allowed_algs": ["none"]}, "allowed_algs must not list none; use allow_none"),
            ({"allowed_algs": ["hs256"]}, "allowed_algs has an unknown algorithm"),
            ({"allowed_algs": ["HS256"], "allow_none": "yes"}, "allow_none must be true or false"),
            ({"allowed_algs": ["HS256"], "issuer": ""}, "issuer must be a non-empty string"),
            ({"allowed_algs": ["HS256"], "audience": ["a"]}, "audience must be a non-empty string"),
            ({"allowed_algs": ["HS256"], "profile": "jwt"}, "profile must be at+jwt"),
            ({"allowed_algs": ["HS256"], "profile": 1}, "profile must be a non-empty string"),
            ({"allowed_algs": ["HS256"], "profile": "at+jwt", "audience": "a"}, "profile at+jwt requires issuer and audience"),
            ({"allowed_algs": ["HS256"], "profile": "at+jwt", "issuer": "i"}, "profile at+jwt requires issuer and audience"),
            ({"allowed_algs": ["HS256"], "required_claims": []}, "required_claims must be a non-empty array of strings"),
            ({"allowed_algs": ["HS256"], "required_claims": ["sub", "sub"]}, "required_claims has a repeated value"),
            ({"allowed_algs": ["HS256"], "keys": {}}, "keys must be an array"),
            ({"allowed_algs": ["HS256"], "keys": ["k"]}, "keys[0] must be an object"),
            ({"allowed_algs": ["HS256"], "keys": [dict(hs, use="sig")]}, "keys[0] has an unknown member"),
            ({"allowed_algs": ["HS256"], "keys": [{"k": K}]}, "keys[0].alg must be one of allowed_algs"),
            ({"allowed_algs": ["HS256"], "keys": [{"alg": "RS256"}]}, "keys[0].alg must be one of allowed_algs"),
            ({"allowed_algs": ["HS256"], "keys": [dict(hs, kid="")]}, "keys[0].kid must be a non-empty string"),
            ({"allowed_algs": ["HS256"], "keys": [dict(hs, kid=7)]}, "keys[0].kid must be a non-empty string"),
            ({"allowed_algs": ["HS256"], "keys": [{"alg": "HS256"}]}, "keys[0].k is required for HS256"),
            ({"allowed_algs": ["HS256"], "keys": [{"alg": "HS256", "k": ""}]}, "keys[0].k must be non-empty unpadded base64url"),
            ({"allowed_algs": ["HS256"], "keys": [{"alg": "HS256", "k": K + "="}]}, "keys[0].k must be non-empty unpadded base64url"),
            ({"allowed_algs": ["RS256"], "keys": [{"alg": "RS256", "k": K}]}, "keys[0].k is only allowed for HS256"),
            (
                {"allowed_algs": ["HS256"], "keys": [dict(hs, kid="a"), hs]},
                "every key needs a kid when there is more than one key",
            ),
            (
                {"allowed_algs": ["HS256"], "keys": [dict(hs, kid="a"), dict(hs, kid="a")]},
                "two keys have the same kid",
            ),
        ]
        for policy, message in cases:
            text = policy if isinstance(policy, str) else json.dumps(policy)
            with self.assertRaises(PolicyError) as caught:
                load_policy(text)
            self.assertEqual(str(caught.exception), message, text)
            self.assertNotIn(K, str(caught.exception))


if __name__ == "__main__":
    unittest.main()
