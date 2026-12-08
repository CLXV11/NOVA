import unittest

import nova


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.responses.pop(0)


class GraphApiSafetyTests(unittest.TestCase):
    def test_rejects_untrusted_pagination_hosts(self):
        api = nova.FacebookGraphAPI("secret-token")
        self.assertIsNone(api._safe_graph_url(
            "https://attacker.example/v18.0/123/reactions?access_token=secret-token"
        ))
        self.assertIsNone(api._safe_graph_url(
            "http://graph.facebook.com/v18.0/123/reactions"
        ))
        self.assertIsNone(api._safe_graph_url(
            "https://graph.facebook.com.attacker.example/v18.0/123/reactions"
        ))

    def test_strips_token_from_pagination_url(self):
        api = nova.FacebookGraphAPI("secret-token")
        safe = api._safe_graph_url(
            "https://graph.facebook.com/v18.0/123/reactions?after=abc&access_token=leaked"
        )
        self.assertEqual(
            safe,
            "https://graph.facebook.com/v18.0/123/reactions?after=abc"
        )
        self.assertNotIn("secret-token", safe)

    def test_untrusted_next_link_is_never_requested(self):
        api = nova.FacebookGraphAPI("secret-token")
        api.session = FakeSession([
            FakeResponse({
                "data": [{"id": "1"}],
                "paging": {"next": "https://attacker.example/steal?x=1"},
            })
        ])

        result = api.get_post_reactions("123", limit=200)

        self.assertEqual(result, [{"id": "1"}])
        self.assertEqual(len(api.session.calls), 1)
        url, kwargs = api.session.calls[0]
        self.assertTrue(url.startswith("https://graph.facebook.com/v18.0/"))
        self.assertEqual(kwargs["params"]["access_token"], "secret-token")
        self.assertEqual(kwargs["timeout"], nova.Config.REQUEST_TIMEOUT)

    def test_trusted_pagination_keeps_cursor_and_uses_explicit_token(self):
        api = nova.FacebookGraphAPI("secret-token")
        api.session = FakeSession([
            FakeResponse({
                "data": [{"id": "1"}],
                "paging": {
                    "next": "https://graph.facebook.com/v18.0/123/reactions?after=cursor&access_token=embedded"
                },
            }),
            FakeResponse({"data": [{"id": "2"}]}),
        ])

        result = api.get_post_reactions("123", limit=2)

        self.assertEqual([item["id"] for item in result], ["1", "2"])
        self.assertEqual(len(api.session.calls), 2)
        second_url, second_kwargs = api.session.calls[1]
        self.assertIn("after=cursor", second_url)
        self.assertNotIn("access_token", second_url)
        self.assertEqual(second_kwargs["params"]["access_token"], "secret-token")

    def test_invalid_user_id_is_rejected_before_network_request(self):
        api = nova.FacebookGraphAPI("secret-token")
        api.session = FakeSession([])
        self.assertIsNone(api.get_user_profile("123/../../attacker"))
        self.assertEqual(api.session.calls, [])

    def test_scoring_normalizes_only_active_weights(self):
        features = nova.ProfileFeatures()
        engine = nova.ScoringEngine()
        engine.weights = {
            "profile_completeness": 0.5,
            "account_age": 0.5,
        }
        result = engine.calculate_score(features)
        self.assertEqual(result.risk_score, 95)


if __name__ == "__main__":
    unittest.main()
