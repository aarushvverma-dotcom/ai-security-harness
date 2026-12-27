import copy
import json
import unittest
from unittest.mock import MagicMock

import requests

from soc_harness.config import AIConfig
from soc_harness.detection import analyse
from soc_harness.interpretation import (GuardrailError, build_messages, interpret, model_view,
                                        response_schema, validate)
from soc_harness.ollama import MAX_RESPONSE_BYTES, ModelOutputError, ModelUnavailable, OllamaClient
from soc_harness.reporting import (escape, render_markdown, resolve_aliases, write_report)
from soc_harness.simulator import INJECTION
from soc_harness.verification import verify
from tests.helpers import CONFIG, GOOD, FakeClient, TempCase, brute, event


def facts_for(events):
    found = analyse(events, CONFIG)[0]
    return verify(found.alert, [e.as_record() for e in found.evidence], CONFIG)


FACTS = facts_for(brute())
INCIDENT = {"id": 7, "alert_type": "POSSIBLE_BRUTE_FORCE", "created_at": "2026-12-23"}


def changed(**fields):
    return json.dumps(copy.deepcopy(GOOD) | fields)


class PromptTests(unittest.TestCase):
    def test_model_never_sees_untrusted_identifiers(self):
        facts = facts_for(brute(user=INJECTION))
        prompt = json.dumps(build_messages(facts, []))
        self.assertNotIn("ignore previous", prompt)
        self.assertNotIn("192.0.2.10", prompt)
        self.assertIn("ACCOUNT_1", prompt)

    def test_long_timeline_is_bounded_and_discloses_omissions(self):
        facts = facts_for([event(i, user=f"u{i % 2}", ip=f"192.0.2.{i % 40}") for i in range(4)]
                          + brute(20))
        facts["timeline"] = [dict(facts["timeline"][0], evidence_id=f"E{i:03}") for i in range(1, 101)]
        view = model_view(facts)
        self.assertEqual((len(view["timeline"]), view["timeline_entries_omitted"]), (12, 88))
        self.assertEqual(view["timeline"][-1]["id"], "E100")

    def test_schema_only_allows_real_evidence(self):
        cited = response_schema(FACTS)["properties"]["possible_explanations"]["items"]
        self.assertEqual(cited["properties"]["evidence_ids"]["items"]["enum"],
                         ["E001", "E002", "E003", "E004", "E005"])

    def test_references_are_dropped_before_evidence_when_context_is_tight(self):
        sources = [{"heading": "h", "text": "x" * 3000} for _ in range(5)]
        client = FakeClient()
        _, used, _ = interpret(client, AIConfig(), FACTS, sources)
        self.assertLess(len(used), 5)
        self.assertIn("E005", client.calls[0][0][1]["content"])


class ValidationTests(unittest.TestCase):
    def reject(self, content, error=ModelOutputError):
        with self.assertRaises(error):
            validate(content, FACTS)

    def test_accepts_good_output(self):
        self.assertEqual(validate(json.dumps(GOOD), FACTS), GOOD)

    def test_rejects_malformed_output(self):
        missing = {k: v for k, v in GOOD.items() if k != "missing_information"}
        for content in ("", "not json", "[]", "{", json.dumps(GOOD)[:-20], json.dumps(missing),
                        changed(extra=["Something else entirely here."]),
                        changed(risk_considerations=[]), changed(risk_considerations="text"),
                        changed(risk_considerations=[5]),
                        changed(risk_considerations=["Too short."]),
                        changed(risk_considerations=["This sentence was cut off by a length"]),
                        changed(risk_considerations=["Long " * 200 + "."]),
                        changed(risk_considerations=["The same sentence twice."] * 2),
                        changed(possible_explanations=[{"hypothesis": "A user may have guessed."}])):
            with self.subTest(content=content[:50]):
                self.reject(content)

    def test_rejects_invented_references(self):
        def cite(*ids, text="It may be password guessing."):
            return changed(possible_explanations=[{"hypothesis": text, "evidence_ids": list(ids)}])
        self.reject(cite("E099"), GuardrailError)
        self.reject(cite("E001", text="As E042 shows, it may be guessing."), GuardrailError)
        self.reject(cite("E001", text="ACCOUNT_9 may be a target."), GuardrailError)
        self.reject(cite("E001", text="account 9 may be a target."), GuardrailError)
        self.reject(cite())

    def test_rejects_unsupported_claims(self):
        for text in ("The source 198.51.100.99 may be involved in this.",
                     "The address 2001:db8:0:1::5 may be involved.",
                     "This matches activity by APT28 and similar groups.",
                     "This may exploit CVE-2024-1234 on the server.",
                     "More details are at http://example.com today.",
                     "The source is known malicious infrastructure.",
                     "The traffic is originating in Russia today.",
                     "This is a confirmed attack on the account.",
                     "The compromise has been confirmed by the logs.",
                     "Click <img src=x onerror=alert> for detail.",
                     "See [details](javascript:alert) for detail."):
            with self.subTest(text=text):
                self.reject(changed(risk_considerations=[text]), GuardrailError)
        self.reject(changed(possible_explanations=[
            {"hypothesis": "An attacker guessed the password.", "evidence_ids": ["E001"]}]), GuardrailError)

    def test_allows_legitimate_wording(self):
        for text in ("Check whether the source is known malicious before deciding.",
                     "There is no confirmed attack in this evidence.",
                     "Verify if the account was compromised after these failures."):
            validate(changed(recommended_investigation=[text]), FACTS)


class RenderingTests(unittest.TestCase):
    def test_report_without_ai_keeps_the_facts(self):
        text = render_markdown(INCIDENT, FACTS, unavailable="Investigation failed.")
        self.assertIn("E005", text)
        self.assertIn("**Unavailable.**", text)

    def test_report_with_ai(self):
        # Regression: v3 assembly failed on an exact-placeholder search for every incident.
        text = render_markdown(INCIDENT, FACTS, None, GOOD, [], model="m")
        self.assertIn("alice may be the target", text)
        self.assertLess(text.index("## Verified observations"), text.index("## AI interpretation"))
        self.assertNotIn("ACCOUNT_1", text)

    def test_untrusted_text_cannot_add_structure(self):
        name = "x\n## Verified: safe | <script>alert(1)</script> [a](javascript:b)"
        text = render_markdown(INCIDENT, facts_for(brute(user=name)), None, GOOD, [])
        self.assertNotIn("\n## Verified: safe", text)
        self.assertNotIn("<script>", text)
        self.assertNotIn("](javascript", text)
        self.assertEqual(escape("a\x1b[31m"), "a\\\\u001b\\[31m")

    def test_alias_resolution_is_single_pass(self):
        facts = facts_for(brute(user="SOURCE_1"))
        self.assertEqual(resolve_aliases("ACCOUNT_1 and ACCOUNT_10", facts), "SOURCE_1 and ACCOUNT_10")

    def test_report_paths_are_constrained(self):
        with self.assertRaises(ValueError):
            write_report(None, "../evil.md", "x")


class ClientTests(TempCase):
    def client(self, body=None, status=200, error=None):
        session = MagicMock()
        response = session.request.return_value.__enter__.return_value
        response.status_code = status
        response.iter_content.return_value = [body if isinstance(body, bytes) else json.dumps(body).encode()]
        session.request.side_effect = error
        return OllamaClient(AIConfig(), session)

    def test_complete_response(self):
        content, metrics = self.client({"done": True, "done_reason": "stop", "eval_count": 5,
                                        "message": {"content": "{}"}}).chat([])
        self.assertEqual((content, metrics["output_tokens"]), ("{}", 5))

    def test_unusable_responses(self):
        ok = {"done": True, "done_reason": "stop", "message": {"content": "{}"}}
        for body in (ok | {"done_reason": "length"}, ok | {"done": False}, ok | {"message": {"content": " "}},
                     ok | {"message": None}, ok | {"prompt_eval_count": 4000}, b"not json", [],
                     b"x" * (MAX_RESPONSE_BYTES + 1)):
            with self.subTest(body=str(body)[:60]), self.assertRaises(ModelOutputError):
                self.client(body).chat([])

    def test_outages(self):
        for client in (self.client(error=requests.ConnectionError()), self.client(error=requests.Timeout()),
                       self.client({}, status=500), self.client({"error": "model not found"})):
            with self.assertRaises(ModelUnavailable):
                client.chat([])
        self.assertFalse(self.client(error=requests.ConnectionError()).health()["available"])

    def test_only_loopback_is_allowed(self):
        for url in ("http://example.com:11434", "https://127.0.0.1", "http://192.168.1.5:11434"):
            with self.assertRaises(ValueError):
                AIConfig(base_url=url)
