import re

from soc_harness.dashboard import column_chart, create_app
from soc_harness.monitor import LogMonitor
from soc_harness.simulator import INJECTION
from soc_harness.worker import InvestigationWorker
from dataclasses import replace
from tests.helpers import GOOD, FakeClient, TempCase, record

XSS = "<script>alert(1)</script>"


class DashboardTests(TempCase):
    def setUp(self):
        super().setUp()
        self.db = self.store()
        self.write([record(i, user=XSS) for i in range(5)] + [record(100 + i, user="bob") for i in range(5)])
        LogMonitor(self.settings, self.db, from_start=True).poll()
        self.client = self.app()

    def app(self, **changes):
        return create_app(replace(self.settings, **changes), self.db, FakeClient()).test_client()

    def token(self, client=None):
        page = (client or self.client).get("/incidents/1").get_data(as_text=True)
        return re.search(r'name="csrf" value="([^"]+)"', page)[1]

    def post(self, path, **data):
        return self.client.post(path, data={"csrf": self.token(), **data}, follow_redirects=True)

    def test_pages_render_and_escape_untrusted_text(self):
        for path in ("/", "/incidents", "/incidents/1", "/audit"):
            response = self.client.get(path)
            text = response.get_data(as_text=True)
            self.assertEqual(response.status_code, 200, path)
            self.assertNotIn(XSS, text)
            self.assertIn("script-src 'self'", response.headers["Content-Security-Policy"])
            self.assertNotRegex(text, r"<script(?! src=)|\sstyle=|\son\w+=")
        self.assertIn("&lt;script&gt;", self.client.get("/incidents/1").text)

    def test_facts_and_hypotheses_are_separate(self):
        InvestigationWorker(self.settings, self.db, FakeClient(GOOD)).run_once()
        text = self.client.get("/incidents/1").text
        self.assertLess(text.index("Verified observations"), text.index("AI hypotheses, not facts"))
        self.assertNotIn("ACCOUNT_1", text)

    def test_filters(self):
        self.assertIn("1 incident<", self.client.get("/incidents?text=bob").text)
        self.assertIn("No incidents match", self.client.get("/incidents?severity=critical").text)
        self.assertIn("2 incidents<", self.client.get("/incidents?since=2026-12-23&until=2026-12-23").text)
        for odd in ("page=-5", "page=x", "since=junk", "sort=;drop", "page=99999999999"):
            self.assertEqual(self.client.get("/incidents?" + odd).status_code, 200)

    def test_analyst_journey(self):
        self.assertIn("Status changed", self.post("/incidents/1/status", status="investigating").text)
        self.assertIn("Severity changed", self.post("/incidents/1/severity", severity="low").text)
        self.assertIn("&lt;b&gt;hi", self.post("/incidents/1/note", body="<b>hi").text)
        self.assertIn("Not changed", self.post("/incidents/1/severity", severity="nope").text)
        self.assertIn("Not changed", self.post("/incidents/1/investigate").text)     # already queued
        got = self.db.get(1)
        self.assertEqual((got["status"], got["severity"], len(got["notes"])), ("investigating", "low", 1))

    def test_retry_failed_investigation(self):
        self.db.fail(self.db.claim("w", 60), "w", "output", "bad", None)
        self.assertIn("Retry investigation", self.client.get("/incidents/1").text)
        self.assertIn("queued", self.post("/incidents/1/investigate").text)
        self.assertEqual(self.db.get(1)["investigation_status"], "pending")

    def test_export(self):
        response = self.client.get("/incidents/1/report.md")
        self.assertIn('filename="incident_000001.md"', response.headers["Content-Disposition"])
        self.assertNotIn(XSS, response.text)

    def test_state_changes_need_a_token_and_same_origin(self):
        path, token = "/incidents/1/status", self.token()
        self.assertEqual(self.client.post(path, data={"status": "resolved"}).status_code, 400)
        self.assertEqual(self.client.post(path, data={"csrf": "é", "status": "resolved"}).status_code, 400)
        self.assertEqual(self.client.post(path, data={"csrf": token, "status": "resolved"},
                                          headers={"Origin": "http://evil.test"}).status_code, 403)
        self.assertEqual(self.app().post(path, data={"csrf": token}).status_code, 400)
        self.assertEqual(self.db.get(1)["status"], "open")

    def test_browser_form_posts_are_accepted(self):
        # Regression: "no-referrer" made real browsers send "Origin: null", refusing every form.
        self.assertEqual(self.client.get("/").headers["Referrer-Policy"], "same-origin")
        data = {"csrf": self.token(), "status": "resolved"}
        for origin, code in (("null", 403), ("http://localhost", 302)):
            self.assertEqual(self.client.post("/incidents/1/status", data=data,
                                              headers={"Origin": origin}).status_code, code)

    def test_foreign_host_is_refused(self):
        self.assertEqual(self.client.get("/", headers={"Host": "evil.test"}).status_code, 403)
        self.assertEqual(self.client.get("/", headers={"Host": "127.0.0.1:8765"}).status_code, 200)

    def test_missing_and_oversized_requests(self):
        for path in ("/incidents/999", "/nope", "/incidents/1/../../x", "/static/../config.py"):
            self.assertEqual(self.client.get(path).status_code, 404, path)
        self.assertEqual(self.client.post("/incidents/1/note", data={"body": "x" * 100_000}).status_code, 413)

    def test_simulator_exists_only_in_the_demo_profile(self):
        self.assertEqual(self.client.post("/demo/simulate", data={"csrf": self.token()}).status_code, 404)
        self.assertNotIn("Demonstration data", self.client.get("/").text)
        demo = self.app(dataset="demo")
        self.assertIn("Demonstration data", demo.get("/").text)
        demo.post("/demo/simulate", data={"csrf": self.token(demo), "scenario": "prompt_injection"})
        self.assertIn(INJECTION, self.settings.log_file.read_text("utf-8"))

    def test_status_is_truthful(self):
        def states():
            return {s["name"]: s["state"] for s in self.client.get("/api/status").json["services"]}
        self.assertEqual(states()["Monitor"], "stopped")
        self.db.heartbeat("monitor", "watching")
        self.assertEqual(states()["Monitor"], "watching")
        self.clock.advance(60)
        self.assertEqual(states()["Monitor"], "not responding")

    def test_empty_database(self):
        self.settings = replace(self.settings, database=self.folder / "empty.db")
        app = create_app(self.settings, self.store(), FakeClient()).test_client()
        self.assertIn("No active incidents", app.get("/").text)
        self.assertIn("No incidents recorded yet", app.get("/incidents").text)
        self.assertIsNone(column_chart([]))
