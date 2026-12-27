"""Local SOC dashboard. Server-rendered, loopback only, no inline script or style."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import time
from urllib.parse import urlencode, urlsplit

from flask import (Flask, Response, abort, flash, jsonify, redirect, render_template, request,
                   session, url_for)

from .assessment import ATTACK_MAPPING, SEVERITIES
from .config import Settings, is_loopback
from .detection import (ALERT_TYPES, BRUTE_FORCE, DISTRIBUTED, OFF_HOURS, SPRAYING,
                        SUCCESS_AFTER_FAILURES)
from .ollama import OllamaClient
from .reporting import present_interpretation, report_for
from .simulator import SCENARIOS, append, generate
from .storage import INVESTIGATION_STATUSES, STATUSES, TRANSITIONS, ConflictError, Store

log = logging.getLogger("harness.dashboard")
ACTOR = "analyst"
PER_PAGE = 25
TYPE_LABELS = {
    BRUTE_FORCE: "Possible brute force", SPRAYING: "Possible password spraying",
    DISTRIBUTED: "Possible distributed brute force",
    SUCCESS_AFTER_FAILURES: "Success after repeated failures", OFF_HOURS: "Off-hours login",
}
STATUS_LABELS = {"open": "Open", "investigating": "Investigating", "resolved": "Resolved",
                 "false_positive": "False positive"}
ACTIONS = {"open": "Reopen", "investigating": "Acknowledge and investigate", "resolved": "Resolve",
           "false_positive": "Mark false positive"}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
       "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")


def visible(value) -> str:
    """Show control and bidirectional characters instead of letting them act."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in str(value))


def column_chart(days: list[dict]) -> dict | None:
    """Geometry for a stacked daily column chart, drawn as SVG by the template."""
    peak = max((sum(d["counts"].values()) for d in days), default=0)
    if not peak:
        return None
    step = next(s for s in (1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 10 ** 9) if peak / s <= 4)
    top = -(-peak // step) * step
    width, height, left = 640, 150, 34
    band = (width - left) / len(days)
    columns = []
    for i, day in enumerate(days):
        x, y, parts = left + i * band + (band - 20) / 2, float(height), []
        for index, kind in enumerate(ALERT_TYPES, 1):
            count = day["counts"].get(kind, 0)
            if count:
                size = count / top * height
                y -= size
                # A 2px gap in the surface colour separates stacked segments.
                parts.append({"y": round(y, 1), "h": round(max(size - 2 * bool(parts), 1), 1), "slot": index})
        total = sum(day["counts"].values())
        tip = f"{day['day']}: {total} incident(s)" + "".join(
            f"\n{TYPE_LABELS[k]}: {n}" for k, n in day["counts"].items())
        columns.append({"x": round(x, 1), "band_x": round(left + i * band, 1), "band": round(band, 1),
                        "label": day["day"][5:], "show": i % 2 == (len(days) - 1) % 2,
                        "parts": parts, "tip": tip})
    ticks = [{"value": v, "y": round(height - v / top * height, 1)} for v in range(0, top + 1, step)]
    return {"columns": columns, "ticks": ticks, "width": width, "height": height, "left": left}


def create_app(settings: Settings, store: Store, client: OllamaClient | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(SECRET_KEY=secrets.token_bytes(32), MAX_CONTENT_LENGTH=64 * 1024,
                      SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_NAME=f"harness_{settings.dataset}")
    client = client or OllamaClient(settings.ai)
    health = {"at": -1e9, "value": {"available": False, "detail": "not checked"}}

    def ollama_health():
        if time.monotonic() - health["at"] > 10:
            health["value"], health["at"] = client.health(), time.monotonic()
        return health["value"]

    def status():
        summary, parts = store.summary(), store.components()
        absent = {"state": "stopped", "detail": ""}
        ai = ollama_health()
        services = [
            {"name": "Monitor", **parts.get("monitor", absent)},
            {"name": "AI worker", **parts.get("worker", absent)},
            {"name": "Ollama", "state": "available" if ai["available"] else "unavailable",
             "detail": ai["detail"]},
        ]
        good = {"watching", "ready", "investigating", "available"}
        for service in services:
            service["level"] = ("ok" if service["state"] in good else
                                "off" if service["state"] == "stopped" else "bad")
            service.pop("age", None)
        audit = store.recent_audit(1)
        token = json.dumps([summary, audit[0]["id"] if audit else 0], sort_keys=True)
        return {"services": services, "summary": summary,
                "revision": hashlib.sha256(token.encode()).hexdigest()[:16]}

    # -- request security ------------------------------------------------
    @app.before_request
    def guard():
        # Host allowlist defeats DNS rebinding against a loopback service.
        host = urlsplit(f"//{request.host}").hostname or ""
        if not is_loopback(host):
            abort(403)
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("Origin")
            if origin is not None and origin != f"http://{request.host}":
                abort(403)
            if not hmac.compare_digest(session.get("csrf", "-").encode(),
                                       request.form.get("csrf", "").encode()):
                abort(400, "This form has expired. Reload the page and try again.")

    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        # "no-referrer" would make browsers send "Origin: null" with our own forms.
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.context_processor
    def common():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return {"csrf": session["csrf"], "dataset": settings.dataset, "type_labels": TYPE_LABELS,
                "status_labels": STATUS_LABELS, "types": ALERT_TYPES, "severities": SEVERITIES,
                "scenarios": SCENARIOS, "live": status()}

    app.add_template_filter(visible)

    @app.template_filter()
    def when(value):
        return f"{value[:10]} {value[11:19]}" if value else "Unknown"

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    @app.errorhandler(500)
    def problem(error):
        titles = {404: "Not found", 403: "Request refused", 500: "Something failed on the server"}
        text = {404: "There is no such page or incident.",
                403: "Only requests made from this machine to this dashboard are accepted.",
                500: "The error was written to the application log. Incident data was not changed."}
        return render_template("error.html", title=titles.get(error.code, "Request not accepted"),
                               text=text.get(error.code, error.description)), error.code

    # -- pages -----------------------------------------------------------
    @app.get("/")
    def overview():
        rows, _ = store.search(sort="severity", per_page=100)
        active = [r for r in rows if r["status"] in ("open", "investigating")][:8]
        return render_template("overview.html", active=active, events=store.recent_events(12),
                               chart=column_chart(store.daily_counts()))

    @app.get("/incidents")
    def incidents():
        q = {name: request.args.get(name, "").strip()[:100] for name in
             ("text", "severity", "status", "investigation", "alert_type", "since", "until", "sort", "dir")}
        for name in ("since", "until"):
            if q[name]:
                try:
                    q[name] = time.strftime("%Y-%m-%d", time.strptime(q[name], "%Y-%m-%d"))
                except ValueError:
                    q[name] = ""
        sort = q["sort"] if q["sort"] in Store.SORTS else "id"
        descending = q["dir"] != "asc"
        try:
            page = min(max(int(request.args.get("page", "1")), 1), 10 ** 6)
        except ValueError:
            page = 1
        rows, total = store.search(
            text=q["text"], severity=q["severity"], status=q["status"],
            investigation=q["investigation"], alert_type=q["alert_type"], since=q["since"],
            until=q["until"] + "T99" if q["until"] else "",      # include the whole day
            sort=sort, descending=descending, page=page, per_page=PER_PAGE)
        for row in rows:
            row["related_count"] = len(store.related(row | {"evidence": json.loads(row["evidence"])}))

        def link(**changes):
            merged = {k: v for k, v in (q | {"page": ""} | changes).items() if v}
            return url_for("incidents") + ("?" + urlencode(merged) if merged else "")

        def sort_link(name):
            return link(sort=name, dir="asc" if sort == name and descending else "desc")
        filtered = any(v for k, v in q.items() if k not in ("sort", "dir"))
        return render_template("incidents.html", rows=rows, total=total, q=q, page=page,
                               pages=max(1, -(-total // PER_PAGE)), link=link, sort_link=sort_link,
                               sort=sort, descending=descending, filtered=filtered,
                               investigation_statuses=INVESTIGATION_STATUSES, statuses=STATUSES)

    def load(number):
        try:
            return store.get(number)
        except KeyError:
            abort(404)

    @app.get("/incidents/<int:number>")
    def incident(number):
        item = load(number)
        current = next((r for r in item["revisions"] if r["interpretation"]), None)
        sections = (present_interpretation(current["interpretation"], item["facts"])
                    if current and item["facts"] else None)
        historical = [r for r in item["revisions"] if not r["interpretation"]]
        return render_template("incident.html", item=item, current=current, sections=sections,
                               historical=historical, attack=ATTACK_MAPPING.get(item["alert_type"]),
                               actions=[(s, ACTIONS[s]) for s in TRANSITIONS.get(item["status"], ())])

    @app.get("/incidents/<int:number>/report.md")
    def export(number):
        name = f"incident_{number:06}.md"
        return Response(report_for(load(number)), mimetype="text/markdown", headers={
            "Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/audit")
    def audit():
        return render_template("audit.html", entries=store.recent_audit())

    @app.get("/api/status")
    def api_status():
        return jsonify(status())

    # -- analyst actions -------------------------------------------------
    @app.post("/incidents/<int:number>/<action>")
    def act(number, action):
        reason = request.form.get("reason", "").strip()
        try:
            if action == "status":
                value = request.form.get("status", "")
                store.set_status(number, value, ACTOR, reason)
                message = f"Status changed to {STATUS_LABELS[value].lower()}."
            elif action == "severity":
                value = request.form.get("severity", "")
                store.set_severity(number, value, ACTOR, reason)
                message = f"Severity changed to {value}."
            elif action == "note":
                store.add_note(number, request.form.get("body", ""), ACTOR)
                message = "Note added."
            elif action == "investigate":
                store.request_investigation(number, ACTOR)
                message = "AI investigation queued."
            else:
                abort(404)
            flash(message, "ok")
        except KeyError:
            abort(404)
        except (ConflictError, ValueError) as error:
            flash(f"Not changed. {error}.", "bad")
        return redirect(url_for("incident", number=number))

    if settings.dataset == "demo":      # the route does not exist in the live profile
        @app.post("/demo/simulate")
        def simulate():
            name = request.form.get("scenario", "")
            if name not in SCENARIOS:
                abort(400, "Unknown scenario.")
            if (settings.log_file.exists()
                    and settings.log_file.stat().st_size > 20_000_000):
                abort(400, "The demonstration log is full. Delete the demo_data folder to reset it.")
            records = generate(name, settings.detection)
            append(settings.log_file, records)
            flash(f"Added {len(records)} synthetic events. The monitor will pick them up shortly.", "ok")
            return redirect(url_for("overview"))

    return app


def serve(settings: Settings, store: Store):
    from waitress import create_server
    server = create_server(create_app(settings, store), host=settings.host, port=settings.port,
                           threads=6, ident=None, connection_limit=50)
    print(f"Dashboard: http://{settings.host}:{settings.port} (Ctrl+C to stop)", flush=True)
    try:
        server.run()
    finally:
        server.close()
