"""
Lightweight OTLP/HTTP log receiver for Codex agent-activity telemetry.

Codex can be configured to EXPORT its activity telemetry (user prompts, tool
approvals/results, MCP server usage, network-proxy allow/deny decisions) as
OpenTelemetry log records, pushed to a collector endpoint you run. This is
the opposite direction from openai_to_file.py's pull_codex_activity(), which
polls a REST feed -- here, Codex initiates the connection to us.

Run this as its own long-lived service (systemd unit, container, etc.), not
from a cron job. Point Codex's OTel exporter configuration at:
    http://<this-host>:<port>/v1/logs

CONFIRM once OpenAI's docs/onboarding are in hand:
  - exact OTLP endpoint path Codex posts to (this assumes the standard
    OTLP/HTTP path /v1/logs -- Codex may use a variant)
  - whether Codex sends OTLP/HTTP JSON or protobuf by default (this receiver
    only handles the JSON encoding; protobuf would need the
    opentelemetry-proto package to decode)
  - any shared-secret / auth header Codex attaches to its export requests,
    so this receiver can reject unauthenticated posts
  - resource/log attribute names Codex uses to distinguish prompt vs
    tool_activity vs approval_decision vs session_metadata vs
    subagent_message records (this script guesses at an
    `event.type` / `codex.event_type` attribute -- adjust the
    classify_record() function once you see real payloads)

Subagent messages: same caveat as the REST poller -- MultiAgentV2 messages
arrive with ciphertext in an encrypted_content attribute and an empty
plaintext body. This receiver stores the record as-is; it does not attempt
decryption.
"""

import json
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_DIR = "/var/log/openai"
LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 4318  # standard OTLP/HTTP port; change if Codex expects otherwise

# CONFIRM: shared secret Codex attaches (e.g. an Authorization or custom
# header) once OpenAI documents it. Leave None to accept unauthenticated
# posts (fine for a private/internal-only listener during initial testing).
EXPECTED_AUTH_HEADER = None  # e.g. "Bearer <shared-secret>"


def classify_record(log_record, resource_attrs):
    """
    Best-effort mapping of an OTLP log record to one of our five Codex
    activity categories, based on attribute names. CONFIRM real attribute
    names against actual Codex OTel output and adjust this function --
    the values below are placeholders based on OpenAI's public description
    of what Codex's OTel export covers.
    """
    attrs = {a.get("key"): a.get("value") for a in log_record.get("attributes", [])}
    event_type = attrs.get("event.type") or attrs.get("codex.event_type") or resource_attrs.get("codex.event_type")
    event_type = (event_type or {}).get("stringValue") if isinstance(event_type, dict) else event_type

    mapping = {
        "prompt": "prompt",
        "user_prompt": "prompt",
        "tool_call": "tool_activity",
        "tool_result": "tool_activity",
        "mcp_call": "tool_activity",
        "approval": "approval_decision",
        "sandbox_block": "approval_decision",
        "session_start": "session_metadata",
        "config": "session_metadata",
        "subagent_message": "subagent_message",
    }
    return mapping.get(event_type, "unclassified")


def write_event(category, record):
    os.makedirs(LOG_DIR, exist_ok=True)
    path = os.path.join(LOG_DIR, f"openai_codex_otel_{category}.json")
    record["_received_at"] = datetime.now(timezone.utc).isoformat()
    with open(path, "a") as f:
        f.write(json.dumps(record) + "\n")


class OTLPLogHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path not in ("/v1/logs",):  # CONFIRM: exact path Codex posts to
            self.send_response(404)
            self.end_headers()
            return

        if EXPECTED_AUTH_HEADER and self.headers.get("Authorization") != EXPECTED_AUTH_HEADER:
            self.send_response(401)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)

        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            # Likely protobuf-encoded OTLP -- not handled by this minimal
            # receiver. Ask OpenAI to confirm Codex can be set to JSON
            # encoding, or extend this with opentelemetry-proto decoding.
            self.send_response(415)
            self.end_headers()
            return

        for resource_log in payload.get("resourceLogs", []):
            resource_attrs = {
                a.get("key"): (a.get("value") or {}).get("stringValue")
                for a in resource_log.get("resource", {}).get("attributes", [])
            }
            for scope_log in resource_log.get("scopeLogs", []):
                for log_record in scope_log.get("logRecords", []):
                    category = classify_record(log_record, resource_attrs)
                    write_event(category, {"resource": resource_attrs, "record": log_record})

        self.send_response(200)
        self.end_headers()

    def log_message(self, format, *args):
        print(f"[codex-otel] {self.address_string()} - {format % args}")


if __name__ == "__main__":
    os.makedirs(LOG_DIR, exist_ok=True)
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), OTLPLogHandler)
    print(f"[codex-otel] listening on {LISTEN_HOST}:{LISTEN_PORT}, writing to {LOG_DIR}")
    server.serve_forever()
