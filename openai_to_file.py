import requests
import json
import os
import time
from datetime import datetime, timezone

# --- Configuration ---
OPENAI_ADMIN_KEY = "key"  # Must be an Admin API key (Organization Owner), not a regular project key

# Enterprise Compliance API key. SEPARATE credential from the Admin API key
# above — confirmed by OpenAI support to be a dedicated Enterprise
# Compliance API key, sent as a Bearer token. Store this in the HF's
# secret store, never in source control or email.
COMPLIANCE_API_KEY = "key"

# Confirmed base URL.
COMPLIANCE_BASE_URL = "https://api.chatgpt.com/v1/compliance"

# Either your ChatGPT workspace ID or your API Platform Org ID. If it starts
# with "org-" the script treats it as an organization id and calls
# .../organizations/{id}/logs; otherwise it's treated as a workspace id and
# calls .../workspaces/{id}/logs. This matches OpenAI's reference
# implementation (download_compliance_files.sh / .ps1).
COMPLIANCE_PRINCIPAL_ID = "workspace-or-org-id-here"

# CONFIRM with OpenAI: the current event_type enum. Support confirmed this
# is still being finalized -- do not hard-code assumptions about which
# values map to prompts/tool activity/approvals/session metadata/subagent
# messages until validated against the authenticated API reference or a
# sample export. AUTH_LOG is the one example OpenAI's own reference script
# uses; treat it as a known-good placeholder, not a complete list.
COMPLIANCE_EVENT_TYPES = [
    "AUTH_LOG",  # CONFIRM: full enum + which values correspond to Codex prompt/tool/approval/session/subagent activity
]

# Directory where JSON-lines log files are written. Point your Splunk UF/HF
# inputs.conf monitor stanza at this directory.
LOG_DIR = "/var/log/openai"

# Usage is broken out per OpenAI "product" (completions, embeddings, etc).
# Add/remove entries here if OpenAI adds new usage categories later.
USAGE_ENDPOINTS = [
    "completions",
    "embeddings",
    "images",
    "moderations",
    "audio_speeches",
    "audio_transcriptions",
    "vector_stores",
    "code_interpreter_sessions",
]

CHECKPOINT_DIR = os.path.join(LOG_DIR, ".checkpoints")

# --- Generic checkpoint helpers ---
def load_checkpoint(name):
    """Return the stored checkpoint value for `name`, or None on first run."""
    path = os.path.join(CHECKPOINT_DIR, f"{name}.txt")
    try:
        with open(path, "r") as f:
            return f.read().strip() or None
    except FileNotFoundError:
        return None

def save_checkpoint(name, value):
    os.makedirs(CHECKPOINT_DIR, exist_ok=True)
    path = os.path.join(CHECKPOINT_DIR, f"{name}.txt")
    with open(path, "w") as f:
        f.write(str(value))

# --- Generic helper for appending JSON-lines to a log file ---
def write_events_to_file(events, filename):
    """
    Appends each event as a single JSON object per line to LOG_DIR/filename.
    One-JSON-object-per-line is the format Splunk's UF/HF line-breaking
    defaults expect, so no custom props.conf LINE_BREAKER is needed.
    """
    os.makedirs(LOG_DIR, exist_ok=True)
    path = os.path.join(LOG_DIR, filename)
    with open(path, "a") as f:
        for event in events:
            f.write(json.dumps(event) + "\n")
    return path

def overwrite_events_to_file(events, filename):
    """Like write_events_to_file but replaces file contents (for full snapshots)."""
    os.makedirs(LOG_DIR, exist_ok=True)
    path = os.path.join(LOG_DIR, filename)
    with open(path, "w") as f:
        for event in events:
            f.write(json.dumps(event) + "\n")
    return path

def openai_get(url, params, api_key=None):
    headers = {
        "Authorization": f"Bearer {api_key or OPENAI_ADMIN_KEY}",
        "Content-Type": "application/json"
    }
    response = requests.get(url, headers=headers, params=params)
    response.raise_for_status()
    return response.json()

# --- Audit logs: id-cursor pagination (after=<audit_log_id>) ---
def pull_audit_logs():
    """
    OpenAI audit logs cover admin/config + auth actions (API key lifecycle,
    invites, user/role changes, project lifecycle, login/logout, org config
    changes). This does NOT include prompt/completion content.
    """
    checkpoint_name = "audit_logs_last_id"
    last_id = load_checkpoint(checkpoint_name)
    print(f"[audit] starting after id: {last_id}" if last_id else "[audit] no prior checkpoint, fetching all")

    all_logs = []
    newest_id = None
    cursor = last_id

    while True:
        params = {"limit": 100}
        if cursor:
            params["after"] = cursor
        result = openai_get("https://api.openai.com/v1/organization/audit_logs", params)
        page = result.get("data", [])
        if not page:
            break
        all_logs.extend(page)
        newest_id = page[-1].get("id")
        if not result.get("has_more"):
            break
        cursor = newest_id

    if all_logs:
        path = write_events_to_file(all_logs, "openai_audit_logs.json")
        save_checkpoint(checkpoint_name, newest_id)
        print(f"[audit] wrote {len(all_logs)} records to {path}")
    else:
        print("[audit] no new records")

# --- Usage / Costs: time-bucketed, page-cursor pagination ---
def pull_time_bucketed(url, filename, checkpoint_name):
    """
    Shared logic for /organization/usage/{endpoint} and /organization/costs.
    These take a required start_time (Unix seconds) and return buckets with
    their own end_time; we checkpoint on the latest end_time seen so the next
    run only asks for buckets after that point. Pagination within a run uses
    a `page` cursor (next_page) rather than an id.
    """
    last_end_time = load_checkpoint(checkpoint_name)
    start_time = int(last_end_time) if last_end_time else int(time.time()) - 86400  # default: last 24h on first run
    print(f"[{checkpoint_name}] starting from start_time={start_time}")

    all_buckets = []
    newest_end_time = start_time
    page_cursor = None

    while True:
        params = {"start_time": start_time, "limit": 30, "bucket_width": "1d"}
        if page_cursor:
            params["page"] = page_cursor
        result = openai_get(url, params)
        buckets = result.get("data", [])
        if not buckets:
            break
        all_buckets.extend(buckets)
        for bucket in buckets:
            end_time = bucket.get("end_time")
            if end_time and end_time > newest_end_time:
                newest_end_time = end_time
        page_cursor = result.get("next_page")
        if not result.get("has_more") or not page_cursor:
            break

    if all_buckets:
        path = write_events_to_file(all_buckets, filename)
        save_checkpoint(checkpoint_name, newest_end_time)
        print(f"[{checkpoint_name}] wrote {len(all_buckets)} buckets to {path}")
    else:
        print(f"[{checkpoint_name}] no new data")

def pull_usage():
    for endpoint in USAGE_ENDPOINTS:
        url = f"https://api.openai.com/v1/organization/usage/{endpoint}"
        pull_time_bucketed(url, f"openai_usage_{endpoint}.json", f"usage_{endpoint}_last_end_time")

def pull_costs():
    pull_time_bucketed(
        "https://api.openai.com/v1/organization/costs",
        "openai_costs.json",
        "costs_last_end_time"
    )

# --- Users: full snapshot (no incremental concept on this endpoint) ---
def pull_users():
    all_users = []
    cursor = None
    while True:
        params = {"limit": 100}
        if cursor:
            params["after"] = cursor
        result = openai_get("https://api.openai.com/v1/organization/users", params)
        page = result.get("data", [])
        all_users.extend(page)
        if result.get("has_more") and page:
            cursor = page[-1].get("id")
        else:
            break

    if all_users:
        path = overwrite_events_to_file(all_users, "openai_users.json")
        print(f"[users] wrote {len(all_users)} records to {path} (full snapshot, overwritten each run)")
    else:
        print("[users] no records found")

# --- Codex / Compliance Platform: list-then-download, per OpenAI support ---
def compliance_scope_segment():
    """workspaces vs organizations, based on principal id prefix -- matches
    OpenAI's own reference script logic."""
    return "organizations" if COMPLIANCE_PRINCIPAL_ID.startswith("org-") else "workspaces"

def compliance_list_logs(event_type, after, limit=100):
    url = f"{COMPLIANCE_BASE_URL}/{compliance_scope_segment()}/{COMPLIANCE_PRINCIPAL_ID}/logs"
    params = {"event_type": event_type, "limit": limit, "after": after}
    return openai_get(url, params, api_key=COMPLIANCE_API_KEY)

def compliance_download_log(log_id):
    url = f"{COMPLIANCE_BASE_URL}/{compliance_scope_segment()}/{COMPLIANCE_PRINCIPAL_ID}/logs/{log_id}"
    headers = {"Authorization": f"Bearer {COMPLIANCE_API_KEY}"}
    response = requests.get(url, headers=headers)
    response.raise_for_status()
    # Log content is returned as raw JSONL text (per OpenAI's reference
    # script, which streams it straight to stdout) rather than a JSON object,
    # so we don't call .json() here -- just pass the text through to disk.
    return response.text

def pull_codex_activity():
    """
    Compliance Platform: list available log files, download each one, write
    to disk. Checkpointed on `last_end_time` from the list response -- per
    OpenAI support, this must only be advanced after every listed file in
    that page has been successfully downloaded AND accepted by Splunk. This
    script advances the checkpoint after successful local write; if you want
    the stronger guarantee of confirmed Splunk ingestion before advancing,
    checkpoint on HEC/monitor acknowledgement instead of local write success.

    One category confirmed working today: AUTH_LOG. The Codex-specific
    event types that cover prompts / tool activity / approval decisions /
    session metadata / subagent messages are NOT yet confirmed by OpenAI --
    support said the event_type enum and actor/event field names are still
    being validated. Add real values to COMPLIANCE_EVENT_TYPES once OpenAI
    confirms them; running this now will only pull whatever event_type(s)
    you've listed.

    Subagent messages: even once the event_type is confirmed, OpenAI has
    NOT yet confirmed whether there's a plaintext or ciphertext-only
    contract for these records. Don't assume decryption is possible client
    side until they confirm it -- write the record as returned either way.
    """
    for event_type in COMPLIANCE_EVENT_TYPES:
        checkpoint_name = f"compliance_{event_type}_last_end_time"
        after = load_checkpoint(checkpoint_name)
        if not after:
            # First run default: last 24h, ISO 8601 UTC as OpenAI's script expects
            after = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        print(f"[compliance:{event_type}] starting after={after}")

        current_after = after
        total_downloaded = 0
        out_filename = f"openai_compliance_{event_type.lower()}.json"

        while True:
            result = compliance_list_logs(event_type, current_after)
            page = result.get("data", [])

            if page:
                downloaded_lines = []
                for entry in page:
                    log_id = entry.get("id")
                    body_text = compliance_download_log(log_id)
                    downloaded_lines.append(body_text)
                # Write only after every file in this page downloaded successfully
                os.makedirs(LOG_DIR, exist_ok=True)
                path = os.path.join(LOG_DIR, out_filename)
                with open(path, "a") as f:
                    for line in downloaded_lines:
                        f.write(line if line.endswith("\n") else line + "\n")
                total_downloaded += len(page)

            has_more = result.get("has_more")
            current_after = result.get("last_end_time") or current_after

            # Only advance the durable checkpoint once this page's files are
            # confirmed written to disk (see checkpointing note in docstring).
            save_checkpoint(checkpoint_name, current_after)

            if not has_more:
                break

        if total_downloaded:
            print(f"[compliance:{event_type}] downloaded {total_downloaded} log files, checkpoint now {current_after}")
        else:
            print(f"[compliance:{event_type}] no new records")

# --- Main Execution ---
if __name__ == "__main__":
    os.makedirs(LOG_DIR, exist_ok=True)
    pull_audit_logs()
    pull_usage()
    pull_costs()
    pull_users()
    pull_codex_activity()

    # --- NOTE: OTel-pushed Codex telemetry is a SEPARATE, complementary feed ---
    # Per OpenAI support (confirmed): Compliance Logs is the authoritative
    # compliance feed; Codex OTel is opt-in, local client telemetry, not a
    # redundant copy of the same events. Run both if useful, but index them
    # into DIFFERENT Splunk sourcetypes so they aren't double-counted as if
    # they were the same event stream. OTel is pushed FROM Codex TO a
    # collector endpoint you run -- see codex_otel_receiver.py, run as its
    # own long-lived service, not from this poll script. It supports both
    # OTLP/HTTP and OTLP/gRPC with explicitly configured endpoints/headers;
    # this repo's receiver only implements OTLP/HTTP JSON.
