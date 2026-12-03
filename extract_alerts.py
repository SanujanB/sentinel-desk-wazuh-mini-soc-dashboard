#!/usr/bin/env python3
"""Export recent Wazuh alerts to a browser-friendly data.js file.

Run on the Ubuntu Wazuh Manager:
    sudo python3 extract_alerts.py

The export is intended for a local portfolio dashboard. Review it before
publishing: it removes common `net user <name> <password> /add` passwords,
but you should still inspect exported data for hostnames, usernames, paths,
IP addresses, and other sensitive details.
"""
import json
import re
from collections import deque
from pathlib import Path

SOURCE = Path.home() / "alerts.json"
OUTPUT = Path(__file__).resolve().parent / "data.js"
MAX_ALERTS = 3000

# Redact the password argument from common local-account creation commands.
PASSWORD_PATTERN = re.compile(
    r"(?i)(\bnet1?(?:\.exe)?\s+user\s+\S+\s+)\S+(\s+/add\b)"
)

def clean(value):
    if isinstance(value, str):
        value = value.replace("\\\\", "\\")
        return PASSWORD_PATTERN.sub(r"\1<redacted>\2", value)
    if isinstance(value, list):
        return [clean(item) for item in value]
    if isinstance(value, dict):
        return {key: clean(item) for key, item in value.items()}
    return value

def extract_alert(alert):
    data = alert.get("data") or {}
    win = data.get("win") or {}
    system = win.get("system") or {}
    event = win.get("eventdata") or {}
    rule = alert.get("rule") or {}
    mitre = rule.get("mitre") or {}
    agent = alert.get("agent") or {}

    record = {
        "timestamp": alert.get("timestamp", ""),
        "rule_id": str(rule.get("id", "")),
        "level": int(rule.get("level") or 0),
        "description": rule.get("description", ""),
        "agent": agent.get("name", ""),
        "mitre": mitre.get("id") or [],
        "tactic": mitre.get("tactic") or [],
        "technique": mitre.get("technique") or [],
        "event_id": system.get("eventID", ""),
        "channel": system.get("channel", ""),
        "computer": system.get("computer", ""),
        "image": event.get("image", ""),
        "command_line": event.get("commandLine", ""),
        "parent_image": event.get("parentImage", ""),
        "parent_command_line": event.get("parentCommandLine", ""),
        "user": event.get("user", ""),
        "subject_user": event.get("subjectUserName", ""),
        "target_user": event.get("targetUserName", ""),
        "target_file": event.get("targetFilename", ""),
        "logon_id": event.get("subjectLogonId", ""),
    }
    record = clean(record)
    return {key: value for key, value in record.items()
            if value not in ("", [], None)}

def main():
    if not SOURCE.exists():
        raise SystemExit(f"Cannot find {SOURCE}. Is Wazuh Manager installed?")
    recent = deque(maxlen=MAX_ALERTS)
    skipped = 0
    with SOURCE.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                alert = json.loads(line)
                recent.append(extract_alert(alert))
            except (json.JSONDecodeError, TypeError, ValueError):
                skipped += 1

    payload = "window.ALERTS = " + json.dumps(
        list(recent), ensure_ascii=False
    ) + ";\n"
    OUTPUT.write_text(payload, encoding="utf-8")
    print(f"Exported {len(recent)} alerts to {OUTPUT}")
    if skipped:
        print(f"Skipped {skipped} malformed or unreadable lines")
    print("Review data.js for sensitive host/user/path details before sharing.")

if __name__ == "__main__":
    main()
