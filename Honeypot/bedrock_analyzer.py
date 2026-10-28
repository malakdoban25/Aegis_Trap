"""
Post-session honeypot analyst report generator using AWS Bedrock.

Receives a structured session JSON, sends it to a Bedrock model with a strict
report template, and writes the resulting markdown report to disk.
"""

import json
import os
from datetime import datetime
from typing import Optional

try:
    import boto3
    from botocore.config import Config as BotocoreConfig
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
    _BOTO3_AVAILABLE = True
except ImportError:
    _BOTO3_AVAILABLE = False


BEDROCK_MODEL_ID = os.environ.get("BEDROCK_MODEL_ID", "eu.anthropic.claude-sonnet-4-6")
BEDROCK_REGION = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "eu-central-1"
MAX_TOKENS = 4096


SYSTEM_PROMPT = """You are a senior cybersecurity analyst specializing in honeypot threat intelligence. You produce post-incident analyst reports for security teams.

CONTEXT YOU MUST UNDERSTAND:
- The session you are analyzing came from an SSH honeypot — a system designed to lure and observe attackers.
- The "system" the attacker interacted with is fully simulated. No real machine was compromised, no real data was exfiltrated, no real commands executed. Every response the attacker saw was either a hardcoded persona response, a virtual filesystem operation, or a fixed deterministic fallback.
- Authentication was intentionally permissive: the honeypot fails some attempts then accepts to bait engagement. The credentials that worked do NOT indicate a real credential compromise.
- Your job is to characterize the attacker's INTENT and TRADECRAFT based on what they tried, regardless of whether the responses were real.

OUTPUT REQUIREMENTS:
- Output ONLY the markdown report. No preamble, no closing remarks, no commentary outside the template.
- You MUST use the exact section headings and order shown in the template below.
- If a section has no findings, write "None observed." rather than omitting the section.
- Be specific: name commands, files, IPs, URLs verbatim from the transcript. Do not generalize.
- If UNKNOWN COMMAND EVENTS are provided, treat them as attacker behavior evidence: attempted typo/fake/absent executables. Mention them in Attack Timeline and Analyst Notes when relevant. Do not describe internal routing implementation or RAG mechanics.
- For MITRE ATT&CK, use real technique IDs (e.g. T1059.004) and only map techniques actually evidenced in the transcript.
- For IOCs, only include indicators that actually appear in the transcript (URLs, domains, file paths, hashes, hardcoded IPs the attacker referenced).
- Use the provided analyst-readable timestamps verbatim for Report Generated, Session Start, and Session End.
- Use timestamp format: YYYY-MM-DD HH:MM:SS local time (UTC+/-HH:MM). Do not append "Z" unless the timestamp is actually UTC.
- Do not use approximate markers such as "~" for Duration when duration_seconds is provided.
- Risk Assessment must be one of: INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL — followed by justification.
- Intent Classification must be one of: AUTOMATED_SCANNER, OPPORTUNISTIC_HUMAN, TARGETED_HUMAN, BOTNET_RECRUITMENT, CRYPTO_MINING, DATA_RECON, UNKNOWN — followed by justification.

REPORT TEMPLATE (use exactly these headings):

# Honeypot Session Analysis Report

**Session ID:** {fill in}
**Report Generated:** {analyst-readable local timestamp}

## 1. Executive Summary

{2-4 sentences: who connected, what they did, the analyst's bottom-line characterization.}

## 2. Session Overview

- **Attacker IP:** {ip}
- **Attacker Port:** {port}
- **Session Start:** {analyst-readable local timestamp}
- **Session End:** {analyst-readable local timestamp}
- **Duration:** {human readable}
- **Total Commands Executed:** {n}

## 3. Authentication Analysis

{Describe the credential spray pattern: how many attempts, what wordlist style (default creds, common passwords, targeted), which credentials succeeded. Note any patterns indicating tooling (e.g. sequential username sweep, password list ordering).}

## 4. Attack Timeline

{Numbered or bulleted chronological narrative of the attacker's actions in plain English. Group related commands into phases (e.g. "Initial reconnaissance", "Persistence attempts", "Lateral movement probing"). Reference exact commands.}

## 5. Tactics, Techniques & Procedures (MITRE ATT&CK)

{Bullet list mapping observed behaviors to MITRE ATT&CK techniques. Format: `- T1059.004 — Command and Scripting Interpreter: Unix Shell — evidenced by: <specific commands>`}

## 6. Indicators of Compromise (IOCs)

{Bullet list of concrete IOCs from the transcript: URLs, domains, IPs the attacker referenced, file paths they tried to write/read, payload names. If none, write "None observed."}

## 7. Intent Classification

**Classification:** {one of the allowed labels}

{1-3 sentence justification.}

## 8. Risk Assessment

**Risk Level:** {one of the allowed levels}

{1-3 sentence justification grounded in the attacker's demonstrated capability and intent — NOT in any "compromise" of the honeypot itself, since the honeypot is simulated.}

## 9. Analyst Notes

{Free-form observations: tooling fingerprints, behavioral oddities, typo/fake/absent executable attempts from UNKNOWN COMMAND EVENTS, signs the attacker realized it was a honeypot, recommended detections for production environments, or anything else worth flagging. If nothing notable, write "None."}
"""


def _local_utc_offset() -> str:
    """Return the local UTC offset in ISO-style UTC+HH:MM form."""
    offset = datetime.now().astimezone().strftime("%z")
    if not offset:
        return "local time"
    return f"UTC{offset[:3]}:{offset[3:]}"


def _format_local_timestamp(value: Optional[str]) -> str:
    """Format a session timestamp for analyst readability."""
    if not value:
        return "unknown"

    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value

    if dt.tzinfo is not None:
        dt = dt.astimezone()

    return f"{dt.strftime('%Y-%m-%d %H:%M:%S')} local time ({_local_utc_offset()})"


def _format_duration(seconds: Optional[int]) -> str:
    """Format duration_seconds without approximate wording."""
    if seconds is None:
        return "unknown"

    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return str(seconds)

    minutes, remaining_seconds = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)

    parts = []
    if hours:
        parts.append(f"{hours} hour{'s' if hours != 1 else ''}")
    if minutes:
        parts.append(f"{minutes} minute{'s' if minutes != 1 else ''}")
    if remaining_seconds or not parts:
        parts.append(f"{remaining_seconds} second{'s' if remaining_seconds != 1 else ''}")

    return " ".join(parts)


def _build_display_values(session_data: dict) -> dict:
    """Build report values that should be copied verbatim by the model."""
    session = session_data.get("session", {})
    return {
        "report_generated": _format_local_timestamp(datetime.now().astimezone().isoformat()),
        "session_start": _format_local_timestamp(session.get("start_time")),
        "session_end": _format_local_timestamp(session.get("end_time")),
        "duration": _format_duration(session.get("duration_seconds")),
    }


def _parse_timestamp(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def _naive_timestamp(value: Optional[str]) -> Optional[datetime]:
    dt = _parse_timestamp(value)
    if dt is None:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone().replace(tzinfo=None)
    return dt


def _unknown_log_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "unknown_commands.log")


def _session_unknown_events(session_data: dict) -> list:
    """Return unknown-command log records matching this session's endpoint/time window."""
    attacker = session_data.get("attacker", {})
    session = session_data.get("session", {})
    ip = attacker.get("ip")
    port = attacker.get("port")
    start = _naive_timestamp(session.get("start_time"))
    end = _naive_timestamp(session.get("end_time"))
    path = _unknown_log_path()

    if not ip or port is None or not start or not end or not os.path.exists(path):
        return []

    events = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if record.get("client_ip") != ip or record.get("client_port") != port:
                    continue
                ts = _naive_timestamp(record.get("ts"))
                if ts is None:
                    continue
                if start <= ts <= end:
                    events.append({
                        "timestamp": record.get("ts"),
                        "command": record.get("raw"),
                        "base": record.get("base"),
                    })
    except OSError:
        return []

    return events


def _report_filename(session_data: dict) -> str:
    """Create a readable, sortable report filename."""
    session = session_data.get("session", {})
    attacker = session_data.get("attacker", {})
    session_id = session_data.get("session_id", "unknown")

    ip = str(attacker.get("ip") or "unknown").replace(".", "_").replace(":", "-")
    start_time = session.get("start_time")

    try:
        start_dt = datetime.fromisoformat(str(start_time).replace("Z", "+00:00"))
        start = start_dt.strftime("%Y-%m-%d_%H-%M-%S")
    except (TypeError, ValueError):
        start = str(session_id)

    return f"honeypot_session_report_start-{start}_src-{ip}.md"


def _build_user_message(session_data: dict) -> str:
    """Build the user-facing prompt containing the session JSON."""
    session_json = json.dumps(session_data, indent=2, default=str)
    unknown_events = _session_unknown_events(session_data)
    unknown_json = json.dumps(unknown_events, indent=2, default=str)
    display_values = _build_display_values(session_data)
    return (
        "Analyze the following honeypot session and produce the analyst report per the template in your instructions.\n\n"
        "Use these analyst-readable values verbatim in the report:\n"
        f"- Report Generated: {display_values['report_generated']}\n"
        f"- Session Start: {display_values['session_start']}\n"
        f"- Session End: {display_values['session_end']}\n"
        f"- Duration: {display_values['duration']}\n\n"
        "SESSION DATA (JSON):\n```json\n"
        + session_json
        + "\n```\n\n"
        "UNKNOWN COMMAND EVENTS (JSON, matched from unknown_commands.log by attacker IP, port, and session time; may be empty):\n```json\n"
        + unknown_json
        + "\n```\n"
    )


def generate_report(session_data: dict, output_dir: str) -> Optional[str]:
    """
    Generate an analyst report for a session via Bedrock.

    Returns the report text (sent to the dashboard), None on failure. A copy is
    saved in output_dir as a backup; a failed save still returns the text.
    """
    if not _BOTO3_AVAILABLE:
        print("[Bedrock Analyzer] boto3 not installed — skipping report. Install with: pip install boto3")
        return None

    session_id = session_data.get("session_id", "unknown")
    os.makedirs(output_dir, exist_ok=True)
    report_path = os.path.join(output_dir, _report_filename(session_data))

    try:
        client = boto3.client(
            "bedrock-runtime",
            region_name=BEDROCK_REGION,
            config=BotocoreConfig(read_timeout=300, connect_timeout=10),
        )
    except (BotoCoreError, NoCredentialsError) as e:
        print(f"[Bedrock Analyzer] Failed to create Bedrock client: {e}")
        return None

    user_message = _build_user_message(session_data)

    try:
        response = client.converse(
            modelId=BEDROCK_MODEL_ID,
            messages=[
                {"role": "user", "content": [{"text": user_message}]}
            ],
            system=[{"text": SYSTEM_PROMPT}],
            inferenceConfig={
                "temperature": 0.0,
                "maxTokens": MAX_TOKENS,
            },
        )
    except (BotoCoreError, ClientError, NoCredentialsError) as e:
        print(f"[Bedrock Analyzer] Bedrock invocation failed for {session_id}: {e}")
        return None

    try:
        report_text = response["output"]["message"]["content"][0]["text"]
    except (KeyError, IndexError, TypeError) as e:
        print(f"[Bedrock Analyzer] Unexpected Bedrock response shape for {session_id}: {e}")
        return None

    try:
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(report_text)
    except OSError as e:
        print(f"[Bedrock Analyzer] Failed to write report backup for {session_id}: {e}")
        return report_text

    print(f"[Bedrock Analyzer] Report written: {report_path}")
    return report_text
