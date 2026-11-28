from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, Tuple

# Log line prefixes: ISO 8601 / RFC 3339 (journalctl -o short-iso, modern
# rsyslog) and the classic BSD syslog form, which carries no year or zone.
_ISO_PREFIX = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+")
_SYSLOG_PREFIX = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+")


def _infer_syslog_datetime(text: str, now: Optional[datetime] = None) -> Optional[datetime]:
    """"Nov 28 13:49:32" -> aware local datetime; the year is the current one,
    or the previous one when that would put the entry in the future (logs read
    early in January still hold December lines)."""
    now = now or datetime.now().astimezone()
    try:
        parsed = datetime.strptime(" ".join(text.split()), "%b %d %H:%M:%S")
    except ValueError:
        return None
    candidate = parsed.replace(year=now.year, tzinfo=now.tzinfo)
    if candidate > now + timedelta(days=1):
        candidate = candidate.replace(year=now.year - 1)
    return candidate


def split_log_timestamp(line: str, now: Optional[datetime] = None) -> Tuple[Optional[str], str]:
    """Return (ISO 8601 timestamp with offset, rest of the line).

    Never hand a year-less syslog stamp to clients: browsers fill in a year of
    their own (Chrome uses 2001)."""
    match = _ISO_PREFIX.match(line)
    if match:
        raw = match.group(1)
        try:
            value = datetime.fromisoformat(re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", raw.replace("Z", "+00:00")))
        except ValueError:
            return None, line[match.end():]
        if value.tzinfo is None:
            value = value.replace(tzinfo=(now or datetime.now().astimezone()).tzinfo)
        return value.isoformat(), line[match.end():]
    match = _SYSLOG_PREFIX.match(line)
    if match:
        value = _infer_syslog_datetime(match.group(1), now)
        return (value.isoformat() if value else None), line[match.end():]
    return None, line


@dataclass
class AuditLogRecord:
    timestamp: str
    type: str
    title: str
    details: str
    source: str


class AuditLogService:
    """Read and normalize security-relevant auth and session logs."""

    def read_recent(self, limit: int = 50) -> list[AuditLogRecord]:
        safe_limit = max(1, min(limit, 200))
        logs: list[AuditLogRecord] = []
        auth_log = Path("/var/log/auth.log")

        if not auth_log.exists():
            for alt_path in ("/var/log/secure", "/var/log/messages"):
                if Path(alt_path).exists():
                    auth_log = Path(alt_path)
                    break

        if auth_log.exists():
            try:
                result = subprocess.run(
                    ["tail", "-n", str(safe_limit * 3), str(auth_log)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if result.returncode == 0:
                    for line in reversed(result.stdout.strip().splitlines()):
                        if len(logs) >= safe_limit:
                            break
                        entry = self._parse_auth_log_line(line)
                        if entry:
                            logs.append(entry)
            except (subprocess.TimeoutExpired, PermissionError, Exception):
                pass

        if len(logs) < safe_limit:
            try:
                result = subprocess.run(
                    ["journalctl", "-u", "ssh", "-n", str(safe_limit), "--no-pager", "-o", "short-iso"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if result.returncode == 0:
                    for line in result.stdout.strip().splitlines():
                        if len(logs) >= safe_limit:
                            break
                        entry = self._parse_journalctl_line(line)
                        if entry:
                            logs.append(entry)
            except (subprocess.TimeoutExpired, FileNotFoundError, Exception):
                pass

        return logs[:safe_limit]

    def _parse_auth_log_line(self, line: str) -> AuditLogRecord | None:
        if not line.strip():
            return None

        patterns = [
            (r"Accepted (?:password|publickey) for (\S+) from (\S+)", "success", "Successful SSH login", "ssh"),
            (r"Failed password for (?:invalid user )?(\S+) from (\S+)", "warning", "Failed SSH login attempt", "ssh"),
            (r"Invalid user (\S+) from (\S+)", "warning", "Invalid user login attempt", "ssh"),
            (r"Connection closed by (?:authenticating user )?(\S+)? ?(\S+)?", "info", "SSH connection closed", "ssh"),
            (r"session opened for user (\S+)", "success", "Session started", "pam"),
            (r"session closed for user (\S+)", "info", "Session ended", "pam"),
            (r"(\S+) : .* COMMAND=(.+)", "info", "Sudo command executed", "sudo"),
            (r"(\S+) : .*authentication failure", "warning", "Sudo authentication failed", "sudo"),
            (r"message repeated (\d+) times.*Failed", "warning", "Multiple failed attempts", "ssh"),
        ]

        for pattern, log_type, title, source in patterns:
            match = re.search(pattern, line, re.IGNORECASE)
            if not match:
                continue

            timestamp, _rest = split_log_timestamp(line)
            timestamp = timestamp or "Unknown"

            groups = [group for group in match.groups() if group]
            if source == "ssh" and len(groups) >= 2:
                details = f"User: {groups[0]} | From: {groups[1]}"
            elif source == "sudo" and len(groups) >= 2:
                details = f"User: {groups[0]} | Command arguments hidden"
            elif groups:
                details = f"User: {groups[0]}"
            else:
                details = line[20:120] if len(line) > 20 else line

            return AuditLogRecord(
                timestamp=timestamp,
                type=log_type,
                title=title,
                details=details,
                source=source,
            )

        return None

    def _parse_journalctl_line(self, line: str) -> AuditLogRecord | None:
        if not line.strip() or "-- " in line:
            return None

        timestamp, rest = split_log_timestamp(line)
        match = re.match(r"\S+\s+(\S+?)(?:\[\d+\])?:\s*(.+)", rest)
        if timestamp is None or not match:
            return None

        service, message = match.groups()
        structured = self._parse_auth_log_line(message)
        if structured is None:
            return None

        return AuditLogRecord(
            timestamp=timestamp,
            type=structured.type,
            title=structured.title,
            details=structured.details,
            # OpenSSH 9.8+ logs as "sshd-session"; both are the SSH service.
            source="ssh" if service.startswith("sshd") else service,
        )


audit_log_service = AuditLogService()
