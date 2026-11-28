"""Security/inbox audit entries carry a full ISO 8601 timestamp.

Regression: SSH login entries were sent as the raw syslog stamp
("Nov 28 13:49:32", no year, no zone); browsers filled in a year of their own
and the Notification Inbox showed "28.11.2001 ... 9131d ago".
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.services import audit_log_service as als
from app.services.audit_log_service import AuditLogService, split_log_timestamp

CET = timezone(timedelta(hours=1))
NOW = datetime(2026, 11, 28, 15, 0, 0, tzinfo=CET)


@pytest.mark.parametrize(
    "line,expected",
    [
        ("2026-11-28T14:36:36+01:00 host sshd: x", "2026-11-28T14:36:36+01:00"),
        ("2026-11-28T14:36:36+0100 host sshd: x", "2026-11-28T14:36:36+01:00"),
        ("2026-11-28T13:36:36Z host sshd: x", "2026-11-28T13:36:36+00:00"),
        ("2026-11-28T14:36:36.123456+01:00 host sshd: x", "2026-11-28T14:36:36.123456+01:00"),
        ("Nov 28 13:49:32 host sshd: x", "2026-11-28T13:49:32+01:00"),
        ("Nov  3 08:00:00 host sshd: x", "2026-11-03T08:00:00+01:00"),
    ],
)
def test_timestamps_become_iso_with_year_and_offset(line, expected):
    stamp, rest = split_log_timestamp(line, now=NOW)
    assert stamp == expected
    assert rest == "host sshd: x"


def test_syslog_stamp_from_last_year_after_new_year():
    new_year = datetime(2027, 1, 1, 0, 5, tzinfo=CET)
    stamp, _ = split_log_timestamp("Dec 31 23:59:00 host sshd: x", now=new_year)
    assert stamp == "2026-12-31T23:59:00+01:00"


def test_unrecognised_prefix_has_no_timestamp():
    assert split_log_timestamp("garbage line", now=NOW) == (None, "garbage line")


def test_journal_line_parses_with_iso_time_and_new_sshd_session_name():
    record = AuditLogService()._parse_journalctl_line(
        "2026-11-28T14:36:36+01:00 easypi sshd-session[1328034]: Accepted publickey for sb from 192.168.1.23 port 51000 ssh2"
    )
    assert record is not None
    assert record.timestamp == "2026-11-28T14:36:36+01:00"
    assert record.title == "Successful SSH login"
    assert record.details == "User: sb | From: 192.168.1.23"
    assert record.source == "ssh"


def test_auth_log_line_timestamp_has_a_year():
    record = AuditLogService()._parse_auth_log_line("Nov 28 13:49:32 host sshd[1]: Accepted password for sb from 192.168.1.5 port 2 ssh2")
    assert record is not None
    assert datetime.fromisoformat(record.timestamp).year == datetime.now().year or \
        datetime.fromisoformat(record.timestamp).year == datetime.now().year - 1
    assert datetime.fromisoformat(record.timestamp).tzinfo is not None


def test_read_recent_asks_journal_for_iso_output(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        out = "2026-11-28T14:36:36+01:00 easypi sshd-session[7]: Accepted publickey for sb from 192.168.1.23 port 1 ssh2\n"
        return SimpleNamespace(returncode=0, stdout=out)

    monkeypatch.setattr(als.Path, "exists", lambda self: False)
    monkeypatch.setattr(als.subprocess, "run", fake_run)
    records = AuditLogService().read_recent(limit=5)
    assert calls and calls[0][:2] == ["journalctl", "-u"] and calls[0][-2:] == ["-o", "short-iso"]
    assert [r.timestamp for r in records] == ["2026-11-28T14:36:36+01:00"]


def test_inbox_security_items_carry_iso_timestamp(monkeypatch):
    from app.services import inbox_service

    record = als.AuditLogRecord(
        timestamp="2026-11-28T14:36:36+01:00", type="success",
        title="Successful SSH login", details="User: sb | From: 192.168.1.23", source="ssh",
    )
    monkeypatch.setattr(inbox_service.audit_log_service, "read_recent", lambda limit=50: [record])
    entries = inbox_service.InboxService(jobs_service=SimpleNamespace())._collect_security_items(limit=10)
    assert entries[0].item.timestamp == "2026-11-28T14:36:36+01:00"
    assert entries[0].sort_ts == datetime(2026, 11, 28, 13, 36, 36, tzinfo=timezone.utc).timestamp()
