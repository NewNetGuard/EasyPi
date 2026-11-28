"""Port-scan detection must not flag late replies, and must not get blind spots.

Regression: a LAN client's HTTPS server (Cloudflare) kept retransmitting into
connections whose conntrack entry was already gone; UFW logged those replies
(SPT=443 -> NAT ports) and the detector reported the server as a port scanner.
Late replies are now recognised only by exact tuple match against connections
the host really carried, so forged source ports, ACK/XMAS/NULL probes and UDP
probes from "well-known" ports are still counted.
"""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from app.services import threat_service as ts
from app.services.threat_service import (
    CONNTRACK_LIST_CMD,
    ConnectionHistory,
    ThreatDetectionService,
    classify_blocked_probes,
    distinct_ports,
    smb_ports_probed,
    parse_conntrack_reply_tuples,
    parse_block_log_line,
)

REPO = Path(__file__).resolve().parents[2]
PI = "192.168.1.2"


def ufw(ts_: float, src: str, spt: int, dpt: int, proto: str = "TCP", flags: str = "ACK",
        dst: str = PI) -> str:
    return (
        f"[{ts_:12.6f}] [UFW BLOCK] IN=eth0 OUT= MAC=00:00:00:00:00:00:00:00:00:00:00:00:08:00 "
        f"SRC={src} DST={dst} LEN=1064 TOS=0x00 PREC=0x00 TTL=55 ID=1672 DF PROTO={proto} "
        f"SPT={spt} DPT={dpt} WINDOW=16 RES=0x00 {flags} URGP=0 "
    )


def ct(sport: int, remote: str, rport: int = 443, client: str = "192.168.1.39",
       proto: str = "tcp", local: str = PI) -> str:
    head = "tcp      6 431998 ESTABLISHED" if proto == "tcp" else "udp      17 29"
    return (
        f"{head} src={client} dst={remote} sport={sport} dport={rport} packets=95 bytes=60827 "
        f"src={remote} dst={local} sport={rport} dport={sport} packets=129 bytes=41899 "
        f"[ASSURED] mark=0 use=1"
    )


# Ports seen in the real incident (104.18.32.47 -> Pi NAT ports).
CF = "104.18.32.47"
CF_PORTS = [53003, 53002, 62502, 60704, 63453, 64115, 63461, 59342, 63462, 63463, 63464]
NOW = 10_000.0


def packets(lines):
    return [p for p in (parse_block_log_line(line) for line in lines) if p]


def history_with(lines_ct, now=0.0) -> ConnectionHistory:
    h = ConnectionHistory()
    h.observe(parse_conntrack_reply_tuples("\n".join(lines_ct)), now=now)
    return h


def test_late_replies_of_known_connections_are_not_probes():
    hist = history_with([ct(p, CF) for p in CF_PORTS])
    pk = packets([ufw(NOW - 60 + i, CF, 443, p) for i, p in enumerate(CF_PORTS)])
    assert classify_blocked_probes(pk, hist, now_kernel_ts=NOW, now_monotonic=100.0) == {}


def test_ack_scan_with_forged_https_source_port_is_still_counted():
    # Real connections exist to this IP, but the probed ports never belonged to one.
    hist = history_with([ct(p, CF) for p in CF_PORTS])
    scan_ports = [22, 80, 139, 445, 3389, 8080, 8443]
    pk = packets([ufw(NOW - 5, CF, 443, p) for p in scan_ports])
    probes = classify_blocked_probes(pk, hist, now_kernel_ts=NOW, now_monotonic=100.0)
    assert distinct_ports(probes[CF]) == set(scan_ports)


@pytest.mark.parametrize("flags", ["SYN", "ACK", "FIN PSH URG", "", "ACK RST"])
def test_any_flag_combination_counts_without_matching_connection(flags):
    pk = packets([ufw(NOW - 1, "45.33.32.9", 40000, p, flags=flags) for p in range(20, 27)])
    probes = classify_blocked_probes(pk, ConnectionHistory(), now_kernel_ts=NOW)
    assert len(probes["45.33.32.9"]) == 7


def test_udp_probe_from_forged_dns_port_counts_but_real_dns_reply_does_not():
    hist = history_with([ct(41000, "1.1.1.1", rport=53, proto="udp")])
    pk = packets(
        [ufw(NOW - 1, "1.1.1.1", 53, 41000, proto="UDP", flags="")]  # late reply of real query
        + [ufw(NOW - 1, "89.248.165.7", 53, p, proto="UDP", flags="") for p in (161, 1900, 5353, 11211, 123)]
    )
    probes = classify_blocked_probes(pk, hist, now_kernel_ts=NOW, now_monotonic=100.0)
    assert "1.1.1.1" not in probes
    assert probes["89.248.165.7"] == {("udp", p) for p in (161, 1900, 5353, 11211, 123)}


def test_inbound_connection_does_not_whitelist_the_remote_host():
    # Remote opened a connection TO us (ssh): its reply tuple is our address.
    inbound = (
        "tcp      6 300 ESTABLISHED src=45.33.32.50 dst=192.168.1.2 sport=51000 dport=22 "
        "src=192.168.1.2 dst=45.33.32.50 sport=22 dport=51000 [ASSURED] mark=0 use=1"
    )
    hist = history_with([inbound])
    pk = packets([ufw(NOW - 1, "45.33.32.50", 51000, p, flags="SYN") for p in (23, 25, 80, 443, 3306)])
    probes = classify_blocked_probes(pk, hist, now_kernel_ts=NOW)
    assert len(probes["45.33.32.50"]) == 5


def test_repeated_packets_to_one_port_count_once_and_window_applies():
    pk = packets(
        [ufw(NOW - 10 - i, "45.33.32.1", 443, 1234) for i in range(30)]   # one port, many times
        + [ufw(NOW - 4000, "45.33.32.2", 1, p) for p in range(100, 120)]  # outside window
    )
    probes = classify_blocked_probes(pk, ConnectionHistory(), now_kernel_ts=NOW)
    assert probes["45.33.32.1"] == {("tcp", 1234)}
    assert "45.33.32.2" not in probes


def test_lines_logged_before_history_started_are_not_classified():
    pk = packets([ufw(NOW - 100, CF, 443, p) for p in CF_PORTS]
                 + [ufw(NOW - 10, "45.33.32.3", 1, p) for p in range(1, 8)])
    probes = classify_blocked_probes(pk, ConnectionHistory(), now_kernel_ts=NOW,
                                     since_kernel_ts=NOW - 50)
    assert CF not in probes
    assert len(probes["45.33.32.3"]) == 7


def test_private_sources_are_ignored():
    pk = packets([ufw(NOW - 1, "192.168.1.45", 55498, p) for p in range(1, 20)])
    assert classify_blocked_probes(pk, ConnectionHistory(), now_kernel_ts=NOW) == {}


def test_ipv6_expanded_log_address_matches_compressed_conntrack_address():
    remote = "2a00:1450:4001:828::200e"
    local = "2001:db8::230"
    hist = history_with([ct(50000, remote, client="fd00::5", local=local)])
    line = ufw(NOW - 1, "2a00:1450:4001:0828:0000:0000:0000:200e", 443, 50000,
               dst="2001:0db8:0000:0000:0000:0000:0000:0230")
    assert classify_blocked_probes(packets([line]), hist, now_kernel_ts=NOW, now_monotonic=100.0) == {}


def test_extended_conntrack_format_is_parsed():
    line = "ipv4     2 " + ct(50001, CF)
    assert list(parse_conntrack_reply_tuples(line)) == [("tcp", CF, 443, PI, 50001)]


def test_history_expires_and_is_bounded():
    h = ConnectionHistory(ttl_seconds=60, max_entries=3)
    h.observe([("tcp", CF, 443, PI, p) for p in (1, 2, 3, 4, 5)], now=0.0)
    assert len(h) == 3
    assert h.contains(("tcp", CF, 443, PI, 5), now=30.0)
    assert not h.contains(("tcp", CF, 443, PI, 5), now=61.0)
    h.prune(now=61.0)
    assert len(h) == 0


def test_conntrack_command_matches_readonly_sudoers_grant():
    sudoers = (REPO / "scripts" / "sudoers.d" / "easypi").read_text(encoding="utf-8")
    alias = next(line for line in sudoers.splitlines() if line.startswith("Cmnd_Alias EASYPI_MONITOR"))
    granted = [c.strip() for c in alias.split("=", 1)[1].split(",")]
    assert CONNTRACK_LIST_CMD[:2] == ("sudo", "-n")
    assert " ".join(CONNTRACK_LIST_CMD[2:]) in granted


def test_dead_portscan_marker_branch_is_gone():
    src = (REPO / "backend" / "app" / "services" / "threat_service.py").read_text(encoding="utf-8")
    assert "PORTSCAN:" not in src and "iptables_recent" not in src


class _Proc:
    def __init__(self, out: str, rc: int = 0):
        self._out, self.returncode = out.encode(), rc

    async def communicate(self):
        return self._out, b""


def test_service_end_to_end_with_real_incident(monkeypatch):
    """Monitor cycle: conntrack snapshot, then dmesg. Incident replies are
    dropped, a concurrent forged-port ACK scan is reported."""
    svc = ThreatDetectionService()
    svc.auto_ban_enabled = False
    svc.threats.clear()
    calls = []
    uptime = {"v": NOW - 120}

    conntrack_out = "\n".join(ct(p, CF) for p in CF_PORTS)
    dmesg_out = "\n".join(
        [ufw(NOW - 60 + i, CF, 443, p) for i, p in enumerate(CF_PORTS)]
        + [ufw(NOW - 30, "45.33.32.66", 443, p) for p in (21, 22, 23, 25, 110, 143)]
    )

    async def fake_exec(*argv, **kw):
        calls.append(argv)
        if argv == CONNTRACK_LIST_CMD:
            return _Proc(conntrack_out)
        if argv == ("/usr/bin/dmesg",):
            return _Proc(dmesg_out)
        raise AssertionError(argv)

    monkeypatch.setattr(ts.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(ts, "_read_kernel_uptime", lambda: uptime["v"])

    async def cycle():
        text = await svc._snapshot_conntrack()   # history anchored at NOW-120
        await svc._check_conntrack(text)
        uptime["v"] = NOW
        await svc._check_ufw_logs()

    asyncio.run(cycle())
    flagged = {t.ip for t in svc.threats.values() if t.type == "port_scan"}
    assert flagged == {"45.33.32.66"}
    assert calls[0] == CONNTRACK_LIST_CMD


def test_service_without_conntrack_still_counts_probes(monkeypatch):
    svc = ThreatDetectionService()
    svc.auto_ban_enabled = False
    svc.threats.clear()
    svc._history_since_kernel_ts = None

    async def fake_exec(*argv, **kw):
        if argv == CONNTRACK_LIST_CMD:
            return _Proc("", rc=1)
        return _Proc("\n".join(ufw(NOW - 5, "45.33.32.77", 1, p) for p in range(1, 7)))

    monkeypatch.setattr(ts.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(ts, "_read_kernel_uptime", lambda: NOW)

    async def cycle():
        assert await svc._snapshot_conntrack() == ""
        await svc._check_ufw_logs()

    asyncio.run(cycle())
    assert {t.ip for t in svc.threats.values()} == {"45.33.32.77"}


# --- EasyPi probe-logging chain (INVALID, SMB/NetBIOS, per-source limit) ------

def easypi(ts_: float, src: str, spt: int, dpt: int, proto: str = "TCP", flags: str = "SYN") -> str:
    return ufw(ts_, src, spt, dpt, proto=proto, flags=flags).replace("[UFW BLOCK]", "[EASYPI PROBE]")


def test_easypi_probe_lines_parse_and_double_logged_packet_counts_once():
    line_ufw = ufw(NOW - 1, "45.33.32.20", 40000, 23, flags="SYN")
    line_ep = easypi(NOW - 1, "45.33.32.20", 40000, 23)
    pk = packets([line_ufw, line_ep])
    assert len(pk) == 2 and pk[0] == pk[1]
    assert classify_blocked_probes(pk, ConnectionHistory(), now_kernel_ts=NOW) == {"45.33.32.20": {("tcp", 23)}}


def test_invalid_null_scan_logged_by_easypi_chain_is_counted():
    pk = packets([easypi(NOW - 2, "45.33.32.21", 41000, p, flags="") for p in (1, 7, 9, 13, 17, 19)])
    probes = classify_blocked_probes(pk, ConnectionHistory(), now_kernel_ts=NOW)
    assert len(distinct_ports(probes["45.33.32.21"])) == 6


def test_smb_ports_are_recognised_per_protocol():
    probed = {("tcp", 445), ("tcp", 139), ("udp", 137), ("udp", 445), ("tcp", 22)}
    assert smb_ports_probed(probed) == {("tcp", 445), ("tcp", 139), ("udp", 137)}


def test_service_reports_smb_only_probe(monkeypatch):
    svc = ThreatDetectionService()
    svc.auto_ban_enabled = False
    svc.threats.clear()
    dmesg_out = "\n".join([easypi(NOW - 3, "45.33.32.22", 50000, 445), easypi(NOW - 2, "45.33.32.22", 50001, 139)])

    async def fake_exec(*argv, **kw):
        return _Proc(dmesg_out)

    monkeypatch.setattr(ts.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(ts, "_read_kernel_uptime", lambda: NOW)
    asyncio.run(svc._check_ufw_logs())
    kinds = {(t.ip, t.type) for t in svc.threats.values()}
    assert kinds == {("45.33.32.22", "smb_probe")}
    assert "139/tcp, 445/tcp" in next(iter(svc.threats.values())).description


# --- setup_firewall.sh: UFW rules-file editing ---------------------------------

FIREWALL = REPO / "scripts" / "security" / "setup_firewall.sh"

BEFORE_V4 = """# synthetic fixture
*filter
:ufw-before-input - [0:0]
:ufw-not-local - [0:0]
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -m conntrack --ctstate INVALID -j ufw-logging-deny
-A ufw-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw-before-input -j ufw-not-local
COMMIT
"""
AFTER_V4 = """*filter
:ufw-after-input - [0:0]
-A ufw-after-input -p tcp --dport 445 -j ufw-skip-to-policy-input
COMMIT
"""


def _editor_source() -> str:
    text = FIREWALL.read_text(encoding="utf-8")
    marker = "<<'PY'\n"
    start = text.index(marker, text.index("edit_probe_logging()")) + len(marker)
    return text[start:text.index("\nPY\n", start)]


def _run_editor(tmp_path: Path, mode: str) -> str:
    import subprocess
    import sys

    script = tmp_path / "editor.py"
    script.write_text(_editor_source(), encoding="utf-8")
    out = subprocess.run([sys.executable, str(script), mode, str(tmp_path / "ufw"), "EasyPi probe logging"],
                         capture_output=True, text=True, check=True)
    return out.stdout.strip()


def _fixture(tmp_path: Path, v6: bool = True) -> Path:
    d = tmp_path / "ufw"
    d.mkdir()
    (d / "before.rules").write_text(BEFORE_V4, encoding="utf-8")
    (d / "after.rules").write_text(AFTER_V4, encoding="utf-8")
    if v6:
        (d / "before6.rules").write_text(BEFORE_V4.replace("ufw-", "ufw6-"), encoding="utf-8")
        (d / "after6.rules").write_text(AFTER_V4.replace("ufw-", "ufw6-"), encoding="utf-8")
    return d


def test_probe_logging_is_inserted_in_the_right_places(tmp_path):
    d = _fixture(tmp_path)
    assert _run_editor(tmp_path, "install") == "changed"
    before = (d / "before.rules").read_text(encoding="utf-8").splitlines()
    after = (d / "after.rules").read_text(encoding="utf-8").splitlines()

    decl = before.index(":easypi-probe-log - [0:0]")
    assert before[decl - 2] == ":ufw-not-local - [0:0]"  # right after the declarations (+ marker)
    hook = before.index("-A ufw-before-input -m conntrack --ctstate INVALID -j easypi-probe-log")
    assert hook < before.index("-A ufw-before-input -m conntrack --ctstate INVALID -j ufw-logging-deny")
    assert hook > before.index("-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
    assert after.index("-A ufw-after-input -j easypi-probe-log") < after.index(
        "-A ufw-after-input -p tcp --dport 445 -j ufw-skip-to-policy-input")

    chain_rules = [line for line in before if line.startswith("-A easypi-probe-log")]
    assert len(chain_rules) == 1
    rule = chain_rules[0]
    assert "--dst-type LOCAL" in rule and "--hashlimit-mode srcip" in rule
    assert rule.endswith('-j LOG --log-prefix "[EASYPI PROBE] "')  # logs only, no verdict

    v6 = (d / "before6.rules").read_text(encoding="utf-8")
    assert "-A ufw6-before-input -m conntrack --ctstate INVALID -j easypi-probe-log" in v6
    assert "--hashlimit-name easypi_probe6" in v6
    assert "-A ufw6-after-input -j easypi-probe-log" in (d / "after6.rules").read_text(encoding="utf-8")


def test_probe_logging_is_idempotent_and_removable(tmp_path):
    d = _fixture(tmp_path)
    _run_editor(tmp_path, "install")
    once = {p.name: p.read_text(encoding="utf-8") for p in d.iterdir()}
    assert _run_editor(tmp_path, "install") == "unchanged"
    assert {p.name: p.read_text(encoding="utf-8") for p in d.iterdir()} == once
    assert _run_editor(tmp_path, "remove") == "changed"
    assert (d / "before.rules").read_text(encoding="utf-8") == BEFORE_V4
    assert (d / "after.rules").read_text(encoding="utf-8") == AFTER_V4


def test_customised_rules_without_anchors_are_left_untouched(tmp_path):
    d = _fixture(tmp_path, v6=False)
    custom = BEFORE_V4.replace("-A ufw-before-input -m conntrack --ctstate INVALID -j ufw-logging-deny\n", "")
    custom = custom.replace("-A ufw-before-input -m conntrack --ctstate INVALID -j DROP\n", "")
    (d / "before.rules").write_text(custom, encoding="utf-8")
    assert _run_editor(tmp_path, "install") == "unchanged"
    assert (d / "after.rules").read_text(encoding="utf-8") == AFTER_V4  # no dangling jump


def test_firewall_setup_wires_probe_logging_with_rollback():
    text = FIREWALL.read_text(encoding="utf-8")
    default_flow = text[text.index('if [[ "$#" -eq 0 ]]; then'):]
    assert default_flow.index("sudo ufw reload") < default_flow.index("install_probe_logging")
    clear = text[text.index('if [[ "${1:-}" == "clear-runtime" ]]'):]
    assert clear.index("remove_easypi_rules") < clear.index("remove_probe_logging") < clear.index("exit 0")
    assert "restoring previous rules" in text


# --- Ban IP must stop traffic to allowed ports ---------------------------------

def test_ban_rule_is_placed_first_in_input():
    script = (REPO / "scripts" / "settings" / "network_firewall.sh").read_text(encoding="utf-8")
    assert 'add) ensure_rule_first "$command" INPUT -s "$ip" -j DROP' in script
    body = script[script.index("ensure_rule_first() {"):script.index("remove_rule() {")]
    assert '"$command" -I "$chain" 1 "$@"' in body
    assert '"$command" -D "$chain" "$@"' in body  # an old appended ban is moved up


# --- A backend restart must not switch the monitor off -------------------------

def test_shutdown_keeps_monitor_enabled_but_user_stop_persists(monkeypatch):
    svc = ThreatDetectionService()
    saved = []
    monkeypatch.setattr(svc, "_save_config", lambda: saved.append(svc.monitoring))
    svc.monitoring = True
    asyncio.run(svc.shutdown())
    assert svc.monitoring is False and saved == []      # setting on disk untouched
    svc.monitoring = True
    asyncio.run(svc.stop_monitoring())
    assert saved == [False]                             # explicit user stop is saved
    main = (REPO / "backend" / "main.py").read_text(encoding="utf-8")
    assert 'stop_component("Threat monitor", threat_service.shutdown' in main
