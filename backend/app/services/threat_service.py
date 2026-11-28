"""
Threat Detection Service

Monitors and detects security threats from:
- Failed SSH login attempts (via journalctl)
- Port scanning (ss SYN_RECV, conntrack SYN states, firewall-blocked probes)
- Suspicious connection patterns

Auto-enabled by default, with UI toggle for start/stop.
"""

import asyncio
import json
import re
import time
import logging
import ipaddress
from typing import List, Dict, Any, Iterable, Iterator, Optional, Set, Tuple
from datetime import datetime, timedelta, timezone
from app.utils.time import utc_now
from collections import defaultdict
from dataclasses import dataclass

from app.core.paths import get_backend_data_dir

logger = logging.getLogger(__name__)

# Config file for persistent state
BASE_DIR = get_backend_data_dir().parent  # backend/
CONFIG_PATH = get_backend_data_dir() / "threat_monitor_config.json"
# Persistent banned-IP store: survives a backend restart, and is re-applied to
# iptables on startup so bans also survive a reboot.
BANNED_PATH = get_backend_data_dir() / "banned_ips.json"
# How long an unblocked threat record is kept in memory before it is auto-expired
# (the "attack log"). Bans are NOT affected by this and are never auto-removed.
THREAT_RETENTION_HOURS = 168  # 7 days


def is_local_or_private_ip(ip: str) -> bool:
    """Check if IP address is local/private and should not be reported as threat"""
    try:
        addr = ipaddress.ip_address(ip)
        
        # Skip localhost
        if addr.is_loopback:
            return True
        
        # Skip private networks (192.168.x.x, 10.x.x.x, etc.)
        if addr.is_private:
            return True
        
        # Skip link-local (fe80:: for IPv6, 169.254.x.x for IPv4)
        if addr.is_link_local:
            return True
        
        # Skip unique local addresses (ULA) - fd00::/8, fc00::/7
        if isinstance(addr, ipaddress.IPv6Address):
            # ULA addresses start with fd or fc
            first_byte = addr.packed[0]
            if first_byte == 0xfd or first_byte == 0xfc:
                return True
        
        return False
    except (ValueError, TypeError):
        # Invalid IP - skip it
        return True


# --- Port-scan classification of firewall-blocked packets -------------------
#
# A packet the firewall logged as blocked is either a probe (somebody touching
# our ports) or a late reply to a connection this host really carried whose
# conntrack entry is already gone (e.g. a server still retransmitting after the
# client left). Replies of live connections never reach the block log — they are
# accepted as ESTABLISHED — so the only reliable way to recognise a late reply is
# history: the exact tuple must belong to a connection we saw earlier. No TCP
# flag or port-number exception is applied, so ACK/FIN/NULL/XMAS scans and probes
# with a forged well-known source port are still counted.

# Distinct destination ports from one source inside the window => port scan.
PORTSCAN_WINDOW_SECONDS = 300
PORTSCAN_MIN_UNIQUE_PORTS = 5
# Long enough to cover TCP retransmission of a dead connection (tcp_retries2=15
# is ~15 minutes) with margin.
CONNECTION_HISTORY_TTL_SECONDS = 1800
CONNECTION_HISTORY_MAX_ENTRIES = 50000
# Read-only conntrack listing, granted to the service user by the EASYPI_MONITOR
# sudoers alias (exact argv; do not add arguments).
CONNTRACK_LIST_CMD = ("sudo", "-n", "/usr/sbin/conntrack", "-L")
# Kernel log prefixes of dropped packets: UFW's own and the EasyPi probe chain.
BLOCK_LOG_PREFIXES = ("[UFW BLOCK]", "[EASYPI PROBE]")
# A public host touching file-sharing ports has no legitimate reason to; such a
# probe is reported on its own, since an SMB-only sweep (at most 4 ports) never
# reaches the port-scan threshold.
SMB_NETBIOS_PORTS = frozenset({("tcp", 139), ("tcp", 445), ("udp", 137), ("udp", 138)})

_CONNTRACK_TUPLE_RE = re.compile(r"src=(\S+) dst=(\S+) sport=(\d+) dport=(\d+)")
_KERNEL_TS_RE = re.compile(r"^\[\s*(\d+(?:\.\d+)?)\]")
_UFW_FIELD_RE = re.compile(r"\b(SRC|DST|PROTO|SPT|DPT)=(\S+)")

# (proto, remote_ip, remote_port, local_ip, local_port)
ConnTuple = Tuple[str, str, int, str, int]


def _normalize_ip(value: str) -> Optional[str]:
    """Canonical text form, so conntrack (compressed) and kernel log (expanded
    IPv6) addresses compare equal."""
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        return None


def parse_conntrack_reply_tuples(text: str) -> Iterator[ConnTuple]:
    """Yield the reply direction of every TCP/UDP conntrack entry.

    The reply tuple's source is the original destination, i.e. the peer the
    connection was opened TOWARDS. Entries a remote host opened towards us map to
    our own address as the "remote" side, so they can never whitelist that host.
    """
    for line in text.splitlines():
        fields = line.split()
        if not fields:
            continue
        # Plain format starts with the L4 protocol; extended ("-o extended")
        # prefixes "ipv4 2" / "ipv6 10".
        proto = fields[2] if fields[0] in ("ipv4", "ipv6") and len(fields) > 2 else fields[0]
        proto = proto.lower()
        if proto not in ("tcp", "udp"):
            continue
        tuples = _CONNTRACK_TUPLE_RE.findall(line)
        if len(tuples) < 2:
            continue
        r_src, r_dst, r_sport, r_dport = tuples[1]
        remote_ip = _normalize_ip(r_src)
        local_ip = _normalize_ip(r_dst)
        if remote_ip is None or local_ip is None:
            continue
        yield (proto, remote_ip, int(r_sport), local_ip, int(r_dport))


class ConnectionHistory:
    """Recently seen connection reply tuples (bounded, time-limited)."""

    def __init__(
        self,
        ttl_seconds: float = CONNECTION_HISTORY_TTL_SECONDS,
        max_entries: int = CONNECTION_HISTORY_MAX_ENTRIES,
    ):
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._seen: Dict[ConnTuple, float] = {}

    def __len__(self) -> int:
        return len(self._seen)

    def observe(self, tuples: Iterable[ConnTuple], now: Optional[float] = None) -> None:
        now = time.monotonic() if now is None else now
        for item in tuples:
            self._seen[item] = now
        self.prune(now)

    def contains(self, item: ConnTuple, now: Optional[float] = None) -> bool:
        now = time.monotonic() if now is None else now
        seen = self._seen.get(item)
        return seen is not None and now - seen <= self.ttl_seconds

    def prune(self, now: Optional[float] = None) -> None:
        now = time.monotonic() if now is None else now
        cutoff = now - self.ttl_seconds
        expired = [k for k, seen in self._seen.items() if seen < cutoff]
        for k in expired:
            del self._seen[k]
        overflow = len(self._seen) - self.max_entries
        if overflow > 0:
            for k, _ in sorted(self._seen.items(), key=lambda kv: kv[1])[:overflow]:
                del self._seen[k]


@dataclass(frozen=True)
class BlockedPacket:
    """One firewall block-log record."""
    kernel_ts: Optional[float]  # seconds since boot (dmesg clock)
    proto: str
    src: str
    dst: str
    spt: Optional[int]
    dpt: int

    def reply_tuple(self) -> Optional[ConnTuple]:
        if self.spt is None:
            return None
        return (self.proto, self.src, self.spt, self.dst, self.dpt)


def parse_block_log_line(line: str) -> Optional[BlockedPacket]:
    """Parse a raw `dmesg` firewall block line; None for anything else.

    Accepts UFW's own "[UFW BLOCK]" lines and the EasyPi probe-logging chain's
    "[EASYPI PROBE]" lines (INVALID packets, SMB/NetBIOS and per-source limited
    logging that UFW does not provide; see scripts/security/setup_firewall.sh).
    """
    if not any(prefix in line for prefix in BLOCK_LOG_PREFIXES):
        return None
    fields = dict(_UFW_FIELD_RE.findall(line))
    src = _normalize_ip(fields.get("SRC", ""))
    dst = _normalize_ip(fields.get("DST", ""))
    dpt = fields.get("DPT")
    if src is None or dst is None or dpt is None or not dpt.isdigit():
        return None
    spt = fields.get("SPT")
    ts_match = _KERNEL_TS_RE.match(line.strip())
    return BlockedPacket(
        kernel_ts=float(ts_match.group(1)) if ts_match else None,
        proto=fields.get("PROTO", "").lower(),
        src=src,
        dst=dst,
        spt=int(spt) if spt and spt.isdigit() else None,
        dpt=int(dpt),
    )


def classify_blocked_probes(
    packets: Iterable[BlockedPacket],
    history: ConnectionHistory,
    now_kernel_ts: Optional[float],
    since_kernel_ts: Optional[float] = None,
    window_seconds: float = PORTSCAN_WINDOW_SECONDS,
    now_monotonic: Optional[float] = None,
) -> Dict[str, Set[Tuple[str, int]]]:
    """Distinct probed (proto, destination port) pairs per public source.

    Skipped: private sources, packets outside the window, packets logged before
    connection history started (they cannot be classified), and late replies of
    connections present in `history`. Everything else counts, whatever its flags
    or source port. A packet logged twice (UFW and EasyPi) counts once.
    """
    probes: Dict[str, Set[Tuple[str, int]]] = defaultdict(set)
    for pkt in packets:
        if is_local_or_private_ip(pkt.src):
            continue
        if pkt.kernel_ts is not None:
            if since_kernel_ts is not None and pkt.kernel_ts < since_kernel_ts:
                continue
            if now_kernel_ts is not None and now_kernel_ts - pkt.kernel_ts > window_seconds:
                continue
        reply = pkt.reply_tuple()
        if reply is not None and history.contains(reply, now_monotonic):
            continue
        probes[pkt.src].add((pkt.proto, pkt.dpt))
    return probes


def distinct_ports(probed: Iterable[Tuple[str, int]]) -> Set[int]:
    return {port for _, port in probed}


def smb_ports_probed(probed: Iterable[Tuple[str, int]]) -> Set[Tuple[str, int]]:
    return {item for item in probed if item in SMB_NETBIOS_PORTS}


def _read_kernel_uptime() -> Optional[float]:
    """Current kernel uptime, the clock dmesg timestamps use."""
    try:
        with open("/proc/uptime", "r") as f:
            return float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


@dataclass
class Threat:
    """Represents a detected threat"""
    ip: str
    type: str
    severity: str  # critical, high, medium, low
    description: str
    count: int
    first_seen: datetime
    last_seen: datetime
    blocked: bool = False


@dataclass
class BannedThreat:
    """Represents a banned threat"""
    ip: str
    type: str
    reason: str
    banned_at: datetime
    permanent: bool = True


class ThreatDetectionService:
    """Service for detecting and managing security threats"""
    
    def __init__(self):
        self.threats: Dict[str, Threat] = {}
        self.banned_threats: Dict[str, BannedThreat] = {}  # key = f"{ip}_{type}"
        self.ip_counters = defaultdict(lambda: defaultdict(int))
        self.monitoring = False
        self._monitor_tasks: List[asyncio.Task] = []
        # Connections this host really carried, used to tell late replies from
        # probes in the firewall block log.
        self._conn_history = ConnectionHistory()
        # Kernel uptime of the first successful conntrack snapshot; block-log
        # lines older than this predate the history and are not classified.
        self._history_since_kernel_ts: Optional[float] = None
        self._conntrack_warned = False
        
        # Thresholds (configurable)
        self.ssh_fail_threshold = 5
        self.port_scan_threshold = 20
        self.auto_ban_enabled = False  # Don't auto-ban by default
        
        # Load config + persisted bans
        self._load_config()
        self._load_banned()

    def _load_config(self):
        """Load monitoring config from file"""
        try:
            if CONFIG_PATH.exists():
                with open(CONFIG_PATH, 'r') as f:
                    config = json.load(f)
                    self._enabled_on_startup = config.get("enabled", True)
                    self.ssh_fail_threshold = config.get("ssh_threshold", 5)
                    self.auto_ban_enabled = config.get("auto_ban", False)
                    logger.info(f"Loaded threat monitor config: enabled={self._enabled_on_startup}")
            else:
                self._enabled_on_startup = True  # Default: enabled
        except Exception as e:
            logger.error(f"Error loading threat config: {e}")
            self._enabled_on_startup = True
    
    def _save_config(self):
        """Save monitoring config to file"""
        try:
            CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
            config = {
                "enabled": self.monitoring,
                "ssh_threshold": self.ssh_fail_threshold,
                "auto_ban": self.auto_ban_enabled,
                "updated_at": utc_now().isoformat()
            }
            with open(CONFIG_PATH, 'w') as f:
                json.dump(config, f, indent=2)
        except Exception as e:
            logger.error(f"Error saving threat config: {e}")

    def _load_banned(self):
        """Load the persistent banned-IP list from disk."""
        try:
            if not BANNED_PATH.exists():
                return
            with open(BANNED_PATH, 'r') as f:
                data = json.load(f)
            for entry in data.get("banned", []):
                ip = entry.get("ip")
                if not ip:
                    continue
                btype = entry.get("type") or "manual"
                try:
                    banned_at = datetime.fromisoformat(entry["banned_at"])
                except Exception:
                    banned_at = datetime.now(timezone.utc)
                self.banned_threats[f"{ip}_{btype}"] = BannedThreat(
                    ip=ip,
                    type=btype,
                    reason=entry.get("reason") or "Banned",
                    banned_at=banned_at,
                    permanent=entry.get("permanent", True),
                )
            logger.info(f"Loaded {len(self.banned_threats)} persisted ban(s)")
        except Exception as e:
            logger.error(f"Error loading banned IPs: {e}")

    def _save_banned(self):
        """Persist the banned-IP list to disk."""
        try:
            BANNED_PATH.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "banned": [
                    {
                        "ip": ban.ip,
                        "type": ban.type,
                        "reason": ban.reason,
                        "banned_at": ban.banned_at.isoformat(),
                        "permanent": ban.permanent,
                    }
                    for ban in self.banned_threats.values()
                ],
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            with open(BANNED_PATH, 'w') as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.error(f"Error saving banned IPs: {e}")

    async def restore_bans(self):
        """Re-apply persisted bans to the firewall on startup (idempotent).

        iptables rules do not survive a reboot, and the in-memory list does not
        survive a backend restart; re-applying the saved list on startup keeps
        the firewall and the UI in sync after either event.
        """
        if not self.banned_threats:
            return
        from app.services.firewall_service import firewall_service
        applied = 0
        for ban in list(self.banned_threats.values()):
            try:
                await firewall_service.block_ip(ban.ip)
                applied += 1
            except Exception as e:
                logger.error(f"Failed to re-apply ban for {ban.ip}: {e}")
        logger.info(f"Re-applied {applied} persisted ban(s) to firewall")

    async def auto_start_if_enabled(self):
        """Start monitoring if it was enabled (called on backend startup)"""
        if self._enabled_on_startup:
            await self.start_monitoring()
        else:
            logger.info("Threat monitoring disabled by config")
        
    async def start_monitoring(self):
        """Start continuous threat monitoring"""
        if self.monitoring:
            return {"status": "already_running"}
        
        self.monitoring = True
        # History has a gap while monitoring was off: re-anchor it at the first
        # snapshot so block-log lines from the gap are not misclassified.
        self._history_since_kernel_ts = None
        self._save_config()
        logger.info("Started threat monitoring")
        
        # Start monitoring tasks
        tasks: List[asyncio.Task] = []

        # Connection monitoring works without journal access (best-effort).
        tasks.append(asyncio.create_task(self._monitor_connections()))

        # Periodic cleanup: expire stale threat records + prune counters so the
        # in-memory state stays bounded no matter how many attacks come in.
        tasks.append(asyncio.create_task(self._periodic_cleanup()))

        # SSH brute-force detection uses the system journal. If the service user cannot read
        # journald, don't start journal tasks (prevents tight loops / high CPU on failures).
        if await self._can_read_journalctl():
            tasks.append(asyncio.create_task(self._monitor_journalctl()))
            tasks.append(asyncio.create_task(self._scan_historical_logs()))
        else:
            logger.warning(
                "Threat monitoring: journal access unavailable; SSH auth monitoring disabled. "
                "Hint: run backend with access to journald (e.g. systemd unit SupplementaryGroups=systemd-journal)."
            )

        self._monitor_tasks = tasks
        
        return {"status": "started"}
    
    async def stop_monitoring(self, persist: bool = True):
        """Stop threat monitoring.

        `persist=False` stops the tasks without recording "disabled": used on
        process shutdown, so a restart, update or reboot does not silently leave
        the monitor switched off.
        """
        if not self.monitoring:
            return {"status": "already_stopped"}

        self.monitoring = False
        if persist:
            self._save_config()
        
        # Cancel tasks
        tasks = list(self._monitor_tasks)
        for task in tasks:
            task.cancel()
        self._monitor_tasks = []
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        
        logger.info("Stopped threat monitoring")
        return {"status": "stopped"}

    async def shutdown(self):
        """Stop monitoring for process shutdown, keeping the user's setting."""
        return await self.stop_monitoring(persist=False)
    
    async def _scan_historical_logs(self):
        """Scan recent SSH logs on startup"""
        try:
            # Get last 1 hour of SSH failures (cap lines to avoid large memory spikes).
            process = await asyncio.create_subprocess_shell(
                "journalctl -u ssh -u sshd --since '1 hour ago' -n 2000 --no-pager -o cat 2>/dev/null || "
                "journalctl _COMM=sshd --since '1 hour ago' -n 2000 --no-pager -o cat 2>/dev/null",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, _ = await asyncio.wait_for(process.communicate(), timeout=15)
            
            if stdout:
                lines = stdout.decode().split('\n')
                for line in lines:
                    await self._parse_auth_line(line)
                    
                logger.info(f"Scanned {len(lines)} historical log entries")
                
        except Exception as e:
            logger.debug(f"Error scanning historical logs: {e}")

    async def _can_read_journalctl(self) -> bool:
        """Best-effort check whether journalctl is readable for SSH monitoring."""
        cmd = (
            "journalctl -u ssh -u sshd -n 1 --no-pager -o cat 2>/dev/null || "
            "journalctl _COMM=sshd -n 1 --no-pager -o cat 2>/dev/null"
        )
        try:
            process = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(process.communicate(), timeout=5.0)
            return process.returncode == 0
        except Exception:
            return False
    
    async def _monitor_journalctl(self):
        """Monitor SSH logs via journalctl -f (follow mode)"""
        logger.info("Starting journalctl SSH monitor")
        
        while self.monitoring:
            process = None
            try:
                # Use journalctl -f to follow new entries
                process = await asyncio.create_subprocess_shell(
                    "journalctl -u ssh -u sshd -n 0 -f --no-pager -o cat 2>/dev/null || "
                    "journalctl _COMM=sshd -n 0 -f --no-pager -o cat 2>/dev/null",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                
                while self.monitoring:
                    line = await process.stdout.readline()
                    if not line:
                        # EOF / journalctl exited. Restart with a delay to avoid tight loops.
                        break
                    await self._parse_auth_line(line.decode(errors="ignore"))
                
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in journalctl monitor: {e}")
            finally:
                if process and process.returncode is None:
                    try:
                        process.kill()
                        await process.wait()
                    except Exception:
                        pass

            # Restart delay (prevents high CPU if journalctl exits immediately)
            if self.monitoring:
                await asyncio.sleep(5)
    
    async def _parse_auth_line(self, line: str):
        """Parse auth line for threats"""
        if not line:
            return
            
        # Failed password attempt
        if "Failed password" in line or "authentication failure" in line.lower():
            ip_match = re.search(r'from\s+([\d\.]+)', line)
            if ip_match:
                ip = ip_match.group(1)
                await self._record_ssh_failure(ip, "failed_password")
        
        # Invalid user attempt
        elif "Invalid user" in line or "invalid user" in line:
            ip_match = re.search(r'from\s+([\d\.]+)', line)
            if ip_match:
                ip = ip_match.group(1)
                await self._record_ssh_failure(ip, "invalid_user")
        
        # Connection closed during auth
        elif "Connection closed by authenticating user" in line:
            ip_match = re.search(r'([\d\.]+)\s+port', line)
            if ip_match:
                ip = ip_match.group(1)
                self.ip_counters[ip]['ssh_connections'] += 1
        
        # Preauth disconnection (possible scan)
        elif "Disconnected from" in line and "preauth" in line.lower():
            ip_match = re.search(r'from\s+([\d\.]+)', line)
            if ip_match:
                ip = ip_match.group(1)
                self.ip_counters[ip]['preauth_disconnect'] += 1
                if self.ip_counters[ip]['preauth_disconnect'] >= 10:
                    await self._record_ssh_failure(ip, "scan_detected")
    
    async def _record_ssh_failure(self, ip: str, reason: str = "failed_password"):
        """Record SSH login failure"""
        # Skip local/private IPs to avoid self-blocking or noise from LAN
        if is_local_or_private_ip(ip):
            return
            
        self.ip_counters[ip]['ssh_failures'] += 1
        count = self.ip_counters[ip]['ssh_failures']
        
        threat_key = f"ssh_{ip}"
        now = utc_now()
        
        if threat_key in self.threats:
            # Update existing threat
            threat = self.threats[threat_key]
            threat.count = count
            threat.last_seen = now
            threat.description = f"SSH brute force - {count} failed attempts ({reason})"
            
            # Escalate severity
            if count >= self.ssh_fail_threshold * 3:
                threat.severity = "critical"
            elif count >= self.ssh_fail_threshold * 2:
                threat.severity = "high"
        else:
            # Create new threat if threshold exceeded
            if count >= self.ssh_fail_threshold:
                severity = "critical" if count >= 15 else "high"
                
                self.threats[threat_key] = Threat(
                    ip=ip,
                    type="brute_force",
                    severity=severity,
                    description=f"SSH brute force - {count} failed attempts ({reason})",
                    count=count,
                    first_seen=now,
                    last_seen=now
                )
                
                logger.warning(f"🚨 Detected SSH brute force from {ip}: {count} failures")
                
                # Auto-ban if enabled
                if self.auto_ban_enabled:
                    await self._auto_ban_ip(ip)
    
    async def _auto_ban_ip(self, ip: str, threat_type: str = "brute_force", reason: str = None):
        """Automatically ban an IP using the SAME firewall path as a manual ban
        (iptables), and record it in the persistent banned list so it shows in the
        UI and can be removed with the Unban button."""
        try:
            from app.services.firewall_service import firewall_service
            await firewall_service.block_ip(ip)
            await self.mark_blocked(ip, threat_type=threat_type, reason=reason or "Auto-ban: threshold exceeded")
            logger.warning(f"🔒 Auto-banned IP {ip} ({threat_type})")
        except Exception as e:
            logger.error(f"Failed to auto-ban {ip}: {e}")
    
    async def _monitor_connections(self):
        """Monitor network connections for port scanning using multiple methods"""
        while self.monitoring:
            try:
                # One conntrack snapshot per cycle: refreshes the connection
                # history (must run before the block-log check) and feeds the
                # SYN-state scan check.
                conntrack_text = await self._snapshot_conntrack()

                # Method 1: SYN states in conntrack from the same public source
                await self._check_conntrack(conntrack_text)

                # Method 2: firewall-blocked probes (late replies filtered out)
                await self._check_ufw_logs()
                
                # Method 3: Original ss SYN_RECV check
                process = await asyncio.create_subprocess_shell(
                    "ss -tan 2>/dev/null | grep SYN_RECV",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                stdout, _ = await process.communicate()
                
                if stdout:
                    lines = stdout.decode().split('\n')
                    connection_count = defaultdict(int)
                    
                    for line in lines:
                        if not line.strip():
                            continue
                        
                        # Extract source IP
                        parts = line.split()
                        if len(parts) >= 5:
                            source = parts[4]
                            ip_match = re.match(r'([\d\.]+):\d+', source)
                            if ip_match:
                                ip = ip_match.group(1)
                                # Skip local/private IPs
                                if not is_local_or_private_ip(ip):
                                    connection_count[ip] += 1
                    
                    # Check for port scanning
                    for ip, count in connection_count.items():
                        if count >= self.port_scan_threshold:
                            await self._record_port_scan(ip, count)
                
                await asyncio.sleep(5)
                
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error monitoring connections: {e}")
                await asyncio.sleep(10)
    
    async def _snapshot_conntrack(self) -> str:
        """Read the conntrack table once per cycle (read-only sudo grant).

        The snapshot feeds the connection history and SYN-scan detection. On
        failure an empty string is returned and block-log probes are counted
        without late-reply filtering (no blind spot, possibly noisier).
        """
        try:
            process = await asyncio.create_subprocess_exec(
                *CONNTRACK_LIST_CMD,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(process.communicate(), timeout=10)
        except Exception as e:
            stdout, process = b"", None
            logger.debug(f"conntrack snapshot failed: {e}")
        if process is None or process.returncode != 0:
            if not self._conntrack_warned:
                logger.warning(
                    "Threat monitoring: conntrack is not readable; firewall-blocked "
                    "late replies cannot be told apart from probes."
                )
                self._conntrack_warned = True
            return ""
        text = stdout.decode(errors="ignore")
        self._conn_history.observe(parse_conntrack_reply_tuples(text))
        if self._history_since_kernel_ts is None:
            self._history_since_kernel_ts = _read_kernel_uptime()
        return text

    async def _check_conntrack(self, text: str):
        """Count unique destination ports per public originator in SYN states."""
        ip_ports = defaultdict(set)
        for line in text.splitlines():
            if not line.startswith("tcp") or "SYN" not in line:
                continue
            # Format: tcp 6 117 SYN_RECV src=203.0.113.5 dst=192.168.1.1 sport=45678 dport=22 ...
            src_match = re.search(r'src=([0-9a-fA-F:\.]+)', line)
            dport_match = re.search(r'dport=(\d+)', line)
            if not (src_match and dport_match):
                continue
            src_ip = _normalize_ip(src_match.group(1))
            if src_ip is None or is_local_or_private_ip(src_ip):
                continue
            ip_ports[src_ip].add(dport_match.group(1))

        for ip, ports in ip_ports.items():
            if len(ports) >= 10:  # 10+ different ports = suspicious
                await self._record_port_scan(ip, len(ports), "conntrack")

    async def _check_ufw_logs(self):
        """Detect probes in the firewall block log (UFW + EasyPi probe chain)."""
        try:
            process = await asyncio.create_subprocess_exec(
                "/usr/bin/dmesg",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(process.communicate(), timeout=10)
        except Exception as e:
            logger.debug(f"Log check error: {e}")
            return
        if not stdout:
            return

        lines = [
            line for line in stdout.decode(errors="ignore").splitlines()
            if any(prefix in line for prefix in BLOCK_LOG_PREFIXES)
        ]
        # Older lines fall outside the window anyway; the cap bounds CPU.
        packets = [p for p in (parse_block_log_line(line) for line in lines[-2000:]) if p]
        probes = classify_blocked_probes(
            packets,
            self._conn_history,
            now_kernel_ts=_read_kernel_uptime(),
            since_kernel_ts=self._history_since_kernel_ts,
        )
        for ip, probed in probes.items():
            ports = distinct_ports(probed)
            if len(ports) >= PORTSCAN_MIN_UNIQUE_PORTS:
                await self._record_port_scan(ip, len(ports), "ufw_blocked")
            smb = smb_ports_probed(probed)
            if smb:
                await self._record_smb_probe(ip, smb)

    async def _record_smb_probe(self, ip: str, probed: Set[Tuple[str, int]]):
        """Record a public host probing SMB/NetBIOS file-sharing ports."""
        threat_key = f"smbprobe_{ip}"
        now = utc_now()
        ports_text = ", ".join(f"{port}/{proto}" for proto, port in sorted(probed, key=lambda x: x[1]))
        threat = self.threats.get(threat_key)
        if threat is not None:
            threat.count = max(threat.count, len(probed))
            threat.description = f"SMB/NetBIOS probe - ports {ports_text}"
            threat.last_seen = now
            return
        self.threats[threat_key] = Threat(
            ip=ip,
            type="smb_probe",
            severity="medium",
            description=f"SMB/NetBIOS probe - ports {ports_text}",
            count=len(probed),
            first_seen=now,
            last_seen=now,
        )
        logger.warning(f"🚨 Detected SMB/NetBIOS probe from {ip}: {ports_text}")
        if self.auto_ban_enabled:
            await self._auto_ban_ip(ip, threat_type="smb_probe")

    async def _record_port_scan(self, ip: str, connection_count: int, source: str = "ss"):
        """Record potential port scanning activity"""
        threat_key = f"portscan_{ip}"
        now = utc_now()
        
        if threat_key in self.threats:
            threat = self.threats[threat_key]
            threat.count = max(threat.count, connection_count)  # Keep highest count
            threat.last_seen = now
        else:
            severity = "critical" if connection_count >= 50 else "high" if connection_count >= 20 else "medium"
            
            source_desc = {
                "ss": "SYN packets",
                "conntrack": "unique ports scanned",
                "ufw_blocked": "blocked port attempts"
            }.get(source, "connections")
            
            self.threats[threat_key] = Threat(
                ip=ip,
                type="port_scan",
                severity=severity,
                description=f"Port scan detected - {connection_count} {source_desc}",
                count=connection_count,
                first_seen=now,
                last_seen=now
            )
            
            logger.warning(f"🚨 Detected port scan from {ip}: {connection_count} {source_desc} (via {source})")
            
            # Auto-ban if enabled
            if self.auto_ban_enabled:
                await self._auto_ban_ip(ip, threat_type="port_scan")
    
    async def get_threats(
        self,
        severity: Optional[str] = None,
        blocked_only: bool = False,
        include_blocked: bool = False,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """Get list of detected threats
        
        Args:
            severity: Filter by severity level
            blocked_only: Only return blocked threats
            include_blocked: Include blocked threats (default: False - hide blocked)
            limit: Maximum number of threats to return
        """
        threats = []
        
        for threat in self.threats.values():
            if severity and threat.severity != severity:
                continue
            
            if blocked_only and not threat.blocked:
                continue
            
            # By default, hide blocked threats (they are in banned list)
            if not include_blocked and not blocked_only and threat.blocked:
                continue
            
            threats.append({
                "ip": threat.ip,
                "type": threat.type,
                "severity": threat.severity,
                "description": threat.description,
                "count": threat.count,
                "first_seen": threat.first_seen.isoformat(),
                "last_seen": threat.last_seen.isoformat(),
                "blocked": threat.blocked
            })
        
        # Sort by severity and last seen
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        threats.sort(
            key=lambda x: (severity_order.get(x["severity"], 4), x["last_seen"]),
            reverse=True
        )
        
        return threats[:limit]
    
    async def get_threat_by_ip(self, ip: str) -> Optional[Dict[str, Any]]:
        """Get threat details for specific IP"""
        for threat in self.threats.values():
            if threat.ip == ip:
                return {
                    "ip": threat.ip,
                    "type": threat.type,
                    "severity": threat.severity,
                    "description": threat.description,
                    "count": threat.count,
                    "first_seen": threat.first_seen.isoformat(),
                    "last_seen": threat.last_seen.isoformat(),
                    "blocked": threat.blocked
                }
        return None
    
    async def mark_blocked(self, ip: str, threat_type: str = None, reason: str = None) -> bool:
        """Mark an IP as blocked and add it to the persistent banned list.

        The ban is recorded even if the IP was never a detected threat (e.g. a
        manual ban of an arbitrary IP), so the Banned list always reflects what
        the firewall is actually blocking.
        """
        matched_type = None
        matched_desc = None
        for threat in self.threats.values():
            if threat.ip != ip:
                continue
            if threat_type and threat.type != threat_type:
                continue
            threat.blocked = True
            matched_type = threat.type
            matched_desc = threat.description
            if threat_type:
                break

        ban_type = threat_type or matched_type or "manual"
        ban_key = f"{ip}_{ban_type}"
        self.banned_threats[ban_key] = BannedThreat(
            ip=ip,
            type=ban_type,
            reason=reason or matched_desc or "Manual ban",
            banned_at=datetime.now(timezone.utc),
            permanent=True,
        )
        self._save_banned()
        logger.info(f"Recorded ban for {ip} (type={ban_type})")
        return True
    
    async def mark_unblocked(self, ip: str, threat_type: str = None) -> bool:
        """Mark threat as unblocked and remove from the persistent banned list."""
        found = False
        for threat in list(self.threats.values()):
            if threat.ip == ip:
                if threat_type and threat.type != threat_type:
                    continue
                threat.blocked = False
                logger.info(f"Marked {ip} (type={threat.type}) as unblocked")
                found = True

        # Remove from banned list
        if threat_type:
            if self.banned_threats.pop(f"{ip}_{threat_type}", None) is not None:
                found = True
        else:
            # Remove all bans for this IP
            for k in [k for k in self.banned_threats if k.startswith(f"{ip}_")]:
                del self.banned_threats[k]
                found = True

        self._save_banned()
        return found
    
    async def get_banned_threats(self) -> List[Dict[str, Any]]:
        """Get list of all banned threats"""
        banned_list = []
        for ban_key, ban in self.banned_threats.items():
            banned_list.append({
                "id": ban_key,
                "ip": ban.ip,
                "type": ban.type,
                "reason": ban.reason,
                "bannedAt": ban.banned_at.isoformat(),
                "expiresAt": None,
                "permanent": ban.permanent
            })
        return banned_list
    
    async def clear_threat(self, ip: str) -> bool:
        """Remove threat from list"""
        keys_to_remove = [k for k, t in self.threats.items() if t.ip == ip]
        
        for key in keys_to_remove:
            del self.threats[key]
            logger.info(f"Cleared threat for {ip}")
        
        # Clear counters
        if ip in self.ip_counters:
            del self.ip_counters[ip]
        
        return len(keys_to_remove) > 0
    
    async def get_statistics(self) -> Dict[str, Any]:
        """Get threat detection statistics"""
        total = len(self.threats)
        by_severity = defaultdict(int)
        by_type = defaultdict(int)
        blocked_count = 0
        
        for threat in self.threats.values():
            by_severity[threat.severity] += 1
            by_type[threat.type] += 1
            if threat.blocked:
                blocked_count += 1
        
        return {
            "total_threats": total,
            "blocked_threats": blocked_count,
            "critical": by_severity.get("critical", 0),
            "high": by_severity.get("high", 0),
            "medium": by_severity.get("medium", 0),
            "low": by_severity.get("low", 0),
            "brute_force": by_type.get("brute_force", 0),
            "port_scan": by_type.get("port_scan", 0),
            "smb_probe": by_type.get("smb_probe", 0),
            "dns_abuse": by_type.get("dns_abuse", 0),
            "monitoring": self.monitoring
        }
    
    async def cleanup_old_threats(self, hours: int = None) -> int:
        """Expire stale (non-banned) threat records and prune their counters.

        Also drops orphan ip_counters (IPs with no active threat and no ban) so the
        per-IP counters can't grow unbounded across a long uptime. Bans are kept.
        """
        hours = hours if hours is not None else THREAT_RETENTION_HOURS
        cutoff = utc_now() - timedelta(hours=hours)

        # 1) Remove stale, non-blocked threats (+ their counters).
        keys_to_remove = [
            key for key, t in self.threats.items()
            if t.last_seen < cutoff and not t.blocked
        ]
        for key in keys_to_remove:
            ip = self.threats[key].ip
            del self.threats[key]
            self.ip_counters.pop(ip, None)

        # 2) Drop orphan counters: IPs that are neither an active threat nor banned.
        active_ips = {t.ip for t in self.threats.values()}
        banned_ips = {b.ip for b in self.banned_threats.values()}
        for ip in [ip for ip in self.ip_counters if ip not in active_ips and ip not in banned_ips]:
            del self.ip_counters[ip]

        if keys_to_remove:
            logger.info(f"Cleaned up {len(keys_to_remove)} old threat(s)")
        return len(keys_to_remove)

    async def _periodic_cleanup(self, interval_seconds: int = 3600):
        """Run cleanup_old_threats on a fixed interval while monitoring is on."""
        while self.monitoring:
            try:
                await asyncio.sleep(interval_seconds)
                if self.monitoring:
                    await self.cleanup_old_threats()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in periodic threat cleanup: {e}")

    async def clear_threats(self) -> int:
        """Manually clear all non-banned threat records now (UI 'Clear' button).

        Bans are left intact (use Unban to remove a ban). Returns the count cleared.
        """
        banned_ips = {b.ip for b in self.banned_threats.values()}
        keys_to_remove = [key for key, t in self.threats.items() if not t.blocked]
        for key in keys_to_remove:
            ip = self.threats[key].ip
            del self.threats[key]
            if ip not in banned_ips:
                self.ip_counters.pop(ip, None)
        logger.info(f"Manually cleared {len(keys_to_remove)} threat(s)")
        return len(keys_to_remove)
    
    async def get_status(self) -> Dict[str, Any]:
        """Get monitoring status for UI"""
        return {
            "enabled": self.monitoring,
            "ssh_threshold": self.ssh_fail_threshold,
            "auto_ban": self.auto_ban_enabled,
            "threats_count": len(self.threats),
            "uptime": None  # Could track start time
        }
    
    async def update_settings(
        self,
        ssh_threshold: Optional[int] = None,
        auto_ban: Optional[bool] = None
    ) -> Dict[str, Any]:
        """Update monitoring settings"""
        if ssh_threshold is not None:
            self.ssh_fail_threshold = max(1, min(100, ssh_threshold))
        
        if auto_ban is not None:
            self.auto_ban_enabled = auto_ban
        
        self._save_config()
        
        return await self.get_status()


# Global instance
threat_service = ThreatDetectionService()
