#!/bin/bash
set -euo pipefail

# EasyPi firewall setup

remove_easypi_rules() {
  local -a rule_numbers=()
  local number=""

  command -v ufw >/dev/null 2>&1 || return 0
  # Keep the SSH rule that was already active while EasyPi was installed.
  # Removing it while UFW still has a deny-incoming policy can lock a remote
  # administrator out before an uninstall/reinstall failure can be repaired.
  # No new access is granted here: HTTP, HTTPS, DNS, and all other tagged
  # product rules are deleted. UFW rule numbers shift after deletion, so
  # delete matching entries from highest to lowest.
  mapfile -t rule_numbers < <(
    LC_ALL=C sudo ufw status numbered 2>/dev/null \
      | sed -nE \
          -e '/# EasyPi SSH([[:space:]]|$)/d' \
          -e '/# EasyPi([[:space:]]|$)/s/^\[[[:space:]]*([0-9]+)\].*/\1/p' \
      | sort -rn
  )
  for number in "${rule_numbers[@]}"; do
    sudo ufw --force delete "$number" >/dev/null
  done
}

# --- Probe logging -----------------------------------------------------------
# UFW does not log INVALID packets, deliberately skips logging NetBIOS/SMB
# (137-139, 445), and rate-limits all block logging with ONE global bucket
# (3/min), so background noise can exhaust it before a scanner shows up. The
# EasyPi chain below logs every packet UFW is about to drop that is addressed to
# this host, limited per source address, with its own prefix. It only logs and
# returns; no verdict changes. Security Monitor reads these lines.
UFW_DIR="${EASYPI_UFW_DIR:-/etc/ufw}"
PROBE_LOG_MARK="EasyPi probe logging"

edit_probe_logging() {
  # $1 = install|remove. Prints "changed" when any file was rewritten.
  sudo python3 - "$1" "${UFW_DIR}" "${PROBE_LOG_MARK}" <<'PY'
import re
import sys
from pathlib import Path

mode, ufw_dir, mark = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
BEGIN, END = f"# BEGIN {mark}", f"# END {mark}"


def strip(lines):
    out, skipping = [], False
    for line in lines:
        if line.startswith(BEGIN):
            skipping = True
            continue
        if skipping:
            if line.startswith(END):
                skipping = False
            continue
        out.append(line)
    return out


def block(tag, body):
    return [f"{BEGIN} ({tag})", *body, f"{END} ({tag})"]


def family(prefix, limit_name):
    log_rule = (
        "-A easypi-probe-log -m addrtype --dst-type LOCAL "
        "-m hashlimit --hashlimit-upto 6/min --hashlimit-burst 12 "
        f"--hashlimit-mode srcip --hashlimit-name {limit_name} "
        '-j LOG --log-prefix "[EASYPI PROBE] "'
    )
    before = {
        "decl": block("chain", [":easypi-probe-log - [0:0]"]),
        "hook": block("invalid", [
            log_rule,
            f"-A {prefix}-before-input -m conntrack --ctstate INVALID -j easypi-probe-log",
        ]),
        "anchor": re.compile(rf"^-A {prefix}-before-input -m conntrack --ctstate INVALID -j "),
    }
    after = {
        "hook": block("denied", [f"-A {prefix}-after-input -j easypi-probe-log"]),
        "anchor": re.compile(rf"^(-A {prefix}-after-input |COMMIT$)"),
    }
    return before, after


def filter_section(lines):
    start = next((i for i, l in enumerate(lines) if l.strip() == "*filter"), None)
    if start is None:
        return None, None
    end = next((i for i in range(start + 1, len(lines)) if lines[i].strip() == "COMMIT"), None)
    return start, end


def install_before(lines, spec):
    start, end = filter_section(lines)
    if start is None or end is None:
        return None
    decl_at = start + 1
    while decl_at < end and lines[decl_at].startswith(":"):
        decl_at += 1
    hook_at = next((i for i in range(start, end) if spec["anchor"].match(lines[i])), None)
    if hook_at is None:
        return None
    return lines[:decl_at] + spec["decl"] + lines[decl_at:hook_at] + spec["hook"] + lines[hook_at:]


def install_after(lines, spec):
    start, end = filter_section(lines)
    if start is None or end is None:
        return None
    hook_at = next((i for i in range(start, end + 1) if spec["anchor"].match(lines[i])), None)
    if hook_at is None:
        return None
    return lines[:hook_at] + spec["hook"] + lines[hook_at:]


changed = False
for before_name, after_name, prefix, limit_name in (
    ("before.rules", "after.rules", "ufw", "easypi_probe"),
    ("before6.rules", "after6.rules", "ufw6", "easypi_probe6"),
):
    paths = (ufw_dir / before_name, ufw_dir / after_name)
    if not all(p.is_file() for p in paths):
        continue
    originals = [p.read_text(encoding="utf-8").splitlines() for p in paths]
    stripped = [strip(lines) for lines in originals]
    if mode == "install":
        before_spec, after_spec = family(prefix, limit_name)
        new_before = install_before(stripped[0], before_spec)
        new_after = install_after(stripped[1], after_spec)
        if new_before is None or new_after is None:
            # Customised files without the stock anchors: leave them untouched
            # (the after-hook must never reference a chain that was not declared).
            print(f"skip {before_name}/{after_name}: UFW anchors not found", file=sys.stderr)
            new_before, new_after = stripped
        results = (new_before, new_after)
    else:
        results = stripped
    for path, old, new in zip(paths, originals, results):
        if new != old:
            path.write_text("\n".join(new) + "\n", encoding="utf-8")
            changed = True
print("changed" if changed else "unchanged")
PY
}

install_probe_logging() {
  local backup_dir result
  backup_dir="$(sudo mktemp -d)"
  sudo cp -p "${UFW_DIR}"/before.rules "${UFW_DIR}"/after.rules \
    "${UFW_DIR}"/before6.rules "${UFW_DIR}"/after6.rules "${backup_dir}/" 2>/dev/null || true
  if ! result="$(edit_probe_logging install)"; then
    echo "Warning: probe logging was not configured" >&2
    sudo rm -rf "${backup_dir}"
    return 0
  fi
  if [[ "${result}" == "changed" ]] && ! sudo ufw reload >/dev/null; then
    # Never leave the host with a firewall that fails to load: restore the
    # previous files and reload them.
    echo "Warning: UFW rejected probe logging; restoring previous rules" >&2
    sudo sh -c 'cp -p "$1"/*.rules "$2"/' _ "${backup_dir}" "${UFW_DIR}"
    sudo ufw reload >/dev/null || true
  fi
  sudo rm -rf "${backup_dir}"
}

remove_probe_logging() {
  local result
  result="$(edit_probe_logging remove 2>/dev/null)" || return 0
  if [[ "${result}" == "changed" ]] && LC_ALL=C sudo ufw status 2>/dev/null | grep -q "Status: active"; then
    sudo ufw reload >/dev/null || true
  fi
}

if [[ "${1:-}" == "clear-runtime" ]]; then
  [[ "$#" -eq 1 ]] || {
    echo "Usage: $0 clear-runtime" >&2
    exit 1
  }
  remove_easypi_rules
  remove_probe_logging
  exit 0
fi

if ! command -v ufw >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    echo "ufw not installed. Installing..."
    sudo apt-get install -y ufw
  else
    echo "ufw not installed and apt-get not found." >&2
    exit 1
  fi
fi

get_ssh_port() {
  local port=""
  if command -v sshd >/dev/null 2>&1; then
    port="$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2; exit}')"
  fi
  if [[ -z "${port}" ]]; then
    port="$(awk '$1 == "Port" {print $2; exit}' /etc/ssh/sshd_config 2>/dev/null || true)"
  fi
  if [[ -z "${port}" ]]; then
    port="22"
  fi
  echo "${port}"
}

is_private_ipv4() {
  local ip="$1"
  if [[ "${ip}" == 10.* || "${ip}" == 192.168.* ]]; then
    return 0
  fi
  if [[ "${ip}" =~ ^172\.([1-2][0-9]|3[0-1])\. ]]; then
    return 0
  fi
  return 1
}

is_excluded_iface() {
  local iface="$1"
  case "${iface}" in
    lo|docker*|br-*|veth*|tailscale0|wg*|tun*|tap*|virbr*|lxc*)
      return 0
      ;;
  esac
  return 1
}

detect_dns_ifaces() {
  local ifaces=()

  if [[ -n "${EASYPI_DNS_IFACES:-}" ]]; then
    for iface in ${EASYPI_DNS_IFACES}; do
      ifaces+=("${iface}")
    done
    printf '%s\n' "${ifaces[@]}"
    return 0
  fi

  if ! command -v ip >/dev/null 2>&1; then
    return 0
  fi

  mapfile -t iface_lines < <(ip -o -4 addr show up scope global | awk '{print $2, $4}')
  for line in "${iface_lines[@]}"; do
    local iface="${line%% *}"
    local addr="${line##* }"
    local ip="${addr%%/*}"

    if is_private_ipv4 "${ip}" && ! is_excluded_iface "${iface}"; then
      ifaces+=("${iface}")
    fi
  done

  printf '%s\n' "${ifaces[@]}" | sort -u
}

allow_dns_rules() {
  local ifaces=("$@")
  if [[ "${#ifaces[@]}" -eq 0 ]]; then
    return 0
  fi
  for iface in "${ifaces[@]}"; do
    sudo ufw allow in on "${iface}" to any port 53 proto udp comment "EasyPi DNS ${iface}"
    sudo ufw allow in on "${iface}" to any port 53 proto tcp comment "EasyPi DNS ${iface}"
  done
}

if [[ "$#" -eq 0 ]]; then
  echo "Configuring default firewall rules..."
  sudo ufw default deny incoming
  sudo ufw default allow outgoing
  ssh_port="$(get_ssh_port)"
  sudo ufw allow "${ssh_port}/tcp" comment 'EasyPi SSH'
  sudo ufw allow 80/tcp comment 'EasyPi HTTP'
  sudo ufw allow 443/tcp comment 'EasyPi HTTPS'
  mapfile -t dns_ifaces < <(detect_dns_ifaces)
  allow_dns_rules "${dns_ifaces[@]}"
  if ! sudo ufw status | grep -q "Status: active"; then
    sudo ufw --force enable
  fi
  sudo ufw reload
  install_probe_logging
  sudo ufw status verbose
  exit 0
fi

action="$1"
case "$action" in
  add)
    [[ "$#" -eq 2 || "$#" -eq 3 ]] || {
      echo "Usage: $0 add <port/protocol> [allow|deny|limit|reject]" >&2
      exit 1
    }
    port_protocol="$2"
    if [[ ! "$port_protocol" =~ ^([0-9]{1,5})/(tcp|udp)$ ]] \
        || (( 10#${BASH_REMATCH[1]} < 1 || 10#${BASH_REMATCH[1]} > 65535 )); then
      echo "Port must be 1..65535 followed by /tcp or /udp" >&2
      exit 1
    fi
    rule_action="${3:-allow}"
    [[ "$rule_action" =~ ^(allow|deny|limit|reject)$ ]] || {
      echo "Invalid firewall action" >&2
      exit 1
    }
    sudo ufw "$rule_action" "$port_protocol" comment 'EasyPi managed rule'
    ;;
  delete)
    [[ "$#" -eq 2 ]] || {
      echo "Usage: $0 delete <port/protocol>" >&2
      exit 1
    }
    port_protocol="$2"
    if [[ ! "$port_protocol" =~ ^([0-9]{1,5})/(tcp|udp)$ ]] \
        || (( 10#${BASH_REMATCH[1]} < 1 || 10#${BASH_REMATCH[1]} > 65535 )); then
      echo "Port must be 1..65535 followed by /tcp or /udp" >&2
      exit 1
    fi
    sudo ufw --force delete allow "$port_protocol"
    ;;
  *)
    echo "Usage: $0 [add|delete] <port/protocol> [allow|deny] | clear-runtime" >&2
    exit 1
    ;;
esac

sudo ufw status verbose
