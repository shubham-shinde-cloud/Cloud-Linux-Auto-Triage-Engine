#!/usr/bin/env bash
# ==============================================================================
# Script      : auto-triage.sh
# Description : Intelligent Linux & Cloud Incident Auto-Triage & RCA Engine
# Author      : Shubham Shinde (shubham-shinde-cloud)
# License     : MIT
# ==============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DEFAULT_CONFIG="${PROJECT_ROOT}/config/triage.conf"
EXAMPLE_CONFIG="${PROJECT_ROOT}/config/triage.conf.example"

# Defaults (overridden by config / CLI)
DISK_WARN_PCT=80
DISK_CRIT_PCT=90
MEM_WARN_PCT=80
MEM_CRIT_PCT=92
LOAD_WARN_MULTIPLIER=2
GATEWAY_FALLBACK="8.8.8.8"
DNS_TEST_DOMAIN="google.com"
CRITICAL_SERVICES="sshd NetworkManager firewalld chronyd"
CRITICAL_PORTS="127.0.0.1:22"
CHECK_AWS_EC2_IMDS=false
DRY_RUN=true
REPORT_DIR="${PROJECT_ROOT}/reports"
LOG_FILE="${PROJECT_ROOT}/logs/auto-triage.log"

CONFIG_FILE=""
OUTPUT_DIR=""
SIMULATE_MODE=""
QUIET=false

# Signal states used by the correlation engine
SIG_NIC_OK=true
SIG_ROUTE_OK=true
SIG_ICMP_OK=true
SIG_DNS_OK=true
SIG_DISK_CRIT=false
SIG_DISK_WARN=false
SIG_MEM_CRIT=false
SIG_LOAD_HIGH=false
SIG_SVC_FAIL=false
SIG_PORT_FAIL=false

DISK_MAX_PCT=0
MEM_USED_PCT=0
FAILED_SERVICES_LIST=()
SIGNALS=()       # layer|signal|observation|status
ROOT_CAUSES=()   # code|severity|confidence|title|analysis
REMEDIATIONS=()  # safe_command|note

if [[ -t 1 ]]; then
    C_RED='\033[0;31m'
    C_YEL='\033[1;33m'
    C_GRN='\033[0;32m'
    C_CYN='\033[0;36m'
    C_BLD='\033[1m'
    C_NC='\033[0m'
else
    C_RED='' C_YEL='' C_GRN='' C_CYN='' C_BLD='' C_NC=''
fi

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Cloud-Linux-Auto-Triage-Engine — Automated Symptom Collection,
Root-Cause Correlation, Safe Remediation & JSON/HTML RCA Reporting.

Options:
  -c, --config FILE             Load custom configuration file
  -o, --output-dir DIR          Directory for JSON & HTML RCA reports
  -s, --simulate [MODE]         Simulate scenario: 'incident' (default) or 'healthy'
      --auto-fix                Execute safe remediations (default: DRY_RUN=true)
  -q, --quiet                   Suppress terminal stdout
  -h, --help                    Display help and exit

Exit Codes:
  0  Healthy (P4 / NONE)
  1  Degraded / Warning (P3)
  2  Incident Detected (P1 / P2)
  3  CLI or Configuration Error
EOF
}

log_msg() {
    local lvl="$1"
    local msg="$2"
    local log_dir
    log_dir="$(dirname "$LOG_FILE")"
    if mkdir -p "$log_dir" 2>/dev/null && [[ -w "$log_dir" ]]; then
        printf '[%s] [%s] %s\n' "$(date -u '+%Y-%m-%d %H:%M:%S UTC')" "$lvl" "$msg" >> "$LOG_FILE" 2>/dev/null || true
    fi
}

json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/ }"
    s="${s//$'\r'/}"
    printf '%s' "$s"
}

html_escape() {
    local s="$1"
    s="${s//&/\&amp;}"
    s="${s//</\&lt;}"
    s="${s//>/\&gt;}"
    s="${s//\"/\&quot;}"
    printf '%s' "$s"
}

add_signal() {
    local layer="$1"
    local name="$2"
    local detail="$3"
    local status="$4"
    local safe_detail="${detail//|//}"
    SIGNALS+=("${layer}|${name}|${safe_detail}|${status}")
    log_msg "$status" "[${layer}] ${name}: ${safe_detail}"

    if [[ "$QUIET" == "false" ]]; then
        local clr="$C_NC"
        case "$status" in
            OK)   clr="$C_GRN" ;;
            WARN) clr="$C_YEL" ;;
            CRIT) clr="$C_RED" ;;
            INFO) clr="$C_CYN" ;;
        esac
        printf "  %-10s %-24s %-46s ${clr}[%-4s]${C_NC}\n" \
            "[$layer]" "$name" "$safe_detail" "$status"
    fi
}

add_root_cause() {
    ROOT_CAUSES+=("${1}|${2}|${3}|${4}|${5}")
}

add_remediation() {
    REMEDIATIONS+=("${1}@@@${2}")
}

# ------------------------------------------------------------------------------
# Layer 1: Compute & Storage Signal Collection
# ------------------------------------------------------------------------------
collect_compute_storage() {
    if [[ "$SIMULATE_MODE" == "healthy" ]]; then
        MEM_USED_PCT=46
        DISK_MAX_PCT=52
        add_signal "COMPUTE" "CPU Load (1m)" "0.42 across 4 cores [SIMULATED]" "OK"
        add_signal "COMPUTE" "Memory Usage" "46% used (3.7GiB / 8.0GiB) [SIMULATED]" "OK"
        add_signal "STORAGE" "Disk /" "52% used (15.6G / 30G) [SIMULATED]" "OK"
        return
    elif [[ "$SIMULATE_MODE" == "incident" ]]; then
        MEM_USED_PCT=68
        DISK_MAX_PCT=93
        SIG_DISK_CRIT=true
        add_signal "COMPUTE" "CPU Load (1m)" "1.35 across 4 cores [SIMULATED]" "OK"
        add_signal "COMPUTE" "Memory Usage" "68% used (5.4GiB / 8.0GiB) [SIMULATED]" "OK"
        add_signal "STORAGE" "Disk /var/log" "93% used (9.3G / 10G) [SIMULATED]" "CRIT"
        return
    fi

    # Load vs CPU count
    local cores=1
    if command -v nproc >/dev/null 2>&1; then
        cores=$(nproc 2>/dev/null || echo 1)
    fi
    if [[ -r /proc/loadavg ]]; then
        local load1
        load1=$(awk '{print $1}' /proc/loadavg)
        local is_high
        is_high=$(awk -v l="$load1" -v c="$cores" -v m="$LOAD_WARN_MULTIPLIER" 'BEGIN{print (l >= c*m) ? 1 : 0}')
        if [[ "$is_high" -eq 1 ]]; then
            SIG_LOAD_HIGH=true
            add_signal "COMPUTE" "CPU Load (1m)" "${load1} on ${cores} core(s) (High)" "WARN"
        else
            add_signal "COMPUTE" "CPU Load (1m)" "${load1} on ${cores} core(s)" "OK"
        fi
    else
        add_signal "COMPUTE" "CPU Load (1m)" "/proc/loadavg unavailable" "INFO"
    fi

    # Memory
    if command -v free >/dev/null 2>&1; then
        MEM_USED_PCT=$(free -m 2>/dev/null | awk '/^Mem:/ {print ($2>0 ? int($3*100/$2) : 0)}')
        if [[ "$MEM_USED_PCT" =~ ^[0-9]+$ ]]; then
            if [[ "$MEM_USED_PCT" -ge "$MEM_CRIT_PCT" ]]; then
                SIG_MEM_CRIT=true
                add_signal "COMPUTE" "Memory Usage" "${MEM_USED_PCT}% used (Critical >= ${MEM_CRIT_PCT}%)" "CRIT"
            elif [[ "$MEM_USED_PCT" -ge "$MEM_WARN_PCT" ]]; then
                add_signal "COMPUTE" "Memory Usage" "${MEM_USED_PCT}% used (Warn >= ${MEM_WARN_PCT}%)" "WARN"
            else
                add_signal "COMPUTE" "Memory Usage" "${MEM_USED_PCT}% used" "OK"
            fi
        fi
    else
        add_signal "COMPUTE" "Memory Usage" "'free' command unavailable" "INFO"
    fi

    # Disk
    if command -v df >/dev/null 2>&1; then
        local max_d=0
        while IFS= read -r line; do
            local pct mnt
            pct=$(echo "$line" | awk '{gsub(/%/,"",$5); print $5}')
            mnt=$(echo "$line" | awk '{print $6}')
            if [[ "$pct" =~ ^[0-9]+$ ]]; then
                [[ "$pct" -gt "$max_d" ]] && max_d="$pct"
                if [[ "$pct" -ge "$DISK_CRIT_PCT" ]]; then
                    SIG_DISK_CRIT=true
                    add_signal "STORAGE" "Disk ${mnt}" "${pct}% used (Critical >= ${DISK_CRIT_PCT}%)" "CRIT"
                elif [[ "$pct" -ge "$DISK_WARN_PCT" ]]; then
                    SIG_DISK_WARN=true
                    add_signal "STORAGE" "Disk ${mnt}" "${pct}% used (Warn >= ${DISK_WARN_PCT}%)" "WARN"
                else
                    add_signal "STORAGE" "Disk ${mnt}" "${pct}% used" "OK"
                fi
            fi
        done < <(df -P -x tmpfs -x devtmpfs 2>/dev/null | awk 'NR>1')
        DISK_MAX_PCT="$max_d"
    else
        add_signal "STORAGE" "Disk Usage" "'df' command unavailable" "INFO"
    fi
}

# ------------------------------------------------------------------------------
# Layer 2 & 3: Network, Routing & DNS Isolation
# ------------------------------------------------------------------------------
collect_network_dns() {
    if [[ "$SIMULATE_MODE" == "healthy" ]]; then
        add_signal "NETWORK" "NIC ens192" "UP (10.0.1.15/24) [SIMULATED]" "OK"
        add_signal "NETWORK" "Default Gateway" "via 10.0.1.1 dev ens192 [SIMULATED]" "OK"
        add_signal "NETWORK" "ICMP Upstream" "${GATEWAY_FALLBACK} reachable (11.4ms) [SIMULATED]" "OK"
        add_signal "DNS" "Resolve ${DNS_TEST_DOMAIN}" "142.250.183.46 [SIMULATED]" "OK"
        return
    elif [[ "$SIMULATE_MODE" == "incident" ]]; then
        SIG_DNS_OK=false
        add_signal "NETWORK" "NIC ens192" "UP (10.0.1.15/24) [SIMULATED]" "OK"
        add_signal "NETWORK" "Default Gateway" "via 10.0.1.1 dev ens192 [SIMULATED]" "OK"
        add_signal "NETWORK" "ICMP Upstream" "${GATEWAY_FALLBACK} reachable (12.1ms) [SIMULATED]" "OK"
        add_signal "DNS" "Resolve ${DNS_TEST_DOMAIN}" "Timed out / NXDOMAIN [SIMULATED]" "CRIT"
        return
    fi

    if command -v ip >/dev/null 2>&1; then
        local up_count
        up_count=$(ip -br addr 2>/dev/null | awk '$1 != "lo" && $2 == "UP"' | wc -l)
        if [[ "$up_count" -gt 0 ]]; then
            add_signal "NETWORK" "Active Interfaces" "${up_count} non-loopback NIC(s) UP" "OK"
        else
            SIG_NIC_OK=false
            add_signal "NETWORK" "Active Interfaces" "No non-loopback NIC in UP state" "CRIT"
        fi

        local gw
        gw=$(ip route show default 2>/dev/null | head -n1)
        if [[ -n "$gw" ]]; then
            add_signal "NETWORK" "Default Route" "$gw" "OK"
        else
            SIG_ROUTE_OK=false
            add_signal "NETWORK" "Default Route" "Missing default gateway route" "CRIT"
        fi
    else
        add_signal "NETWORK" "Interface/Route" "'ip' command unavailable" "INFO"
    fi

    if command -v ping >/dev/null 2>&1; then
        if ping -c 2 -W 2 "$GATEWAY_FALLBACK" >/dev/null 2>&1; then
            add_signal "NETWORK" "ICMP Upstream" "${GATEWAY_FALLBACK} reachable" "OK"
        else
            SIG_ICMP_OK=false
            add_signal "NETWORK" "ICMP Upstream" "${GATEWAY_FALLBACK} unreachable" "CRIT"
        fi
    fi

    local resolved=""
    if command -v dig >/dev/null 2>&1; then
        resolved=$(dig +short +time=2 +tries=1 "$DNS_TEST_DOMAIN" 2>/dev/null | head -n1)
    elif command -v nslookup >/dev/null 2>&1; then
        resolved=$(nslookup "$DNS_TEST_DOMAIN" 2>/dev/null | awk '/^Address: / {print $2}' | tail -n1)
    elif command -v getent >/dev/null 2>&1; then
        resolved=$(getent hosts "$DNS_TEST_DOMAIN" 2>/dev/null | awk '{print $1}' | head -n1)
    fi

    if [[ -n "$resolved" ]]; then
        add_signal "DNS" "Resolve ${DNS_TEST_DOMAIN}" "Resolved -> ${resolved}" "OK"
    else
        SIG_DNS_OK=false
        add_signal "DNS" "Resolve ${DNS_TEST_DOMAIN}" "Resolution failed" "CRIT"
    fi
}

# ------------------------------------------------------------------------------
# Layer 4: Systemd Services, Ports & Firewalld
# ------------------------------------------------------------------------------
collect_services_ports() {
    if [[ "$SIMULATE_MODE" == "healthy" ]]; then
        add_signal "SERVICE" "Critical Daemons" "sshd, NetworkManager, firewalld, chronyd active [SIMULATED]" "OK"
        add_signal "PORTS" "TCP 127.0.0.1:22" "Port reachable [SIMULATED]" "OK"
        add_signal "FIREWALL" "firewalld" "running (zone: public) [SIMULATED]" "OK"
        return
    elif [[ "$SIMULATE_MODE" == "incident" ]]; then
        SIG_SVC_FAIL=true
        FAILED_SERVICES_LIST+=("chronyd")
        add_signal "SERVICE" "sshd / NetworkManager" "active (running) [SIMULATED]" "OK"
        add_signal "SERVICE" "chronyd" "inactive (dead) [SIMULATED]" "CRIT"
        add_signal "PORTS" "TCP 127.0.0.1:22" "Port reachable [SIMULATED]" "OK"
        add_signal "FIREWALL" "firewalld" "running (zone: public) [SIMULATED]" "OK"
        return
    fi

    if command -v systemctl >/dev/null 2>&1; then
        for svc in $CRITICAL_SERVICES; do
            local st
            st=$(systemctl is-active "$svc" 2>/dev/null || true)
            if [[ "$st" == "active" ]]; then
                add_signal "SERVICE" "$svc" "active (running)" "OK"
            else
                SIG_SVC_FAIL=true
                FAILED_SERVICES_LIST+=("$svc")
                add_signal "SERVICE" "$svc" "state: ${st:-not-found}" "CRIT"
            fi
        done
    else
        add_signal "SERVICE" "systemd" "'systemctl' unavailable" "INFO"
    fi

    for target in $CRITICAL_PORTS; do
        local host="${target%%:*}"
        local port="${target##*:}"
        if command -v nc >/dev/null 2>&1; then
            if nc -z -w 2 "$host" "$port" >/dev/null 2>&1; then
                add_signal "PORTS" "TCP ${target}" "Reachable" "OK"
            else
                SIG_PORT_FAIL=true
                add_signal "PORTS" "TCP ${target}" "Connection refused / timeout" "CRIT"
            fi
        else
            add_signal "PORTS" "TCP ${target}" "'nc' unavailable; skipped" "INFO"
        fi
    done

    if command -v firewall-cmd >/dev/null 2>&1; then
        local fw
        fw=$(firewall-cmd --state 2>/dev/null || echo "not running")
        if [[ "$fw" == "running" ]]; then
            add_signal "FIREWALL" "firewalld" "running" "OK"
        else
            add_signal "FIREWALL" "firewalld" "NOT running (${fw})" "WARN"
        fi
    fi
}

# ------------------------------------------------------------------------------
# Layer 5: Cloud Environment Context (Optional IMDSv2)
# ------------------------------------------------------------------------------
collect_cloud_context() {
    if [[ -n "$SIMULATE_MODE" ]]; then
        add_signal "CLOUD" "AWS EC2 IMDSv2" "Skipped (Local CentOS Simulation)" "INFO"
        return
    fi
    if [[ "$CHECK_AWS_EC2_IMDS" != "true" ]]; then
        add_signal "CLOUD" "AWS EC2 IMDSv2" "Disabled by config (CHECK_AWS_EC2_IMDS=false)" "INFO"
        return
    fi
    if command -v curl >/dev/null 2>&1; then
        local token
        token=$(curl -sS -m 1 -X PUT "http://169.254.169.254/latest/api/token" \
            -H "X-aws-ec2-metadata-token-ttl-seconds: 60" 2>/dev/null || true)
        if [[ -n "$token" ]]; then
            local iid az
            iid=$(curl -sS -m 1 -H "X-aws-ec2-metadata-token: $token" http://169.254.169.254/latest/meta-data/instance-id 2>/dev/null || echo "unknown")
            az=$(curl -sS -m 1 -H "X-aws-ec2-metadata-token: $token" http://169.254.169.254/latest/meta-data/placement/availability-zone 2>/dev/null || echo "unknown")
            add_signal "CLOUD" "AWS EC2 Instance" "${iid} (${az})" "OK"
        else
            add_signal "CLOUD" "AWS EC2 IMDSv2" "Metadata unreachable (not on EC2 or IMDS disabled)" "INFO"
        fi
    fi
}

# ------------------------------------------------------------------------------
# Root-Cause Correlation Engine
# ------------------------------------------------------------------------------
OVERALL_SEVERITY="NONE"
OVERALL_CONFIDENCE=100
EXIT_CODE=0

correlate_root_causes() {
    # Rule 1: Network L2/L3 Isolation
    if [[ "$SIG_NIC_OK" == "false" || "$SIG_ROUTE_OK" == "false" ]]; then
        OVERALL_SEVERITY="P1"
        OVERALL_CONFIDENCE=98
        EXIT_CODE=2
        add_root_cause "NET_L2_L3_ISOLATION" "P1" "98%" \
            "Host Network Interface or Default Route Missing" \
            "NIC link is down or default gateway route is absent, blocking all outbound and inbound L3 traffic."
        add_remediation "ip -br link && nmcli device status" "Inspect physical/virtual NIC link and NetworkManager state"
        add_remediation "ip route show && sudo nmcli connection up ens192" "Verify default route and bring primary connection UP"
    # Rule 2: DNS vs IP Connectivity Isolation
    elif [[ "$SIG_ICMP_OK" == "true" && "$SIG_DNS_OK" == "false" ]]; then
        OVERALL_SEVERITY="P2"
        OVERALL_CONFIDENCE=95
        EXIT_CODE=2
        add_root_cause "NET_DNS_RESOLUTION_FAILURE" "P2" "95%" \
            "DNS Resolution Failure (IP Routing Healthy)" \
            "External ICMP ping succeeded while DNS lookup failed. Confirms L3 routing works and isolates the fault to /etc/resolv.conf, systemd-resolved, or UDP/TCP port 53."
        add_remediation "cat /etc/resolv.conf && dig @8.8.8.8 google.com +short" "Compare configured resolver against public DNS"
        add_remediation "sudo systemctl restart systemd-resolved NetworkManager" "Restart resolver stack after verifying nameserver config"
    elif [[ "$SIG_ICMP_OK" == "false" ]]; then
        OVERALL_SEVERITY="P1"
        OVERALL_CONFIDENCE=90
        EXIT_CODE=2
        add_root_cause "NET_UPSTREAM_UNREACHABLE" "P1" "90%" \
            "Upstream Connectivity Failure" \
            "Interface is UP but ICMP reachability to upstream target failed. Check NACL/Security Group egress, ISP/gateway, or firewall rules."
        add_remediation "traceroute -n ${GATEWAY_FALLBACK}" "Identify exact hop where packets drop"
    fi

    # Rule 3: Disk Exhaustion
    if [[ "$SIG_DISK_CRIT" == "true" ]]; then
        [[ "$OVERALL_SEVERITY" != "P1" ]] && OVERALL_SEVERITY="P1"
        EXIT_CODE=2
        add_root_cause "SYS_DISK_EXHAUSTION" "P1" "96%" \
            "Critical Filesystem Capacity (>= ${DISK_CRIT_PCT}%)" \
            "Disk usage reached ${DISK_MAX_PCT}%. High risk of database corruption, failed log writes, and service crashes."
        add_remediation "sudo du -sh /var/log/* | sort -hr | head -n 10" "Identify largest directories consuming space"
        add_remediation "sudo journalctl --vacuum-size=200M && sudo find /tmp -type f -mtime +7 -delete" "Safely reclaim old systemd journal and stale /tmp files"
    elif [[ "$SIG_DISK_WARN" == "true" && "$EXIT_CODE" -eq 0 ]]; then
        OVERALL_SEVERITY="P3"
        EXIT_CODE=1
        add_root_cause "SYS_DISK_WARNING" "P3" "88%" \
            "Elevated Disk Utilization (>= ${DISK_WARN_PCT}%)" \
            "Filesystem usage reached ${DISK_MAX_PCT}%; schedule log rotation cleanup before reaching critical threshold."
        add_remediation "sudo logrotate -f /etc/logrotate.conf" "Force log rotation check"
    fi

    # Rule 4: Service Failure
    if [[ "$SIG_SVC_FAIL" == "true" ]]; then
        [[ "$OVERALL_SEVERITY" == "NONE" || "$OVERALL_SEVERITY" == "P3" ]] && OVERALL_SEVERITY="P2"
        EXIT_CODE=2
        local svcs_joined="${FAILED_SERVICES_LIST[*]}"
        add_root_cause "SYS_SERVICE_DEGRADED" "P2" "92%" \
            "Critical Systemd Service Inactive (${svcs_joined})" \
            "One or more monitored daemons are not active. Inspect unit logs before restarting."
        for s in "${FAILED_SERVICES_LIST[@]}"; do
            add_remediation "sudo journalctl -u ${s} -n 30 --no-pager && sudo systemctl restart ${s}" "Inspect recent logs and restart ${s}"
        done
    fi

    # Rule 5: Memory Pressure
    if [[ "$SIG_MEM_CRIT" == "true" ]]; then
        [[ "$OVERALL_SEVERITY" == "NONE" || "$OVERALL_SEVERITY" == "P3" ]] && OVERALL_SEVERITY="P2"
        EXIT_CODE=2
        add_root_cause "SYS_MEMORY_PRESSURE" "P2" "90%" \
            "Critical Memory Pressure (${MEM_USED_PCT}%)" \
            "Available RAM is dangerously low; Linux OOM killer may terminate running services."
        add_remediation "ps aux --sort=-%mem | head -n 10" "Identify top memory-consuming processes"
    fi

    # Rule 6: Load Spike
    if [[ "$SIG_LOAD_HIGH" == "true" && "$EXIT_CODE" -eq 0 ]]; then
        OVERALL_SEVERITY="P3"
        EXIT_CODE=1
        add_root_cause "SYS_CPU_LOAD_ELEVATED" "P3" "85%" \
            "Elevated CPU Load Average" \
            "1-minute load average exceeds ${LOAD_WARN_MULTIPLIER}x core count."
        add_remediation "ps aux --sort=-%cpu | head -n 10" "Identify top CPU-consuming processes"
    fi

    # Rule 7: Port Failure
    if [[ "$SIG_PORT_FAIL" == "true" ]]; then
        [[ "$OVERALL_SEVERITY" == "NONE" || "$OVERALL_SEVERITY" == "P3" ]] && OVERALL_SEVERITY="P2"
        EXIT_CODE=2
        add_root_cause "NET_PORT_UNREACHABLE" "P2" "91%" \
            "Required TCP Port Unreachable" \
            "Target TCP socket refused connection or timed out. Check listening daemon and firewalld rules."
        add_remediation "ss -tlnp && sudo firewall-cmd --list-all" "Verify bound socket and firewalld port rules"
    fi

    if [[ "${#ROOT_CAUSES[@]}" -eq 0 ]]; then
        OVERALL_SEVERITY="NONE"
        OVERALL_CONFIDENCE=100
        EXIT_CODE=0
    fi
}

# ------------------------------------------------------------------------------
# Safe Remediation Execution (DRY_RUN by default)
# ------------------------------------------------------------------------------
apply_remediation() {
    [[ "${#REMEDIATIONS[@]}" -eq 0 ]] && return 0

    if [[ "$QUIET" == "false" ]]; then
        echo ""
        echo -e "${C_BLD}--- REMEDIATION PLAN (DRY_RUN=${DRY_RUN}) ---${C_NC}"
    fi

    local item cmd note
    for item in "${REMEDIATIONS[@]}"; do
        cmd="${item%%@@@*}"
        note="${item#*@@@}"
        if [[ "$DRY_RUN" == "true" ]]; then
            log_msg "DRY_RUN" "Recommended: ${cmd} (${note})"
            [[ "$QUIET" == "false" ]] && echo -e "  ${C_CYN}[DRY-RUN]${C_NC} ${cmd}  # ${note}"
        else
            log_msg "REMEDIATE" "Manual approval required for destructive commands; logged: ${cmd}"
            [[ "$QUIET" == "false" ]] && echo -e "  ${C_YEL}[READY]${C_NC}   ${cmd}  # ${note}"
        fi
    done
}

# ------------------------------------------------------------------------------
# JSON & HTML RCA Report Writers
# ------------------------------------------------------------------------------
write_json_report() {
    local json_path="$1"
    local now_iso
    now_iso="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    local mode_label="${SIMULATE_MODE:-live}"

    {
        echo "{"
        printf '  "engine": "Cloud-Linux-Auto-Triage-Engine",\n'
        printf '  "timestamp_utc": "%s",\n' "$now_iso"
        printf '  "mode": "%s",\n' "$(json_escape "$mode_label")"
        printf '  "severity": "%s",\n' "$OVERALL_SEVERITY"
        printf '  "confidence_pct": %s,\n' "$OVERALL_CONFIDENCE"
        printf '  "dry_run": %s,\n' "$DRY_RUN"
        printf '  "exit_code": %s,\n' "$EXIT_CODE"

        echo '  "root_causes": ['
        local i=0 total_rc="${#ROOT_CAUSES[@]}"
        for rc in "${ROOT_CAUSES[@]}"; do
            IFS='|' read -r code sev conf title desc <<< "$rc"
            i=$((i + 1))
            local comma=","
            [[ "$i" -eq "$total_rc" ]] && comma=""
            printf '    {"code": "%s", "severity": "%s", "confidence": "%s", "title": "%s", "analysis": "%s"}%s\n' \
                "$(json_escape "$code")" "$(json_escape "$sev")" "$(json_escape "$conf")" \
                "$(json_escape "$title")" "$(json_escape "$desc")" "$comma"
        done
        echo '  ],'

        echo '  "signals": ['
        i=0
        local total_sig="${#SIGNALS[@]}"
        for sig in "${SIGNALS[@]}"; do
            IFS='|' read -r layer name det st <<< "$sig"
            i=$((i + 1))
            local comma=","
            [[ "$i" -eq "$total_sig" ]] && comma=""
            printf '    {"layer": "%s", "signal": "%s", "observation": "%s", "status": "%s"}%s\n' \
                "$(json_escape "$layer")" "$(json_escape "$name")" "$(json_escape "$det")" "$(json_escape "$st")" "$comma"
        done
        echo '  ],'

        echo '  "remediation_plan": ['
        i=0
        local total_rem="${#REMEDIATIONS[@]}"
        for rem in "${REMEDIATIONS[@]}"; do
            cmd="${rem%%@@@*}"
            note="${rem#*@@@}"
            i=$((i + 1))
            local comma=","
            [[ "$i" -eq "$total_rem" ]] && comma=""
            printf '    {"command": "%s", "purpose": "%s"}%s\n' \
                "$(json_escape "$cmd")" "$(json_escape "$note")" "$comma"
        done
        echo '  ]'
        echo "}"
    } > "$json_path"
}

write_html_report() {
    local html_path="$1"
    local now_str
    now_str="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    local mode_label="${SIMULATE_MODE:-live}"
    local sev_color="#10b981"
    local sev_text="HEALTHY (NO INCIDENT)"

    case "$OVERALL_SEVERITY" in
        P1) sev_color="#ef4444"; sev_text="P1 — CRITICAL INCIDENT" ;;
        P2) sev_color="#f97316"; sev_text="P2 — HIGH INCIDENT" ;;
        P3) sev_color="#f59e0b"; sev_text="P3 — WARNING" ;;
    esac

    {
        cat <<EOF
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Cloud-Linux Auto-Triage &amp; RCA Report</title>
<style>
  :root { --bg: #070b14; --panel: #0f172a; --border: #1e293b; --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 26px; line-height: 1.5; }
  .wrap { max-width: 1100px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 14px; background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 20px 24px; margin-bottom: 18px; }
  h1 { font-size: 1.35rem; color: var(--accent); letter-spacing: 0.02em; }
  .sub { font-size: 0.85rem; color: var(--muted); margin-top: 4px; }
  .sev-pill { padding: 8px 16px; border-radius: 999px; font-weight: 700; font-size: 0.85rem; background: ${sev_color}22; color: ${sev_color}; border: 1px solid ${sev_color}; }
  .section-title { font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); margin: 18px 0 10px; }
  .rc-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 14px; }
  .rc-card { background: var(--panel); border: 1px solid var(--border); border-left: 4px solid ${sev_color}; border-radius: 10px; padding: 16px; }
  .rc-code { font-family: monospace; font-size: 0.78rem; color: var(--accent); }
  .rc-title { font-size: 1.02rem; font-weight: 700; margin: 4px 0 6px; color: #f8fafc; }
  .rc-desc { font-size: 0.88rem; color: #cbd5e1; }
  .rem-box { background: #020617; border: 1px solid var(--border); border-radius: 10px; padding: 14px 18px; font-family: monospace; font-size: 0.85rem; }
  .rem-line { padding: 4px 0; color: #7dd3fc; }
  .rem-note { color: #64748b; }
  .table-box { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }
  table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
  th, td { padding: 10px 14px; text-align: left; border-bottom: 1px solid var(--border); }
  th { background: #020617; color: var(--muted); font-size: 0.75rem; text-transform: uppercase; }
  tr:last-child td { border-bottom: none; }
  .pill { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 0.74rem; font-weight: 700; }
  .pill-OK   { background: #10b98122; color: #34d399; border: 1px solid #10b98155; }
  .pill-WARN { background: #f59e0b22; color: #fbbf24; border: 1px solid #f59e0b55; }
  .pill-CRIT { background: #ef444422; color: #f87171; border: 1px solid #ef444455; }
  .pill-INFO { background: #38bdf822; color: #38bdf8; border: 1px solid #38bdf855; }
  footer { margin-top: 18px; text-align: center; font-size: 0.78rem; color: var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Cloud-Linux Auto-Triage &amp; Root Cause Report</h1>
      <div class="sub">Mode: $(html_escape "$mode_label") &bull; Dry-Run: ${DRY_RUN} &bull; Generated: $(html_escape "$now_str")</div>
    </div>
    <div class="sev-pill">${sev_text}</div>
  </header>

  <div class="section-title">Correlated Root Causes (${#ROOT_CAUSES[@]})</div>
  <div class="rc-grid">
EOF
        if [[ "${#ROOT_CAUSES[@]}" -eq 0 ]]; then
            echo '    <div class="rc-card"><div class="rc-code">ALL_SYSTEMS_NOMINAL</div><div class="rc-title">No Root Cause Detected</div><div class="rc-desc">All compute, storage, network, DNS, and service signals passed baseline checks.</div></div>'
        else
            local rc code sev conf title desc
            for rc in "${ROOT_CAUSES[@]}"; do
                IFS='|' read -r code sev conf title desc <<< "$rc"
                printf '    <div class="rc-card"><div class="rc-code">%s &bull; %s &bull; Confidence: %s</div><div class="rc-title">%s</div><div class="rc-desc">%s</div></div>\n' \
                    "$(html_escape "$code")" "$(html_escape "$sev")" "$(html_escape "$conf")" \
                    "$(html_escape "$title")" "$(html_escape "$desc")"
            done
        fi

        echo '  </div>'

        if [[ "${#REMEDIATIONS[@]}" -gt 0 ]]; then
            echo '  <div class="section-title">Recommended Safe Remediation Steps (DRY_RUN Preview)</div>'
            echo '  <div class="rem-box">'
            local rem cmd note
            for rem in "${REMEDIATIONS[@]}"; do
                cmd="${rem%%@@@*}"
                note="${rem#*@@@}"
                printf '    <div class="rem-line">$ %s <span class="rem-note"># %s</span></div>\n' \
                    "$(html_escape "$cmd")" "$(html_escape "$note")"
            done
            echo '  </div>'
        fi

        cat <<EOF
  <div class="section-title">Diagnostic Signal Matrix (${#SIGNALS[@]} signals)</div>
  <div class="table-box">
    <table>
      <thead><tr><th>Layer</th><th>Signal</th><th>Observation</th><th>Status</th></tr></thead>
      <tbody>
EOF
        local sig layer name det st
        for sig in "${SIGNALS[@]}"; do
            IFS='|' read -r layer name det st <<< "$sig"
            printf '        <tr><td>%s</td><td><strong>%s</strong></td><td><code>%s</code></td><td><span class="pill pill-%s">%s</span></td></tr>\n' \
                "$(html_escape "$layer")" "$(html_escape "$name")" "$(html_escape "$det")" "$(html_escape "$st")" "$(html_escape "$st")"
        done

        cat <<EOF
      </tbody>
    </table>
  </div>
  <footer>Cloud-Linux-Auto-Triage-Engine &bull; Automated SRE &amp; Cloud Support Diagnostics</footer>
</div>
</body>
</html>
EOF
    } > "$html_path"
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -c|--config)
                [[ -z "${2:-}" ]] && { echo "Error: --config requires a file path" >&2; exit 3; }
                CONFIG_FILE="$2"; shift 2 ;;
            -o|--output-dir)
                [[ -z "${2:-}" ]] && { echo "Error: --output-dir requires a directory" >&2; exit 3; }
                OUTPUT_DIR="$2"; shift 2 ;;
            -s|--simulate)
                if [[ -n "${2:-}" && "${2:0:1}" != "-" ]]; then
                    if [[ "$2" != "healthy" && "$2" != "incident" ]]; then
                        echo "Error: --simulate accepts 'healthy' or 'incident'" >&2
                        exit 3
                    fi
                    SIMULATE_MODE="$2"; shift 2
                else
                    SIMULATE_MODE="incident"; shift
                fi ;;
            --auto-fix)
                DRY_RUN=false; shift ;;
            -q|--quiet)
                QUIET=true; shift ;;
            -h|--help)
                usage; exit 0 ;;
            *)
                echo "Error: Unknown option '$1'. Use --help." >&2; exit 3 ;;
        esac
    done
}

main() {
    parse_args "$@"

    if [[ -n "$CONFIG_FILE" ]]; then
        [[ ! -f "$CONFIG_FILE" ]] && { echo "Error: Config not found: $CONFIG_FILE" >&2; exit 3; }
        # shellcheck disable=SC1090
        source "$CONFIG_FILE"
    elif [[ -f "$DEFAULT_CONFIG" ]]; then
        # shellcheck disable=SC1090
        source "$DEFAULT_CONFIG"
    elif [[ -f "$EXAMPLE_CONFIG" ]]; then
        # shellcheck disable=SC1090
        source "$EXAMPLE_CONFIG"
    fi

    local out_dir="${OUTPUT_DIR:-$REPORT_DIR}"
    mkdir -p "$out_dir" 2>/dev/null || { echo "Error: Cannot create $out_dir" >&2; exit 3; }

    if [[ "$QUIET" == "false" ]]; then
        echo "=========================================================================================="
        echo -e "${C_BLD}  CLOUD-LINUX AUTO-TRIAGE ENGINE${C_NC}"
        echo "  Time: $(date -u '+%Y-%m-%d %H:%M:%S UTC') | Mode: ${SIMULATE_MODE:-live} | Dry-Run: ${DRY_RUN}"
        echo "=========================================================================================="
    fi

    collect_compute_storage
    collect_network_dns
    collect_services_ports
    collect_cloud_context
    correlate_root_causes

    if [[ "$QUIET" == "false" ]]; then
        echo ""
        echo -e "${C_BLD}--- CORRELATED ROOT CAUSE SUMMARY ---${C_NC}"
        if [[ "${#ROOT_CAUSES[@]}" -eq 0 ]]; then
            echo -e "  ${C_GRN}[NONE]${C_NC} All monitored layers nominal (Confidence: 100%)"
        else
            local rc code sev conf title desc
            for rc in "${ROOT_CAUSES[@]}"; do
                IFS='|' read -r code sev conf title desc <<< "$rc"
                echo -e "  ${C_RED}[${sev}]${C_NC} ${code} (${conf}) -> ${title}"
            done
        fi
    fi

    apply_remediation

    local json_out="${out_dir}/triage-report.json"
    local html_out="${out_dir}/incident-rca-report.html"
    write_json_report "$json_out"
    write_html_report "$html_out"

    if [[ "$QUIET" == "false" ]]; then
        echo "=========================================================================================="
        echo "  Severity: ${OVERALL_SEVERITY} | Root Causes: ${#ROOT_CAUSES[@]} | Exit Code: ${EXIT_CODE}"
        echo "  JSON Payload -> ${json_out}"
        echo "  HTML RCA     -> ${html_out}"
        echo "=========================================================================================="
    fi

    exit "$EXIT_CODE"
}

main "$@"
