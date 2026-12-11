#!/usr/bin/env bash
# ==============================================================================
# Test Suite  : test-triage.sh
# Description : Automated unit & correlation tests for auto-triage.sh
# Author      : Shubham Shinde (shubham-shinde-cloud)
# ==============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TRIAGE_SCRIPT="${PROJECT_ROOT}/scripts/auto-triage.sh"
EXAMPLE_CONF="${PROJECT_ROOT}/config/triage.conf.example"

PASS_COUNT=0
FAIL_COUNT=0
TOTAL_COUNT=0

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

assert_eq() {
    local expected="$1"
    local actual="$2"
    local label="$3"
    TOTAL_COUNT=$((TOTAL_COUNT + 1))
    if [[ "$expected" == "$actual" ]]; then
        printf "  [PASS] %s\n" "$label"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        printf "  [FAIL] %s (expected '%s', got '%s')\n" "$label" "$expected" "$actual"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

assert_contains() {
    local haystack="$1"
    local needle="$2"
    local label="$3"
    TOTAL_COUNT=$((TOTAL_COUNT + 1))
    if printf '%s' "$haystack" | grep -qF "$needle"; then
        printf "  [PASS] %s\n" "$label"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        printf "  [FAIL] %s (missing '%s')\n" "$label" "$needle"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

build_mock_bin() {
    local scenario="$1" # dns_fail | nic_down
    local mock_bin="${TMP_DIR}/mock_${scenario}"
    mkdir -p "$mock_bin"

    cat > "${mock_bin}/nproc" <<'EOF'
#!/usr/bin/env bash
echo "4"
EOF
    cat > "${mock_bin}/free" <<'EOF'
#!/usr/bin/env bash
echo "Mem: 8000 3200 2400 100 2400 4800"
EOF
    cat > "${mock_bin}/df" <<'EOF'
#!/usr/bin/env bash
echo "Filesystem 1K-blocks Used Available Use% Mounted on"
echo "/dev/sda1 30000000 12000000 18000000 40% /"
EOF
    cat > "${mock_bin}/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "active"
EOF
    cat > "${mock_bin}/firewall-cmd" <<'EOF'
#!/usr/bin/env bash
echo "running"
EOF
    cat > "${mock_bin}/nc" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

    if [[ "$scenario" == "dns_fail" ]]; then
        cat > "${mock_bin}/ip" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == "-br" ]]; then
  echo "ens192 UP 10.0.1.15/24"
elif [[ "$1" == "route" ]]; then
  echo "default via 10.0.1.1 dev ens192"
fi
EOF
        cat > "${mock_bin}/ping" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
        cat > "${mock_bin}/dig" <<'EOF'
#!/usr/bin/env bash
exit 9
EOF
        cat > "${mock_bin}/nslookup" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
    elif [[ "$scenario" == "nic_down" ]]; then
        cat > "${mock_bin}/ip" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == "-br" ]]; then
  echo "ens192 DOWN"
elif [[ "$1" == "route" ]]; then
  echo ""
fi
EOF
        cat > "${mock_bin}/ping" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
        cat > "${mock_bin}/dig" <<'EOF'
#!/usr/bin/env bash
exit 9
EOF
    fi

    chmod +x "${mock_bin}"/*
    echo "$mock_bin"
}

echo "============================================================"
echo "  Cloud-Linux-Auto-Triage-Engine :: Test Suite"
echo "============================================================"

# 1. Syntax checks
bash -n "$TRIAGE_SCRIPT"
assert_eq "0" "$?" "Syntax check: auto-triage.sh"

bash -n "${SCRIPT_DIR}/test-triage.sh"
assert_eq "0" "$?" "Syntax check: test-triage.sh"

# 2. CLI handling
help_txt="$(bash "$TRIAGE_SCRIPT" --help 2>&1)"
assert_eq "0" "$?" "CLI --help exits 0"
assert_contains "$help_txt" "Usage:" "CLI --help prints usage"

bash "$TRIAGE_SCRIPT" --bad-opt >/dev/null 2>&1
assert_eq "3" "$?" "CLI unknown option exits 3"

bash "$TRIAGE_SCRIPT" --simulate bogus >/dev/null 2>&1
assert_eq "3" "$?" "CLI invalid --simulate mode exits 3"

bash "$TRIAGE_SCRIPT" --config "${TMP_DIR}/none.conf" >/dev/null 2>&1
assert_eq "3" "$?" "CLI missing config exits 3"

# 3. Simulated Healthy scenario
OUT_H="${TMP_DIR}/out_healthy"
bash "$TRIAGE_SCRIPT" --simulate healthy --quiet --output-dir "$OUT_H"
assert_eq "0" "$?" "Simulated healthy run exits 0"
json_h="$(cat "${OUT_H}/triage-report.json")"
html_h="$(cat "${OUT_H}/incident-rca-report.html")"
assert_contains "$json_h" '"severity": "NONE"' "Healthy JSON reports severity NONE"
assert_contains "$html_h" "HEALTHY (NO INCIDENT)" "Healthy HTML shows nominal banner"

# 4. Simulated Incident scenario
OUT_I="${TMP_DIR}/out_incident"
bash "$TRIAGE_SCRIPT" --simulate incident --quiet --output-dir "$OUT_I"
assert_eq "2" "$?" "Simulated incident run exits 2"
json_i="$(cat "${OUT_I}/triage-report.json")"
html_i="$(cat "${OUT_I}/incident-rca-report.html")"
assert_contains "$json_i" "NET_DNS_RESOLUTION_FAILURE" "Incident JSON correlates DNS failure"
assert_contains "$json_i" "SYS_DISK_EXHAUSTION" "Incident JSON correlates disk exhaustion"
assert_contains "$json_i" "SYS_SERVICE_DEGRADED" "Incident JSON correlates service degradation"
assert_contains "$html_i" "P1 — CRITICAL INCIDENT" "Incident HTML shows P1 badge"
assert_contains "$html_i" "Recommended Safe Remediation Steps" "Incident HTML includes remediation block"

# Optional python JSON parser check when real python3 is installed (e.g. GitHub Actions)
if python3 --version >/dev/null 2>&1; then
    python3 -m json.tool "${OUT_I}/triage-report.json" >/dev/null 2>&1
    assert_eq "0" "$?" "Incident JSON parses cleanly via python3 json.tool"
fi

# 5. Mocked Linux CLI correlation: DNS isolation (ICMP works, DNS fails)
MOCK_DNS="$(build_mock_bin dns_fail)"
OUT_DNS="${TMP_DIR}/out_dns"
PATH="${MOCK_DNS}:/usr/bin:/bin" bash "$TRIAGE_SCRIPT" --config "$EXAMPLE_CONF" --quiet --output-dir "$OUT_DNS"
assert_eq "2" "$?" "Mocked DNS failure exits 2"
assert_contains "$(cat "${OUT_DNS}/triage-report.json")" "NET_DNS_RESOLUTION_FAILURE" "Correlates ICMP-OK + DNS-FAIL -> NET_DNS_RESOLUTION_FAILURE"

# 6. Mocked Linux CLI correlation: NIC link down
MOCK_NIC="$(build_mock_bin nic_down)"
OUT_NIC="${TMP_DIR}/out_nic"
PATH="${MOCK_NIC}:/usr/bin:/bin" bash "$TRIAGE_SCRIPT" --config "$EXAMPLE_CONF" --quiet --output-dir "$OUT_NIC"
assert_eq "2" "$?" "Mocked NIC down exits 2"
assert_contains "$(cat "${OUT_NIC}/triage-report.json")" "NET_L2_L3_ISOLATION" "Correlates NIC-DOWN -> NET_L2_L3_ISOLATION"

echo "============================================================"
echo "  RESULTS: ${PASS_COUNT}/${TOTAL_COUNT} tests passed (${FAIL_COUNT} failed)"
echo "============================================================"

[[ "$FAIL_COUNT" -eq 0 ]] && exit 0 || exit 1
