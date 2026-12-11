# Cloud-Linux-Auto-Triage-Engine

[![Bash](https://img.shields.io/badge/Shell-Bash%205%2B-4EAA25?logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![Target](https://img.shields.io/badge/Platform-CentOS%209%20%7C%20AWS%20EC2-232F3E?logo=amazonaws&logoColor=white)](https://aws.amazon.com/)
[![CI](https://github.com/shubham-shinde-cloud/Cloud-Linux-Auto-Triage-Engine/actions/workflows/ci.yml/badge.svg)](https://github.com/shubham-shinde-cloud/Cloud-Linux-Auto-Triage-Engine/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An automated **Linux & Cloud Incident Auto-Triage and Root-Cause Correlation Engine** built in pure Bash. Designed for modern **Cloud Support**, **Linux SRE**, and **L1/L2 Network Operations** workflows to collect multi-layer diagnostics, isolate root causes deterministically, preview safe remediations (`DRY_RUN=true` by default), and export **JSON + HTML Root Cause Analysis (RCA)** reports.

---

## 🎯 Why This Project Exists

Traditional monitoring alerts tell you *what* broke ("DNS failed", "disk high"), leaving engineers to manually correlate signals across layers. `Cloud-Linux-Auto-Triage-Engine` automates first-response triage:

- **Signal Isolation (L2/L3 vs DNS):** Distinguishes `ICMP OK + DNS FAIL` (`NET_DNS_RESOLUTION_FAILURE`, 95% confidence) from full link/route loss (`NET_L2_L3_ISOLATION`, 98% confidence).
- **Safe-by-Default Remediation:** Generates exact troubleshooting & recovery commands in `DRY_RUN=true` mode before any changes touch production.
- **Machine + Human Outputs:** Exports a structured **JSON payload** (`triage-report.json`) for incident pipelines alongside a dark-mode **HTML RCA Dashboard** (`incident-rca-report.html`).

---

## 🏗️ Correlation Architecture

```mermaid
flowchart TD
    Start["auto-triage.sh<br/>(--config, --simulate, --output-dir)"] --> L1["Compute & Storage<br/>/proc/loadavg, free, df"]
    Start --> L2["Network & Routing<br/>ip -br addr, ip route, ping"]
    Start --> L3["DNS Stack<br/>dig / nslookup / getent"]
    Start --> L4["Services & Firewall<br/>systemctl, nc, firewall-cmd"]
    Start --> L5["AWS Cloud Context<br/>Optional EC2 IMDSv2"]

    L1 & L2 & L3 & L4 & L5 --> Engine{"Deterministic RCA<br/>Correlation Engine"}
    Engine -->|"ICMP OK + DNS FAIL"| RC1["NET_DNS_RESOLUTION_FAILURE (P2)"]
    Engine -->|"NIC DOWN / No Route"| RC2["NET_L2_L3_ISOLATION (P1)"]
    Engine -->|"Disk >= Crit %"| RC3["SYS_DISK_EXHAUSTION (P1)"]
    Engine -->|"Service Inactive"| RC4["SYS_SERVICE_DEGRADED (P2)"]

    RC1 & RC2 & RC3 & RC4 --> Rem["Safe Remediation Plan<br/>(DRY_RUN=true default)"]
    Rem --> JSON["triage-report.json<br/>(Automation / SIEM Payload)"]
    Rem --> HTML["incident-rca-report.html<br/>(Visual RCA Dashboard)"]
```

---

## 🚀 Quick Start

### Run Simulated Incident Demo (Safe Anywhere)

```bash
git clone https://github.com/shubham-shinde-cloud/Cloud-Linux-Auto-Triage-Engine.git
cd Cloud-Linux-Auto-Triage-Engine

# Simulate a multi-fault P1/P2 incident (Disk Critical + DNS Failure + Service Down)
bash scripts/auto-triage.sh --simulate incident --output-dir reports

# Simulate a healthy host
bash scripts/auto-triage.sh --simulate healthy --output-dir reports
```

### Run on CentOS Stream 9 / AWS EC2

```bash
cp config/triage.conf.example config/triage.conf
# Edit config/triage.conf (set CHECK_AWS_EC2_IMDS=true if running on EC2)
sudo bash scripts/auto-triage.sh --config config/triage.conf
```

### CLI Options & Exit Codes

| Flag | Description |
|---|---|
| `-c, --config FILE` | Load custom configuration file |
| `-o, --output-dir DIR` | Output directory for `triage-report.json` and `incident-rca-report.html` |
| `-s, --simulate [healthy\|incident]` | Run deterministic demo scenario without modifying host state |
| `--auto-fix` | Disable `DRY_RUN` mode (commands are still logged safely) |
| `-q, --quiet` | Suppress stdout |

Exit Codes: `0` = Healthy (`NONE`), `1` = Warning (`P3`), `2` = Incident (`P1`/`P2`), `3` = Config/CLI Error.

---

## 📸 Screenshots & Execution Evidence

Captured directly from local execution (see [screenshots/README.md](screenshots/README.md) for environment scope):

### Simulated P1/P2 Incident Auto-Triage Output
![Terminal Auto-Triage](screenshots/terminal-auto-triage.png)

### Visual HTML Root Cause Analysis (RCA) Dashboard
![HTML RCA Preview](screenshots/html-rca-preview.png)

### Automated Test Suite Execution (`20/20` Passed)
![Terminal Test Suite](screenshots/terminal-test-suite.png)

---

## 🧪 Testing & Verification

```bash
bash tests/test-triage.sh
```

Verified locally via Git Bash (`5.3.15`) and automated in GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):
- `bash -n` syntax validation & ShellCheck static analysis
- CLI validation (`--help`, invalid flags, missing config)
- Healthy (`0`) and multi-fault Incident (`2`) simulation + JSON/HTML validation
- Mocked Linux CLI correlation tests (`NET_DNS_RESOLUTION_FAILURE` and `NET_L2_L3_ISOLATION`)

See [docs/INCIDENT-MATRIX.md](docs/INCIDENT-MATRIX.md) for the complete root-cause rule table.

---

## 📄 License

Licensed under the [MIT License](LICENSE) — Copyright (c) 2026 Shubham Shinde.
