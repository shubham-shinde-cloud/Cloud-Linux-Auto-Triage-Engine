# Cloud & Linux Incident Correlation Matrix

Quick reference of how `Cloud-Linux-Auto-Triage-Engine` correlates raw OS/network symptoms into deterministic Root Cause codes and safe remediation actions.

| Correlated Root Cause Code | Severity | Confidence | Signal Pattern | Recommended First Investigation |
|---|---|---|---|---|
| `NET_L2_L3_ISOLATION` | `P1` | `98%` | Non-loopback NIC `DOWN` **or** default route missing | `ip -br link`, `nmcli device status`, `ip route show` |
| `NET_DNS_RESOLUTION_FAILURE` | `P2` | `95%` | Upstream ICMP (`8.8.8.8`) **OK**, but `dig`/`nslookup` **FAILS** | `cat /etc/resolv.conf`, `dig @8.8.8.8 google.com +short` |
| `NET_UPSTREAM_UNREACHABLE` | `P1` | `90%` | NIC `UP` + route present, **but** ICMP unreachable | `traceroute -n 8.8.8.8`, check AWS NACL / Security Group egress |
| `SYS_DISK_EXHAUSTION` | `P1` | `96%` | Any persistent mount >= `DISK_CRIT_PCT` (`90%`) | `du -sh /var/log/* \| sort -hr`, `lsof +L1` (deleted open files) |
| `SYS_SERVICE_DEGRADED` | `P2` | `92%` | Any critical `systemd` service not `active` | `journalctl -u <service> -n 30 --no-pager`, `systemctl status <service>` |
| `SYS_MEMORY_PRESSURE` | `P2` | `90%` | RAM usage >= `MEM_CRIT_PCT` (`92%`) | `ps aux --sort=-%mem \| head -n 10`, `dmesg -T \| grep -i oom` |
| `NET_PORT_UNREACHABLE` | `P2` | `91%` | Target TCP port fails `nc -z` check | `ss -tlnp`, `sudo firewall-cmd --list-all` |
| `SYS_DISK_WARNING` | `P3` | `88%` | Mount >= `DISK_WARN_PCT` (`80%`) and < `90%` | `sudo logrotate -f /etc/logrotate.conf` |
| `SYS_CPU_LOAD_ELEVATED` | `P3` | `85%` | 1-min load >= `2 x nproc` | `ps aux --sort=-%cpu \| head -n 10`, `top -bn1` |

## AWS EC2 Cloud Context (Optional IMDSv2)

When deployed on an AWS EC2 instance with `CHECK_AWS_EC2_IMDS=true` in `config/triage.conf`:
- Queries `http://169.254.169.254/latest/api/token` using **IMDSv2** (`PUT` + TTL header, never insecure IMDSv1).
- Records `instance-id` and `availability-zone` into both the JSON payload and HTML RCA report for fast multi-AZ incident tracking.
