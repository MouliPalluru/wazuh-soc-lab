# Wazuh SOC Home Lab: Windows Endpoint Detection

Home lab to practice SOC L1 detection and triage. A Wazuh server (Ubuntu VM, VirtualBox) monitors a Windows 11 endpoint running Sysmon.

## Setup
- Wazuh 4.14.9 server on Ubuntu (host-only network)
- Wazuh agent on Windows 11 with Sysmon 15.3 (SwiftOnSecurity config)
- Windows Security, Sysmon and PowerShell Operational logs forwarded to Wazuh

## Simulated attacks and detections

| # | Test | Event ID | Wazuh rule | Level | MITRE ATT&CK | Verdict |
|---|------|----------|-----------|-------|--------------|---------|
| 1 | Account discovery (`net user` from PowerShell) | Sysmon 1 | 92033 | 3 | T1087, T1059.001 | Detected |
| 2 | Failed logons (6 attempts, fake user) | Security 4625 | 60122 | 5 | T1531 (Wazuh default; T1110 fits better) | Detected |
| 3 | Encoded PowerShell (`-EncodedCommand`) | Sysmon 1 | 92057 | 12 | T1059.001 | Detected |
| 4 | Executable dropped in Temp | Sysmon 11 | 92213 | 15 | n/a | False positive |
| 5 | Registry Run-key persistence (`reg.exe`) | Sysmon 13 | 92302 | 6 | T1547.001 | Detected |

## Findings
- **False positive:** the level-15 alerts were PowerShell's own `__PSScriptPolicyTest_*.ps1` startup files in Temp. The rule could be tuned to ignore that pattern.
- **Encoded command:** decoded the base64 (UTF-16LE) payload to confirm it was `Write-Host "hello"`.
- **Mapping note:** Wazuh tags failed logons as T1531; repeated failures are better described as T1110 (Brute Force).

## Screenshots
See the `screenshots/` folder (agent status, rule details and evidence for each test).

## Custom Detection Rules (Ubuntu endpoint)

Five detections I wrote and tested by attacking my own lab.

| # | Detection | Logic | Level | Evidence |
|---|-----------|-------|-------|----------|
| 1 | Agent down 15+ min | Manager checks the agent every 60s and alerts only after 15 failed checks | 10 | [short outage, no alert](linux-rules/uc1-short-stop.jpeg), [long outage, alert](linux-rules/uc1-long-stop.jpeg) |
| 2 | SSH brute force | Same IP fails SSH login 5 times in 120s (builds on rule 5760) | 10 |[screenshot](linux-rules/uc2-uc4-brute-force-active-response.jpeg) |
| 3 | File integrity monitoring | Real-time watch on a test folder; the edited file has its own rule | 12 |[screenshot](linux-rules/uc3-fim.jpeg) |
| 4 | Active response | Brute-force rule triggers a firewall block (651), removed after 120s (652) | n/a | [screenshot](linux-rules/uc4-active_response.jpeg) |
| 5 | Blacklist match | Failed login from an IP in a CDB list | 10 | [screenshot](linux-rules/uc5-cdb-match.jpeg) |

### Lessons learned
- `ossec.conf` is for settings, `local_rules.xml` is for rules. Mixing them up stopped the manager from starting.
- Run `wazuh-analysisd -t` before restarting the manager.
- `wazuh-logtest` shows which rule a sample log triggers.

## Skills shown
SIEM monitoring, log analysis, alert triage, false-positive analysis, MITRE ATT&CK mapping, Sysmon and Wazuh configuration.
