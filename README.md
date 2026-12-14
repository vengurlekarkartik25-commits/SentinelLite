# SentinelLite

A lightweight, host-based detection engine for Windows, built in Python. It collects Windows Security and Sysmon events, normalizes them into SQLite, runs YAML-defined detection rules (including one correlation rule), and produces investigation-ready alerts mapped to MITRE ATT\&CK.

It was built to run on an ordinary laptop with limited disk space, with no Elasticsearch cluster, no Linux VM, and no dashboard server. Every detection was tested against real activity, not only sample data.

> \*\*Scope:\*\* This is a learning and detection-engineering project. It is not an enterprise SIEM and not a Wazuh replacement. See \[Limitations](#limitations).

## Contents

* [Architecture](#architecture)
* [Detections](#detections)
* [Results: detected vs missed](#results-detected-vs-missed)
* [False-positive tuning (SL-003)](#false-positive-tuning-sl-003)
* [Findings from real attack traffic](#findings-from-real-attack-traffic)
* [Setup](#setup)
* [Usage](#usage)
* [Screenshots](#screenshots)
* [Testing](#testing)
* [Lab environment](#lab-environment)
* [Limitations](#limitations)
* [Roadmap](#roadmap)

## Architecture

```mermaid
flowchart TD
    A\[Windows Security log<br/>4624 / 4625] --> C
    B\[Sysmon Operational log<br/>events 1, 3, 10, 12-14] --> C
    C\[sentinel.py<br/>collector + normalizer] --> D\[(SQLite<br/>events table<br/>+ per-channel checkpoints)]
    D --> E\[engine.py<br/>rule engine]
    R\[rules/\*.yml<br/>YAML detections] --> E
    E --> F\[(SQLite<br/>alerts table)]
    F --> G\[CLI<br/>alerts / investigate / report]
```

**Collector** (`sentinel.py`): reads the Security and Sysmon channels through `pywin32`, normalizes each event into one common schema, and stores it in SQLite. A checkpoint of the last `EventRecordID` per channel means re-running `collect` never re-processes old events, and a `UNIQUE(channel, record\_id)` constraint is a second guard against duplicates.

**Rule engine** (`engine.py`): loads and validates rules from `rules/\*.yml`, evaluates them over stored events, and writes alerts with the IDs of the supporting events. Detection logic lives in YAML, separate from the Python code, so rules stay readable and portable. Three rule types are supported:

|Type|What it does|
|-|-|
|`threshold`|N matching events from the same group within a time window|
|`match`|One event matching field conditions (`equals`, `contains`, `contains\_any`, `startswith`, `endswith`, `endswith\_any`, `regex`), with an optional `exclude` list for tuning|
|`sequence`|N failure events followed by a success event for the same group and user within a time window|

An event that has already caused an alert is skipped on later runs, so running `detect` repeatedly does not create duplicate alerts.

**Grouping fallback:** local and SSH logons often record `-` or `::1` as the source IP, which would put every event in one meaningless group. Rules therefore take a `group\_by` list (for example `\[source\_ip, workstation, user]`) and use the first usable value.

## Detections

|ID|Detection|Source|Rule type|MITRE ATT\&CK|
|-|-|-|-|-|
|SL-001|Repeated failed logons (5 in 120 s)|Security 4625|threshold|T1110 (Credential Access)|
|SL-002|PowerShell with an encoded command|Sysmon 1|match|T1059.001 (Execution)|
|SL-003|Value set under a `Run` / `RunOnce` registry key|Sysmon 13|match + exclude|T1547.001 (Persistence)|
|SL-004|File download via `certutil` or `bitsadmin`|Sysmon 1|match|T1105 (Command and Control)|
|SL-005|Successful logon after 5+ failures for the same account|Security 4625 then 4624|sequence|T1110 (Credential Access)|

Alerts are detection opportunities, not proof of compromise. Each rule documents its known false positives, and `investigate` prints them next to the evidence.

Example rule (`rules/SL-001\_failed\_logins.yml`):

```yaml
id: SL-001
name: Repeated Failed Logins
source:
  channel: Security
  event\_id: 4625
condition:
  type: threshold
  count: 5
  timeframe: 120
  group\_by: \[source\_ip, workstation, user]
severity: medium
suppress\_seconds: 300
mitre:
  tactic: Credential Access
  technique: T1110
```

## Results: detected vs missed

|Activity tested|Rule|Result|
|-|-|-|
|`powershell -enc <base64>`|SL-002|Detected|
|Run key written with `reg add`|SL-003|Detected (after tuning, see below)|
|`certutil -urlcache` (non-downloading variant)|SL-004|Detected|
|`certutil -urlcache -split -f <url>` (live download)|SL-004|**No telemetry.** Windows Defender blocked it before Sysmon recorded a process, so the rule had nothing to see|
|SSH brute force, single-threaded Hydra|SL-001|Detected|
|SSH brute force, single-threaded Hydra|SL-005|Detected|
|SSH brute force, parallel Hydra threads|SL-001|Detected|
|SSH brute force, parallel Hydra threads|SL-005|**Missed.** Threads interleaved, so the successful logon was recorded before all failures; only 4 of the 5 required failures preceded it|

The two misses are documented on purpose: the first is a real gap in any host-based detector (a blocked technique leaves no event), and the second is a real limitation of an ordered "failures then success" correlation.

## False-positive tuning (SL-003)

The first run of SL-003 on a normal laptop produced **14 alerts**, expecting one or two. Grouping the Run-key writes by the writing program showed:

* **11 of 14** came from Microsoft Edge (`msedge.exe`) repeatedly rewriting its own `MicrosoftEdgeAutoLaunch\_\*` key.
* 1 was the test key I created with `reg.exe` (the true positive).
* 2 were benign: a `VC\_redist` installer writing a `RunOnce` entry as SYSTEM, and `OneDriveStandaloneUpdater.exe` writing a `Microsoft.Lists` key. The OneDrive binary was verified with `Get-AuthenticodeSignature` (status Valid, signed by Microsoft).

**Fix:** an `exclude` block that skips an event only if **both** the writing program (`msedge.exe`, full path) **and** the key name (`MicrosoftEdgeAutoLaunch`) match. Excluding by key name alone would let malware hide by copying that name, and a test confirms that a different program using the same key name still alerts.

**Result:** 14 alerts down to 3 (1 true positive, 2 benign). I deliberately left the two benign alerts visible. Excluding every installer or updater path would make the rule look clean on one machine while giving attackers places to hide.

## Findings from real attack traffic

Testing SL-001 and SL-005 with Hydra against an SSH server on the Windows host surfaced things I had not assumed:

* **Windows records SSH password logons as logon type 8 (NetworkCleartext)**, not type 3 or 10. SL-005 originally accepted only types 3 and 10 and missed the attack; adding type 8 fixed it.
* **OpenSSH on Windows does not record the client's IP** in the Security log for these logons (`source\_ip` was `-` on every attempt). The grouping fallback grouped by workstation name instead, so SL-001 still caught the burst.
* Each `sshd` worker process generates its own type 5 logon (4624) at startup. This is background noise, not an authentication attempt, and the rules ignore it.
* Hydra's default parallelism changes the event order and can defeat an ordered correlation rule (see the miss above). Re-running with `-t 1` produced a clean sequence.

## Setup

**Requirements:** Windows 10/11, Python 3.10+, an **Administrator** terminal (reading the Security log requires it).

1. **Install Sysmon and enable auditing** (Administrator PowerShell, from the project folder):

```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\\setup\_sysmon.ps1
   ```

   This downloads Sysmon and the [SwiftOnSecurity config](https://github.com/SwiftOnSecurity/sysmon-config), installs them, caps the Sysmon and Security logs at 64 MB each, and enables logon success/failure auditing (`auditpol`).

2. **Install Python dependencies:**

```powershell
   pip install -r requirements.txt
   ```

3. **Collect events:**

```powershell
   python sentinel.py collect
   python sentinel.py stats
   ```

   The first run looks back 24 hours. Later runs pick up only new events.

**Event notes:** The rules use Sysmon events 1 and 13 and Security events 4624 and 4625. The collector also stores Sysmon events 3, 10, 12 and 14, but no rule uses them yet. With the SwiftOnSecurity config, Sysmon event 3 (network connections) is logged only for selected processes, so it is sparse.

## Usage

Run `collect`, then `detect`, then read the results:

```powershell
python sentinel.py collect              # read new events into SQLite
python sentinel.py collect --watch      # keep polling every 5 seconds
python sentinel.py stats                # event counts per channel / event ID

python engine.py detect                 # run all rules; only new alerts are added
python engine.py detect --reset         # clear existing alerts first
python engine.py alerts                 # list alerts
python engine.py alerts --severity high
python engine.py investigate 23         # full case view for one alert
python engine.py report                 # summary by severity and rule
python engine.py report --format json
```

`investigate` prints the alert, the detection logic and rule type, the rule's documented false positives, the supporting events in time order, and a placeholder for analyst notes.

## Screenshots

Hostname, Windows username and account SID are redacted. `slwazuh` is the disposable test account used for the brute-force test and has since been deleted.

**All alerts from real test activity** (`python engine.py alerts`):

!\[alerts](docs/screenshots/alerts.png)

**Investigating the SSH brute-force alert** (`python engine.py investigate 23`). SL-005 correlated five failed logons with a successful one for the same account. The output shows the rule's logic, its documented false positive, and the supporting events:

!\[investigate SL-005](docs/screenshots/investigate\_sl005.png)

**Investigating the registry persistence alert** (`python engine.py investigate 19`), the Run key written by `reg.exe`:

!\[investigate SL-003](docs/screenshots/investigate\_sl003.png)

**Summary report** (`python engine.py report`):

!\[report](docs/screenshots/report.png)

**JSON report** (`python engine.py report --format json`), for feeding alerts into other tools:

!\[report json](docs/screenshots/report\_json.png)

## Testing

```powershell
python -m pytest tests -q
```

26 tests run against fixture events in an in-memory SQLite database, so no live attack is needed. Every rule has "fires" and "does not fire" cases, including near-miss cases: four failures instead of five, failures too far apart, a service-type logon, a success for a different user, the same flag on a different program, and the Edge-exclusion bypass case. Rule files are also validated on load.

## Lab environment

* **Endpoint:** Windows 10 Home laptop running Sysmon and the collector.
* **Attacker:** Kali Linux VM on a VirtualBox **host-only** network, isolated from the home network.
* **Attack path:** Hydra against OpenSSH Server on the Windows host, using a disposable local account. (Windows Home has no RDP server, so SSH was used instead.)
* **Cleanup:** after testing, the account was deleted, the SSH service stopped and disabled, and the firewall rule restored to the Private profile.

Only run attack tests against machines you own.

## Limitations

* **Single host.** It monitors the machine it runs on; there is no central collection.
* **Not real-time.** Detection runs on demand (`detect`), not as a continuous stream.
* **Ordered correlation.** SL-005 expects failures to precede the success in time; parallel attack tools can break that assumption.
* **Telemetry-dependent.** A technique blocked before Sysmon or Windows logs anything (as Defender did here) produces nothing to detect. Prevention and detection are separate layers.
* **Tuned to one machine.** SL-003's exclusions reflect this laptop's software; another machine needs its own review.
* **No tamper protection.** Events and alerts sit in a local SQLite file that an administrator-level attacker could delete.
* **Small rule set.** Five detections, no Sigma compatibility yet, and no retention policy beyond capping the Windows log sizes.

## Roadmap

Not built yet:

* Port two or three rules to Wazuh or Sigma format and compare coverage and false positives against this engine.
* Retention and rotation for the SQLite database.
* Rules for the Sysmon events already collected but unused (network connections, process access).

## Project layout

```
sentinel.py            collector, normalizer, storage
engine.py              rule engine and CLI (detect, alerts, investigate, report)
schema.sql             SQLite schema
rules/                 YAML detection rules (SL-001 to SL-005)
tests/test\_engine.py   26 pytest tests
docs/screenshots/      redacted screenshots used in this README
setup\_sysmon.ps1       Sysmon install and audit-policy setup
requirements.txt
```

## Technologies

Python, SQLite, PyYAML, pywin32, pytest, Sysmon, Windows Event Log, MITRE ATT\&CK, Hydra, Kali Linux, VirtualBox.

