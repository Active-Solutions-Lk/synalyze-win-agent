# Implementation Plan: SYNALYZE Windows Agent

**Revision 3.1** — internal agent for SYNALYZE. Not hosted, not sold. Installed on Windows servers and sends logs to the existing SYNALYZE rsyslog collector.

The previous commercial, hosted revision is archived as `plan-rev2-commercial.md`.

## 0. Revision Notes

| # | Change | Why |
|---|---|---|
| 1 | Removed management backend, web console, PostgreSQL, OIDC, internal CA, signed policies, enrollment tokens, agent commands | Nothing is hosted; agent is configured locally |
| 2 | Removed hosted ingestion, multi-tenancy, retention and quota service, pricing, DPA, competitor positioning | Not a product for sale; SYNALYZE already stores logs |
| 3 | Added a section describing how the SYNALYZE collector ingests today and what that means for the agent | Based on the collector rsyslog configuration |
| 4 | Message body is now a self-contained `Label: value, Label: value` line in the same style as Synology messages, instead of RFC 5424 structured data | The collector stores only `%msg%`, so structured data would be lost |
| 5 | Event time is carried in the body and header, not only by arrival time | The collector uses arrival time (`timegenerated`) |
| 6 | Agent health is reported by heartbeat and status messages through syslog, plus a local CLI | Replaces backend heartbeats and the console |
| 7 | Added SYNALYZE-side work: Windows port and ruleset, optional template and table changes, parser, detections, collector hardening | The real effort is in synalyze.net |
| 8 | Default transport is plain TCP (matches the collector today); TLS is an optional later upgrade | Collector has no TLS listener |
| 9 | Dropped IANA Private Enterprise Number, mTLS agent certificates, and EV code signing | No structured data, no client certificates, internal distribution |
| 10 | Timeline reduced to about 10–13 weeks | Much smaller scope |
| 11 | Body format aligned to real Synology collector output (`Event`, `Path`, `User`, `IP`), with shared event, path, and user conventions | Based on sample lines from `remote_syslog.log` |
| 12 | Added a file-server preset (events 5145, 5140, 4663, 4670) with noise filters and coalescing | SYNALYZE's Synology data is file-access activity |
| 13 | Server role profiles (general server, file server, domain controller), selectable in Settings, with auto-detect as the default | One agent must suit every Windows server type |
| 14 | Technician-assigned unique `Source` name per installation, used as the syslog hostname and a body label, plus a stable agent ID | Thousands of installations must be identifiable |
| 15 | Local Settings application, with CLI parity for Server Core | Technicians must edit the source name and roles without a console |
| 16 | Fleet registry and duplicate detection in synalyze.net; collector capacity and connection-storm notes | Scale of thousands of servers |
| 17 | Timeline updated to about 13–16 weeks | Added scope |

## 1. Overview

SYNALYZE currently analyses logs from Synology NAS devices. This project adds a **Windows agent** so synalyze.net can analyse Windows Servers too.

The agent is a signed C#/.NET Windows Service. It reads Windows Event Logs, filters them, converts each event to a single-line syslog message, queues it durably on disk, and sends it over TCP or UDP to the SYNALYZE rsyslog collector. From there the existing pipeline stores it in MySQL and synalyze.net processes it.

```text
Windows Server                                   SYNALYZE
┌─────────────────────────┐   syslog TCP/UDP    ┌──────────────────────────┐
│ Synalyze Windows Agent  │ ──────────────────▶ │ rsyslog collector        │
│  Event Reader           │                     │  imtcp / imudp           │
│  Filter                 │                     │  ruleset per port        │
│  Formatter              │                     │        ↓                 │
│  Durable Queue (SQLite) │                     │  MySQL: remote_logs      │
│  Sender                 │                     │        ↓                 │
│  Local config + CLI     │                     │  synalyze.net            │
└─────────────────────────┘                     │  (Windows parser,        │
                                                │   detections, UI)        │
                                                └──────────────────────────┘
```

No third-party forwarding software (NXLog, Winlogbeat and similar) is used.

The same agent serves general application servers, file servers, and domain controllers. A **role profile** chosen in the Settings application decides which events are collected, and each installation carries a unique, technician-assigned **source name** so thousands of servers can be told apart.

## 2. Goals

- Forward Windows Server event logs to the SYNALYZE rsyslog collector.
- Work with the collector exactly as it is today, with no breaking changes to the Synology path.
- Prevent event loss during collector or network outages (durable local queue).
- Keep the agent small, reliable, and easy to install and support without a console.
- Provide local tools (CLI, logs, heartbeat messages) so support can diagnose problems.
- Let synalyze.net parse Windows events reliably.
- Provide Windows file-server activity (read, write, delete with path, user, and client IP) in the same layout as Synology file events.
- Support every Windows server type (file servers, domain controllers, general application servers) with a role profile chosen in the agent settings.
- Give every installation a unique, technician-assigned source name that identifies it across thousands of servers.
- Provide a local Settings application so technicians can edit the source name, roles, and destination.

## 3. Non-Goals

- Hosting any server or console for the agent.
- Selling or licensing the agent to customers.
- Central agent management, remote commands, or remote policy push (version 1). Technicians use the local Settings application or the CLI instead.
- Log search or analytics inside the agent.
- Linux agent support.
- Windows Event Forwarding to a Windows Event Collector.
- Third-party log-forwarding agents.

## 4. How SYNALYZE Ingests Logs Today

From the collector's rsyslog configuration:

- **Modules:** `imudp`, `imtcp`, `ommysql`.
- **Inputs:** UDP 514 and 2000–2004; TCP 512, 513, 515, 516, 517 (and rulesets for 520, 521). No TLS.
- **Rulesets:** one per port. Each sets `$!port` to the port number, inserts into MySQL through `ommysql`, and also appends to `/var/log/remote_syslog.log`. Messages whose `$fromhost` equals the collector's own hostname are ignored.
- **Template:** `INSERT INTO remote_logs (received_at, hostname, facility, message, port) VALUES (timegenerated, hostname, syslogfacility-text, msg, port)` with SQL escaping.

### 4.1 What This Means for the Agent

| Collector behaviour | Consequence | Agent design response |
|---|---|---|
| Plain TCP and UDP only, no TLS | Logs (including Security events) cross the network unencrypted | Default to plain TCP on a private network or VPN; optional TLS port later (§9.3, §13.7) |
| Only `%msg%` is stored | RFC 5424 structured data, the tag or app name (for example `WinFileService`), severity, and message ID are not stored | Put all useful fields, including a `Source` label, into the message body in the Synology `Label: value` style (§7) |
| `received_at` = `timegenerated` | Events replayed after an outage show their arrival time, not event time | Include `EventTime` in the body; optionally store `%timereported%` (§13.3) |
| rsyslog escapes control characters (newlines become `#012`) | Multi-line Windows messages become hard to read and parse | Agent flattens each event to a single line (§7) |
| Port identifies the source group (`port` column) | The destination port decides how SYNALYZE groups the logs | Destination port is configurable; allocate a dedicated Windows port (§13.2) |
| Every `input` needs a matching `ruleset` | A missing ruleset leaves messages in the default ruleset | Verify every input has its ruleset (the config shows inputs 512–517 but rulesets 520/521; check these line up) |
| `message` column size unknown | Long Windows messages could be truncated or rejected | Confirm the column type; set the agent's maximum body size to fit (§7.4) |
| MySQL insert is in the receive path | A slow or down MySQL can block input | Use an action queue on the Windows ruleset (§13.2) |

Both the UDP and TCP inputs use rsyslog's default parsers, which accept RFC 3164 and RFC 5424 headers. TCP framing is auto-detected (octet-counted or newline), so the agent can use octet-counting safely.

### 4.2 What a Synology Row Looks Like

Sample line from `/var/log/remote_syslog.log` on the collector (anonymised):

```text
2026-12-02T17:06:33+05:30 DiskStation-gAL WinFileService Event: read, Path: /Share/Folder/Report.xlsx, File/Folder: File, Size: 260.56 KB, User: jsmith, IP: 192.168.1.50
```

| Part | Value | Notes |
|---|---|---|
| Timestamp | `2026-12-02T17:06:33+05:30` | Collector receive time (`timegenerated`) in local time, UTC+05:30 |
| Hostname | `DiskStation-gAL` | Stored as `remote_logs.hostname` |
| Tag | `WinFileService` | Synology's SMB file service name. Not stored in the database by the current template |
| Message | `Event: read, Path: ..., File/Folder: File, Size: ..., User: ..., IP: ...` | Stored as `remote_logs.message` (possibly with a leading space) |

Observations that shape the agent:

- The data is **file-access activity**: action, path, user, and client IP. Windows file servers need an equivalent (§6.4.1).
- Messages use a **`Label: value, Label: value`** layout. Paths can contain commas, so the existing parser must rely on fixed labels (for example "up to `, File/Folder:`"). The Windows body uses the same approach (§7).
- The path starts with the **share name** (`/Share/...`). The Windows agent builds paths the same way so folder analytics work across both sources.
- The same event is often **repeated several times within a second**. The agent coalesces duplicates (§6.4.1).
- Temporary and shortcut files (`~$*.xlsx`, `.lnk`) appear in the stream. The agent can ignore them for file events.
- Because the tag is not stored, synalyze.net must identify message types from the content. Windows rows therefore start with `Source: <unique name>, Agent: WinAgent`.
- Synology device names (for example `DiskStation-gAL`) are assigned by an administrator. Windows installations get a technician-assigned source name the same way, and it is used as the hostname (§6.7).
- Collector time is **UTC+05:30**, so `received_at` is local time while agent timestamps are UTC (§13.3).

## 5. Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| Agent language | C# | Primary development language |
| Agent platform | Modern .NET LTS, published self-contained | No runtime install on servers |
| Agent type | .NET Worker Service | Long-running Windows Service |
| Agent executable | `.exe` | Required by Service Control Manager |
| Agent libraries | `.dll` files | Modular application logic |
| Event reading | `System.Diagnostics.Eventing.Reader` (`EventLogWatcher`, `EventLogReader`, `EventBookmark`) | Real-time events with bookmark catch-up |
| Local queue | SQLite (WAL mode) | Durable event buffering |
| Configuration | JSON file | Local configuration |
| Settings UI | WinForms or WPF on .NET | Local settings application for technicians |
| Logging | Serilog (file) plus Windows Event Log source `SynalyzeAgent` | Local diagnostics |
| Installer | WiX Toolset MSI | Silent, scriptable deployment |
| Code signing | Authenticode / SignTool (OV certificate or Azure Artifact Signing) | Integrity and EDR trust |
| Testing | xUnit, Testcontainers | Unit and integration testing |
| Collector | rsyslog (existing) | Receive and store |
| Storage | MySQL `remote_logs` (existing) | SYNALYZE database |

Confirm the supported Windows Server versions against the chosen .NET LTS before locking the runtime.

## 6. Agent Design

### 6.1 Package

```text
SynalyzeAgent/
├─ SynalyzeAgent.exe                  (Windows Service host and CLI)
├─ SynalyzeAgent.Settings.exe         (local Settings application for technicians)
├─ Synalyze.WinAgent.Core.dll
├─ Synalyze.WinAgent.Config.dll
├─ Synalyze.WinAgent.EventReading.dll
├─ Synalyze.WinAgent.Filtering.dll
├─ Synalyze.WinAgent.Roles.dll
├─ Synalyze.WinAgent.Syslog.dll
├─ Synalyze.WinAgent.Queue.dll
├─ Synalyze.WinAgent.Health.dll
└─ (data in %ProgramData%\SynalyzeAgent\)
   ├─ config.json
   ├─ status.json
   ├─ queue.db
   └─ logs\
```

A `.dll` cannot be installed as a Windows Service, so the `.exe` is the service host and loads the logic from the DLLs. The service writes `status.json` every 10 seconds so the Settings application and CLI can show live status without opening any network port.

### 6.2 Pipeline

```text
EventLogWatcher / EventLogReader
      ↓
Filter Engine
      ↓
Enricher (EventData fields, rendered message)
      ↓
Formatter (single-line syslog, Label: value body)
      ↓
Durable Queue (SQLite)
      ↓
Sender (TCP / UDP / optional TLS)
      ↓
SYNALYZE rsyslog collector
      ↓
Bookmark commit
```

The agent advances the bookmark only after the event is safely persisted in the queue (and the queue entry is removed only after a successful send, or an explicit drop under the drop policy). This gives at-least-once delivery.

Rules:

- **Enqueue and bookmark commit happen in one SQLite transaction.** Otherwise a crash between them causes loss or duplicates.
- **First run:** `initialPosition` is `now` (default) or `oldest`.
- **Log cleared or bookmark invalid:** if a channel is cleared (Security 1102, System 104) or the stored bookmark is no longer valid, start a new log epoch, apply the configured position, and emit an `agent_gap` message (see §10.1). Clear events themselves are forwarded.
- **Log epoch:** the dedup key is `(channel, log_epoch, record_id)`, where `log_epoch` comes from the channel's log creation time. Record IDs repeat after a log is cleared.
- **Startup catch-up:** on start, read from the saved bookmark forward, then switch to live watching.

### 6.3 Event Sources

| Channel | Purpose |
|---|---|
| `Security` | Logons, privilege use, account changes, process creation, audit changes |
| `System` | OS, service, driver, startup and shutdown events |
| `Application` | Application errors and warnings |
| `Microsoft-Windows-PowerShell/Operational` | PowerShell script block and module activity |
| `Microsoft-Windows-Sysmon/Operational` | Optional Sysmon telemetry (separate install) |

### 6.4 Filtering

Supported filters: include or exclude by channel, event ID, level, provider, keyword, rule priority, and EventData values (for example logon type or account name patterns).

Base event set, applied to every server role (tune together with the SYNALYZE detections):

| Channel | Event IDs | Meaning |
|---|---|---|
| Security | 4624, 4625 | Logon success, logon failure |
| Security | 4648, 4672 | Explicit credentials, special privileges assigned |
| Security | 4688 | Process creation |
| Security | 4697 | Service installed |
| Security | 4719 | Audit policy changed |
| Security | 4720, 4722, 4725, 4726 | Account created, enabled, disabled, deleted |
| Security | 4723, 4724 | Password change, password reset |
| Security | 4728, 4732, 4756 | Member added to a security group |
| Security | 4740 | Account locked out |
| Security | 4776 | NTLM credential validation |
| Security | 1102 | Audit log cleared |
| System | 104 | System log cleared |
| System | 7045 | New service installed |
| System | 6005, 6006, 6008 | Event log started, stopped, unexpected shutdown |
| Application | level Warning and above | Application problems |
| PowerShell/Operational | 4104 | Script block logging |

Noisy IDs such as 4634, 4769, and 5156 are excluded by default and can be enabled in the config. Successful logons (4624) are limited to interactive, unlock, remote interactive, and cached logon types by default (`logon.successLogonTypes`); failures (4625) are always collected. Process creation (4688) and script block logging (4104) depend on the server's audit policy being enabled.

### 6.4.1 File-Activity Events (File Servers)

SYNALYZE's Synology data is file-access activity, so file-server support is a priority. These events are applied automatically when the server roles include `file_server` (§6.4.2), and their options live under `roleOptions.file_server`.

| Event ID | Channel | Meaning | Provides |
|---|---|---|---|
| 5145 | Security | Network share object checked for access (SMB) | User, client IP, share, relative path, requested access |
| 5140 | Security | Network share accessed | User, client IP, share (session level; lower volume) |
| 4663 | Security | Access to a file or folder with an audit rule (SACL) | User, path, process, access mask; no client IP |
| 4670 | Security | Permissions on an object changed | User, object |

Prerequisites (configured by Group Policy or `auditpol`, outside the agent):

- Advanced Audit Policy: *Audit Detailed File Share* (5145), *Audit File Share* (5140), and *Audit File System* (4663).
- For 4663, audit rules (SACLs) on the folders to watch.
- 5145 records access checks, not clean file opens, so volume is high.

Mapping to the Synology vocabulary:

| Access requested | `Event` value |
|---|---|
| ReadData / ListDirectory, ReadAttributes, ReadEA, READ_CONTROL only | `read` |
| WriteData / AddFile, AppendData / AddSubdirectory, WriteAttributes, WriteEA | `write` |
| DELETE | `delete` |
| WRITE_DAC, WRITE_OWNER (and event 4670) | `permission_change` |

Noise controls:

- `ignoreShares`: skip administrative shares such as `IPC$` and `print$`.
- `ignorePatterns`: skip names like `~$*`, `*.tmp`, `*.lnk`, `desktop.ini`, `Thumbs.db`.
- `ignoreMachineAccounts`: skip subjects ending in `$`.
- `coalesceWindowSeconds`: collapse repeated events with the same user, path, action, and client IP inside the window into one message (the sample Synology stream repeats the same read several times a second).
- The events-per-second cap in `limits` still applies.

Differences from Synology to document for the parser:

- No `Size` label (these events do not carry file size).
- Create and write cannot always be told apart, so v1 reports `write`.
- `File/Folder` is included only when it can be determined; otherwise it is omitted.
- Access checks for folder browsing can look like reads of folders.

### 6.4.2 Server Roles

One agent serves every Windows server type. A **role profile** decides which events are collected. Roles are chosen in the Settings application (§10.5), by the installer (`ROLE`), or by the CLI (§10.2).

| Role (`roles.selected` value) | Typical server | Adds to the base set |
|---|---|---|
| `general_server` | Application, database, web, and other servers | Nothing; base set only |
| `file_server` | SMB file servers | File-activity events (§6.4.1) |
| `domain_controller` | Active Directory domain controllers | Directory and Kerberos events (below) |

How roles work:

- A server can have **one or more** roles (for example a small-office server that is both a domain controller and a file server). The agent collects the union of the selected roles' events and merges their options. Choosing a single role is the normal case.
- **Auto mode (default):** `roles.mode` is `auto`, and the agent detects roles each time the service starts. `domain_controller` when the operating system product type is domain controller; `file_server` when at least one non-administrative, non-default share exists (ignoring `ADMIN$`, `C$`, `IPC$`, `print$`, `NETLOGON`, `SYSVOL`); otherwise `general_server`. Detection is a heuristic.
- **Manual mode:** `roles.mode` is `manual` and `roles.selected` is used exactly as the technician set it.
- Presets are built into the agent and improve with agent upgrades. Technician tweaks are stored separately as `eventOverrides` (include or exclude specific events) and survive upgrades.
- The active roles, the mode, and a hash of the effective event list are reported in `agent_start` and `agent_heartbeat` messages.
- Changing roles applies without restarting the service, and bookmarks per channel are kept.

Domain controller additions to the base set:

| Event ID | Meaning |
|---|---|
| 4768, 4771 | Kerberos TGT request, pre-authentication failure |
| 4769 | Kerberos service ticket request (**off by default**, very noisy) |
| 4767 | Account unlocked |
| 4738 | User account changed |
| 4727, 4731, 4754 | Security group created (global, local, universal) |
| 4729, 4733, 4757 | Member removed from a security group |
| 4741, 4742, 4743 | Computer account created, changed, deleted |
| 5136, 5137, 5139, 5141 | Directory object modified, created, moved, deleted |
| 4765, 4766 | SID history added, add attempt failed |
| 4794 | Directory Services Restore Mode password set attempt |

Domain controller noise controls (`roleOptions.domain_controller`, plus the global `logon` filter):

- The global `logon.successLogonTypes` filter keeps 4624 to interactive, unlock, remote interactive, and cached logons (types 2, 7, 10, 11). Network logons (type 3) are off by default because a domain controller records one for nearly every machine and share session.
- `excludeMachineAccounts` skips subjects ending in `$` for 4624, 4768, and 4776.
- `includeServiceTickets` controls 4769 and is `false` by default.

Audit prerequisites on domain controllers (Group Policy or `auditpol`): *Audit Kerberos Authentication Service*, *Audit User Account Management*, *Audit Security Group Management*, *Audit Computer Account Management*, and *Audit Directory Service Changes* (5136–5141).

### 6.5 Local Configuration

The agent reads `%ProgramData%\SynalyzeAgent\config.json`. It is written by the installer from MSI properties and edited later with the Settings application (§10.5) or the CLI (§10.2). The agent reloads on change and keeps the last valid configuration if the new file is invalid.

```json
{
  "source": {
    "name": "ACME-GAL-FS01",
    "assigned": true
  },
  "roles": {
    "mode": "auto",
    "selected": []
  },
  "hostnameMode": "source",
  "initialPosition": "now",
  "destination": {
    "host": "collector.synalyze.net",
    "port": 2100,
    "protocol": "tcp",
    "framing": "octet",
    "facility": "local0",
    "tls": {
      "enabled": false,
      "serverCertificateFingerprint": null
    }
  },
  "batching": {
    "maxEvents": 200,
    "flushIntervalMs": 1000
  },
  "queue": {
    "maxBytes": 2147483648,
    "maxAgeHours": 168,
    "dropPolicy": "oldest"
  },
  "limits": {
    "maxBodyBytes": 4096,
    "maxEventsPerSecond": 2000
  },
  "format": {
    "pathStyle": "posix",
    "userFormat": "name",
    "includeMessageForFileEvents": false
  },
  "logon": {
    "successLogonTypes": [2, 7, 10, 11],
    "excludeMachineAccounts": true
  },
  "roleOptions": {
    "file_server": {
      "eventIds": [5145, 4663, 4670],
      "ignoreShares": ["IPC$", "print$"],
      "ignorePatterns": ["~$*", "*.tmp", "*.lnk", "desktop.ini", "Thumbs.db"],
      "ignoreMachineAccounts": true,
      "coalesceWindowSeconds": 2
    },
    "domain_controller": {
      "includeServiceTickets": false,
      "excludeMachineAccounts": true
    }
  },
  "eventOverrides": {
    "include": [
      { "channel": "Security", "eventIds": [4634] }
    ],
    "exclude": []
  },
  "heartbeat": {
    "enabled": true,
    "intervalSeconds": 300
  }
}
```

| Field | Notes |
|---|---|
| `source.name` | Unique installation name chosen by the technician (§6.7). Becomes the syslog hostname and the `Source` label |
| `source.assigned` | `false` while the name is still the default machine name; `true` once a technician or the installer sets a name. Reported in heartbeats |
| `roles.mode` | `auto` (detect at each service start) or `manual` (use `roles.selected`) |
| `roles.selected` | One or more of `general_server`, `file_server`, `domain_controller` |
| `hostnameMode` | `source` (default, syslog hostname = source name), `machine`, or `fqdn` |
| `destination.host` / `port` | Collector address and the Windows port allocated in §13.2 |
| `destination.protocol` | `tcp` (default) or `udp` |
| `destination.framing` | `octet` (RFC 6587 octet-counting, default) or `newline` |
| `destination.tls` | Only valid with TCP; disabled by default because the collector has no TLS listener today |
| `queue.dropPolicy` | `oldest` or `newest` when the queue is full |
| `limits.maxBodyBytes` | Must fit the `message` column (§13.3) |
| `format.pathStyle` | `posix` (default, `/Share/Folder/file`, same as Synology) or `windows` |
| `format.userFormat` | `name` (default, account name only, plus a `Domain` label) or `domain\name` |
| `format.includeMessageForFileEvents` | Add the rendered Windows message to file events (off by default to keep rows short) |
| `logon.*` | Successful-logon filter for 4624 on all roles (§6.4) |
| `roleOptions.*` | Per-role noise controls and event lists (§6.4.1, §6.4.2) |
| `eventOverrides` | Technician additions and removals by channel and event ID; kept across agent upgrades |

Validation: source name 3–64 characters from letters, digits, `.`, `_`, and `-` (no spaces, commas, or colons); roles from the known list; port 1–65535; TLS only with TCP; batch size 1–10,000; flush interval 100–60,000 ms; queue 64–102,400 MB; override event IDs numeric; invalid files are rejected with a logged reason.

### 6.6 Protocol Behaviour

| Protocol | Behaviour | Use |
|---|---|---|
| TCP | Persistent connection, batching, reconnect with backoff, retry from queue | Default and recommended |
| UDP | Fire-and-forget, one message per datagram, kept under about 1,400 bytes | Only if a network path requires it; messages can be lost |
| TCP + TLS | Encrypted; needs a TLS listener on the collector | Recommended once available |

### 6.7 Agent Identity and Source Name

Each installation has two identifiers.

| Identifier | Set by | Purpose |
|---|---|---|
| **Source name** (`source.name`) | Technician (installer property, Settings application, or CLI) | Human-readable, unique name for the installation; used as the syslog hostname and the `Source` label |
| **Agent ID** | Agent, at first run (a GUID stored in `agent_state`) | Stable identity that survives renames and upgrades; reported in `agent_start` and `agent_heartbeat` |

Source name rules:

- 3–64 characters: letters, digits, `.`, `_`, and `-`. No spaces, commas, or colons, because the body is comma-separated and the name is also the syslog hostname.
- Compared case-insensitively, stored as typed.
- Suggested convention: `<CUSTOMER>-<SITE>-<ROLE><NN>`, for example `ACME-COL-DC01`, `ACME-GAL-FS01`, `ACME-COL-APP02`. The convention lets synalyze.net group servers by customer and site from the prefix.
- If no name is set, the machine name is used and `source.assigned` is `false`, so SYNALYZE can list servers that still need a proper name.

Uniqueness is enforced on the SYNALYZE side (§13.8), because the agent works with no backend: synalyze.net sees every source name and agent ID and flags two active agents using the same name.

Behaviour:

- With `hostnameMode: source`, the syslog HOSTNAME is the source name, so `remote_logs.hostname` is unique and technician-controlled, exactly like a Synology device name. The real machine name is reported as `Host` in agent messages.
- Renaming the source takes effect immediately and emits an `agent_config_changed` message. Older rows keep the old name, and the fleet registry links old and new names through the agent ID.
- Reinstalling with data removed creates a new agent ID. If the same source name is reused and the old agent is silent, the registry treats it as a replacement, not a conflict.

## 7. Message Format

### 7.1 Design Principle

Windows rows use the same **`Label: value, Label: value`** layout as the Synology rows (§4.2), so the techniques the SYNALYZE parser already uses (matching on fixed labels) carry over, and operators see consistent rows across both sources.

Because the collector stores only `%msg%`, and not the tag, everything SYNALYZE needs must be inside the body. Every Windows row starts with `Source: <unique name>, Agent: WinAgent`: `Source` is the technician-assigned installation name (§6.7), and `Agent: WinAgent` marks the row as coming from this agent.

### 7.2 Syslog Envelope

The agent sends an RFC 5424 header with no structured data (`-`). rsyslog stores `hostname`, `facility`, and `%msg%`.

```text
<PRI>1 TIMESTAMP HOSTNAME synalyze-winagent PID MSGID - BODY
```

Examples (header plus body):

```text
<132>1 2026-12-02T12:45:10.123Z ACME-COL-APP01 synalyze-winagent 4212 4625 - Source: ACME-COL-APP01, Agent: WinAgent, Event: logon_failed, User: jdoe, Domain: CORP, IP: 10.1.2.3, LogonType: 3, Channel: Security, EventID: 4625, Record: 98765, Level: AuditFailure, EventTime: 2026-12-02T12:45:10.123Z, Message: An account failed to log on.

<134>1 2026-12-02T12:46:02.481Z ACME-GAL-FS01 synalyze-winagent 4212 5145 - Source: ACME-GAL-FS01, Agent: WinAgent, Event: read, Path: /Accounts/2025/Report.xlsx, User: jsmith, Domain: CORP, IP: 192.168.1.50, Share: Accounts, Channel: Security, EventID: 5145, Record: 120344, EventTime: 2026-12-02T12:46:02.481Z

<132>1 2026-12-02T12:47:30.007Z ACME-COL-DC01 synalyze-winagent 4212 4740 - Source: ACME-COL-DC01, Agent: WinAgent, Event: account_locked, User: jdoe, Domain: CORP, Caller: PC-017, Channel: Security, EventID: 4740, Record: 884120, Level: AuditSuccess, EventTime: 2026-12-02T12:47:30.007Z, Message: A user account was locked out.
```

### 7.3 Body Contract (Agent to synalyze.net Parser)

```text
Source: <name>, Agent: WinAgent, Event: <name>, <event labels>, Channel: <ch>, EventID: <id>, Record: <rid>, Level: <lvl>, EventTime: <utc>, [Truncated: 1,] [Render: fallback,] Message: <text>
```

Rules:

- **Fixed order:** `Source`, `Agent`, `Event`, event-specific labels, then `Channel`, `EventID`, `Record`, `Level`, `EventTime`, optional `Truncated` and `Render`, and finally `Message`.
- Each label appears at most once. Missing values are omitted, never sent empty.
- `Message` is last because it is free text and can contain commas and colons.
- Values are not quoted or escaped. They can contain commas (as Synology paths can), so a parser matches up to the next known label.
- CR, LF, and tabs inside values are replaced with a single space.
- The body is versioned by this document; additions are new labels, never reordering. Add `ContractVersion: 1` to agent messages only if versioning becomes necessary.

| Label | Meaning |
|---|---|
| `Source` | Unique installation name assigned by the technician (§6.7); first label on every row |
| `Agent` | Always `WinAgent`; marks the row as coming from this agent |
| `Event` | Event name (table below) |
| `Path` | File path, built as `/<Share>/<relative path>` when `pathStyle` is `posix` |
| `File/Folder` | `File` or `Folder`, only when determinable |
| `User` | Account name (without domain when `userFormat` is `name`) |
| `Domain` | Account domain (when `userFormat` is `name`) |
| `IP` | Client or source address |
| `Share` | Share name (file events) |
| `LogonType` | Logon type (4624, 4625) |
| `Process` | Process name (4688) |
| `Service` | Service name (7045, 4697) |
| `Caller` | Calling computer name (4740) |
| `Channel`, `EventID`, `Record` | Windows channel, event ID, record ID |
| `Level` | `Critical`, `Error`, `Warning`, `Information`, `Verbose`, `AuditSuccess`, `AuditFailure` |
| `EventTime` | Event time in UTC, ISO 8601 with milliseconds |
| `Truncated` | `1` when the body was truncated |
| `Render` | `fallback` when the Windows message could not be rendered |
| `Message` | Rendered, flattened Windows message |

### 7.4 Event Names

| Event ID | `Event` value |
|---|---|
| 4624 | `logon_success` |
| 4625 | `logon_failed` |
| 4648 | `explicit_credentials` |
| 4672 | `special_privileges` |
| 4688 | `process_created` |
| 4697, 7045 | `service_installed` |
| 4719 | `audit_policy_changed` |
| 4720 / 4722 / 4725 / 4726 | `user_created` / `user_enabled` / `user_disabled` / `user_deleted` |
| 4723 / 4724 | `password_changed` / `password_reset` |
| 4728, 4732, 4756 | `group_member_added` |
| 4729, 4733, 4757 | `group_member_removed` |
| 4727, 4731, 4754 | `group_created` |
| 4740 | `account_locked` |
| 4767 | `account_unlocked` |
| 4738 | `user_changed` |
| 4741 / 4742 / 4743 | `computer_created` / `computer_changed` / `computer_deleted` |
| 5136 / 5137 / 5139 / 5141 | `directory_object_modified` / `directory_object_created` / `directory_object_moved` / `directory_object_deleted` |
| 4765 / 4766 | `sid_history_added` / `sid_history_failed` |
| 4794 | `dsrm_password_set` |
| 4768 / 4771 / 4776 | `kerberos_tgt` / `kerberos_preauth_failed` / `ntlm_validation` |
| 4769 | `kerberos_service_ticket` |
| 1102, 104 | `log_cleared` |
| 6005 / 6006 / 6008 | `eventlog_started` / `eventlog_stopped` / `unexpected_shutdown` |
| 4104 | `script_block` |
| 5145, 5140, 4663 | `read`, `write`, `delete`, or `permission_change` (§6.4.1) |
| 4670 | `permission_change` |
| Other IDs | `windows_event` |
| Agent messages | `agent_start`, `agent_heartbeat`, `agent_gap`, `agent_error`, `agent_stop`, `agent_test`, `agent_config_changed` (§10.1) |

### 7.5 Flattening and Rendering

- Flatten messages so rsyslog's control-character escaping never applies: replace CR, LF, and tabs with a single space and collapse repeated whitespace.
- Render the message with `FormatDescription()`. If it fails or returns nothing, build the message from the EventData fields, set `Render: fallback`, and still send the event.
- Never drop an event because rendering failed.
- Test across Windows Server versions and at least one non-English locale.
- File events omit `Message` unless `includeMessageForFileEvents` is true.

### 7.6 Framing and Size Limits

| Transport | Behaviour |
|---|---|
| TCP | Octet-counting framing (RFC 6587) by default; newline framing available. The body is a single line, so both are safe |
| UDP | One message per datagram, kept under about 1,400 bytes |

| Limit | Value |
|---|---|
| `maxBodyBytes` | Default 4,096 bytes |
| Truncation | `Message` is shortened first at a character boundary, then `Truncated: 1` is added; other labels are kept |
| Encoding | UTF-8; invalid sequences replaced |

Confirm the `message` column type (for example `TEXT` allows 65,535 bytes) and rsyslog's maximum message size, and set `maxBodyBytes` to fit.

### 7.7 Severity and Facility

| Windows level | Syslog severity |
|---|---|
| Critical (1) | 2 Critical |
| Error (2) | 3 Error |
| Warning (3) | 4 Warning |
| Information (4) / LogAlways (0) | 6 Informational |
| Verbose (5) | 7 Debug |
| Audit failure | 4 Warning |

The default facility is `local0` (16), so an informational event is `<134>` and an audit failure is `<132>`. The facility is configurable. Confirm whether synalyze.net treats the stored `facility` text specially.

### 7.8 Timestamp and Hostname

- The header timestamp and `EventTime` use the event's `TimeCreated` in UTC (`Z`). The collector's own timestamps are local time (UTC+05:30), so the parser converts `EventTime` for display.
- HOSTNAME is the source name by default (`hostnameMode`: `source`, `machine`, or `fqdn`) and becomes `remote_logs.hostname`. This gives every installation a unique, technician-controlled host name, like a Synology device name. The real machine name is reported as `Host` in agent messages.

## 8. Local Durable Queue

- SQLite with WAL mode.
- Unique event key `(channel, log_epoch, record_id)`.
- Maximum queue size in bytes and maximum event age.
- Drop policy for overflow, with a counter reported in heartbeats (§10.1).
- Retry counter per event.
- Quarantine table for malformed or repeatedly failing events.
- Enqueue and bookmark update in a single transaction.

### 8.1 Agent SQLite Schema

```sql
CREATE TABLE queue_events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  channel     TEXT NOT NULL,
  log_epoch   TEXT NOT NULL,
  record_id   INTEGER NOT NULL,
  payload     BLOB NOT NULL,
  created_at  TEXT NOT NULL,
  attempts    INTEGER NOT NULL DEFAULT 0,
  UNIQUE (channel, log_epoch, record_id)
);

CREATE TABLE bookmarks (
  channel      TEXT PRIMARY KEY,
  log_epoch    TEXT NOT NULL,
  bookmark_xml TEXT NOT NULL,
  updated_at   TEXT NOT NULL
);

CREATE TABLE quarantine_events (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  channel        TEXT NOT NULL,
  log_epoch      TEXT,
  record_id      INTEGER,
  payload        BLOB,
  reason         TEXT NOT NULL,
  attempts       INTEGER NOT NULL DEFAULT 0,
  quarantined_at TEXT NOT NULL
);

CREATE TABLE agent_state (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE INDEX ix_queue_created ON queue_events (created_at);
```

## 9. Reliability and Security

### 9.1 Reliability Requirements

| Requirement | Implementation |
|---|---|
| No event loss | Durable SQLite queue |
| No duplicate events | Unique key with log epoch; bookmarks committed with the queue |
| Network or collector outage | Queue locally, exponential backoff with jitter |
| High event volume | Batching, queue limits, optional events-per-second cap |
| Agent restart | Resume from saved bookmark |
| Corrupt queue | Quarantine, alert through a local log entry and heartbeat |
| Config change | Validate, apply, keep last good config on error |
| Log cleared or bookmark lost | New log epoch, `agent_gap` message |
| Oversized messages | Truncate and mark, never drop |
| Slow MySQL on the collector | rsyslog action queue (§13.2); agent keeps buffering on TCP backpressure |
| Many agents reconnecting at once (collector restart, power cut) | Random start-up delay, reconnect backoff with jitter, heartbeat jitter of about 10% |

### 9.2 Service Account and Permissions

| Option | Notes |
|---|---|
| `NT SERVICE\SynalyzeAgent` virtual account in **Event Log Readers** | Recommended default; reads Security, System, Application and most operational channels; installer adds the membership |
| Custom domain or managed service account | For sites that forbid virtual accounts; must be in Event Log Readers |
| `LocalSystem` | Simplest, highest privilege; installer option, not the default |

- Verify read access for each configured channel at startup and report unreadable channels in a local log entry and in the heartbeat.
- Test Sysmon and PowerShell operational channels explicitly, since channel ACLs can differ.
- The account needs write access to `%ProgramData%\SynalyzeAgent\` only.

### 9.3 Agent Security

- Outbound connections only; the agent opens no listening ports.
- `config.json` and `queue.db` are ACL-restricted to SYSTEM, Administrators, and the service account.
- No secrets are required in v1 (plain transport). If TLS with certificate pinning is enabled, only a public fingerprint or CA certificate is stored.
- Report configuration errors and tampering indicators in local logs and heartbeat messages.
- Sign every binary and the installer.

Because the collector accepts only plain TCP and UDP today, Security events cross the network unencrypted. Send them only over a private network or VPN until a TLS listener exists (§13.7).

## 10. Operations Without a Console

### 10.1 Agent-Generated Syslog Messages

The agent reports its own state through the same syslog path, using the same `Label: value` style and the `Source` and `Agent` labels, so synalyze.net can show agent health and a fleet list with no backend.

| `Event` | When | Example body |
|---|---|---|
| `agent_start` | Service starts | `Source: ACME-GAL-FS01, Agent: WinAgent, Event: agent_start, AgentId: 3f6c1b52-8a47-4d0e-9b21-7c5e0a1d4f90, Host: WIN-FS01, Version: 1.0.0, OS: Windows Server 2022, Roles: file_server, RoleMode: auto, SourceAssigned: true, ConfigHash: ab12cd` |
| `agent_heartbeat` | Every `heartbeat.intervalSeconds` | `Source: ACME-GAL-FS01, Agent: WinAgent, Event: agent_heartbeat, AgentId: 3f6c1b52-8a47-4d0e-9b21-7c5e0a1d4f90, Host: WIN-FS01, Version: 1.0.0, Roles: file_server, RoleMode: auto, SourceAssigned: true, Queue: 0, QueueBytes: 0, Sent: 15234, Failed: 0, Dropped: 0, Unreadable: none` |
| `agent_gap` | Log cleared, bookmark lost, or events dropped | `Source: ACME-GAL-FS01, Agent: WinAgent, Event: agent_gap, Reason: log_cleared, Channel: Security` |
| `agent_error` | Destination unreachable for a long time, config invalid, queue corruption | `Source: ACME-GAL-FS01, Agent: WinAgent, Event: agent_error, Code: queue_corrupt, Detail: ...` |
| `agent_stop` | Clean shutdown | `Source: ACME-GAL-FS01, Agent: WinAgent, Event: agent_stop, Reason: service_stop` |
| `agent_test` | `--send-test`, `--test-destination`, or the Settings application test | `Source: ACME-GAL-FS01, Agent: WinAgent, Event: agent_test, Marker: SYNALYZE-TEST-7f3a9c` |
| `agent_config_changed` | Settings saved or a CLI setting changed | `Source: ACME-GAL-FS01, Agent: WinAgent, Event: agent_config_changed, ChangedBy: CORP\tech1, Change: source=WIN-FS01->ACME-GAL-FS01; roles=auto->file_server` |

`Change` is the last label and is free text. `ChangedBy` is the Windows account that made the change, which gives SYNALYZE an audit trail for configuration edits.

synalyze.net can alert when an agent's heartbeat stops arriving (agent or server down), when `Dropped` rises, when `SourceAssigned` stays `false`, or when two agent IDs use the same source name.

### 10.2 Command-Line Tools

`SynalyzeAgent.exe` doubles as a CLI when run with arguments (it runs as a service only when started by the Service Control Manager).

| Command | Purpose |
|---|---|
| `--validate-config` | Check `config.json` and print errors |
| `--test-destination` | Agent-side connection test (below) |
| `--send-test` | Send one marker message and print the marker to search for in SYNALYZE |
| `--status` | Show service state, queue depth, last send time, last error, channel read status |
| `--diagnostics <file.zip>` | Bundle version, config (redacted), queue stats, recent logs, channel access results |
| `--show-config` | Print the effective configuration, roles in effect, and effective event list |
| `--set-source <name>` | Set the unique source name (validated) |
| `--set-roles <auto\|role[,role]>` | Set roles: `auto`, or one or more of `general_server`, `file_server`, `domain_controller` |
| `--detect-roles` | Show what auto-detection would choose, without changing anything |
| `--set-destination <host:port[/tcp\|udp]>` | Set the collector address |

Commands that change settings need an elevated prompt, validate with the same rules as the Settings application, and emit an `agent_config_changed` message. They give Server Core machines the same settings access as the Settings application.


`--test-destination` runs from the server itself, so it tests the real network path:

```text
> SynalyzeAgent.exe --test-destination
DNS           OK       10.0.0.50                    3 ms
TCP connect   OK       10.0.0.50:2100              12 ms
TLS           SKIPPED  tls disabled
Test message  SENT     marker=SYNALYZE-TEST-7f3a9c
Result: sent without error.
Confirm in SYNALYZE by searching for marker SYNALYZE-TEST-7f3a9c.
```

Syslog is one-way, so "sent without error" means written to the socket, not stored. Confirmation is the marker appearing in `remote_logs`. Exit codes: `0` success, `1` configuration error, `2` network failure, `3` TLS failure.

### 10.3 Local Logs

- Serilog file logs in `%ProgramData%\SynalyzeAgent\logs\` with rotation.
- A Windows Event Log source `SynalyzeAgent` records service start and stop, configuration errors, and long delivery failures.

### 10.4 Updates

Version 1 uses MSI upgrades through Group Policy, Intune, an RMM tool, or manual install. The installer preserves `config.json`, the queue, and bookmarks. A self-updater is a later option; if built, it must be signed and must verify package signatures.

### 10.5 Settings Application

`SynalyzeAgent.Settings.exe` is a small local Windows desktop application (WinForms or WPF on .NET, self-contained) that technicians use over RDP or at the console. It edits the same `config.json` the agent reads, so it needs no network port and no server.

| Page | Settings |
|---|---|
| Status | Service state with start, stop, and restart; version; source name; roles in effect; queue depth; last send time; last error; unreadable channels (read from `status.json`) |
| General | **Source name** (editable, validated, shows the naming convention, with a "use machine name" shortcut); **server roles** (Auto, or one or more of General server, File server, Domain controller); host name mode |
| Destination | Host, port, protocol, framing, TLS options; **Test connection** (the same steps as `--test-destination`, shown one by one); **Send test message** |
| Events | Effective event list for the chosen roles; toggles to include or exclude individual events (stored as `eventOverrides`); role options such as file-share ignore lists, coalescing window, domain controller options, and logon types |
| Advanced | Queue size and drop policy, batching, size limits, heartbeat interval |
| Diagnostics | Export the diagnostics bundle, open the log folder, show recent agent messages sent |

Behaviour:

- Runs elevated (UAC prompt); standard users cannot open or save settings.
- Validates with the same library as the agent and shows errors inline, so an invalid value cannot be saved.
- Saves atomically (write a temporary file, then replace). The agent reloads without a restart and keeps the last valid configuration if anything is wrong.
- Every saved change produces an `agent_config_changed` message with the Windows user who made it, plus a Windows Event Log entry.
- Warns while the source name is still the default machine name.
- Server Core has no desktop, so the CLI commands in §10.2 provide the same settings.
- A settings lock (extra PIN) is an optional later feature (§20).

## 11. Installer

Use a WiX Toolset MSI.

### 11.1 Requirements

- Install to `Program Files\Synalyze\SynalyzeAgent`.
- Install the Settings application with a Start Menu shortcut, "Synalyze Agent Settings".
- Register the Windows Service, startup type Automatic, with recovery actions.
- Default service account `NT SERVICE\SynalyzeAgent`, added to Event Log Readers; options for a custom account or LocalSystem.
- Write `config.json` from MSI properties (source name, roles, destination); do not overwrite an existing one on upgrade.
- Validate `SOURCE_NAME` and `ROLE` with the same rules as the Settings application and fail the install with a clear message if invalid.
- Silent install and uninstall.
- Upgrade support preserving config, queue, bookmarks, and agent ID.
- Uninstall option to keep or remove data.

### 11.2 MSI Properties

| Property | Purpose | Example |
|---|---|---|
| `DEST_HOST` | Collector host | `collector.synalyze.net` |
| `DEST_PORT` | Windows port on the collector | `2100` |
| `DEST_PROTOCOL` | `tcp` or `udp` | `tcp` |
| `SOURCE_NAME` | Unique installation name (§6.7). If omitted, the machine name is used and the installation is flagged as unassigned | `ACME-GAL-FS01` |
| `ROLE` | `auto` (default), or `general_server`, `file_server`, `domain_controller`, comma-separated for more than one | `auto` |
| `SERVICE_ACCOUNT` | Optional custom account | `CORP\svc-synalyze` |

### 11.3 Silent Install Examples

```bat
msiexec /i SynalyzeAgent.msi ^
  /qn ^
  DEST_HOST="collector.synalyze.net" ^
  DEST_PORT="2100" ^
  DEST_PROTOCOL="tcp" ^
  SOURCE_NAME="ACME-GAL-FS01" ^
  ROLE="file_server"
```

For many servers, an RMM or deployment script can build the name from a customer and site prefix plus the computer name:

```powershell
$customerSite = "ACME-GAL"
$name = ("$customerSite-" + $env:COMPUTERNAME).ToUpper() -replace '[^A-Z0-9._-]', '-'
msiexec /i SynalyzeAgent.msi /qn DEST_HOST="collector.synalyze.net" DEST_PORT="2100" `
  DEST_PROTOCOL="tcp" SOURCE_NAME="$name" ROLE="auto"
```

Technicians can rename the installation later in the Settings application.

## 12. Code Signing

Sign every shipped artifact: `SynalyzeAgent.exe`, all `.dll` files, the MSI, any helper executable, and PowerShell or batch deployment scripts.

| Option | Use |
|---|---|
| OV code-signing certificate | Sufficient for internal distribution |
| Azure Artifact Signing | Modern cloud-based alternative |
| Self-signed | Testing only |

- SHA-256 with timestamping on every release.
- Private keys in an HSM or secure signing service, never in source control.
- Verify signatures in CI before publishing.
- An EV certificate is optional here because the agent is not publicly distributed, but signing is still important since EDR tools scrutinise software that reads the Security log.

## 13. SYNALYZE-Side Work (Collector, Database, synalyze.net)

This is the larger part of the project.

### 13.1 Principle

Do not change the Synology path. Add a separate port, ruleset, and template for Windows, and extend the database additively.

### 13.2 New Windows Port and Ruleset

Choose an unused TCP port for Windows (`2100` is used as the example) and add an input and ruleset. The ruleset below also adds an action queue so a slow or unavailable MySQL does not block the receiver.

```properties
input(type="imtcp" port="2100" ruleset="tcp_win_2100")

ruleset(name="tcp_win_2100") {
    if $fromhost != '{{HOSTNAME}}' then {
        set $!port = "2100";
        action(type="ommysql" server="localhost" db="syslog_db"
               uid="<insert_only_user>" pwd="<from_secret_store>"
               template="SqlFormatWin"
               queue.type="LinkedList" queue.filename="win_db_q"
               queue.maxDiskSpace="1g" queue.saveOnShutdown="on"
               action.resumeRetryCount="-1")
        action(type="omfile" file="/var/log/remote_syslog.log")
    }
}
```

If UDP is also needed, add a UDP input and ruleset the same way.

At fleet scale, every agent holds a TCP connection to this input. Check rsyslog's `imtcp` session limit (`MaxSessions`; the documented default is low, around 200) and the operating system's file-descriptor limit, and size MySQL for the combined event rate. For example, 5,000 servers with a 5-minute heartbeat already produce about 17 messages per second before any event traffic. Consider a longer heartbeat interval at scale, and load-test with simulated agents (§15).

### 13.3 Optional Template and Table Extension

The current template stores only `received_at`, `hostname`, `facility`, `message`, `port`. Because the agent puts all fields in the message body, **the agent works with the current table with no change**. These additions make querying easier and keep event time even if the body parser is not used:

```sql
-- Review against the actual schema before running
ALTER TABLE remote_logs
  ADD COLUMN event_time DATETIME NULL AFTER received_at,
  ADD COLUMN severity   TINYINT  NULL AFTER facility,
  ADD COLUMN program    VARCHAR(64) NULL AFTER severity;

ALTER TABLE remote_logs
  ADD INDEX ix_remote_logs_host_time (hostname, received_at),
  ADD INDEX ix_remote_logs_port_time (port, received_at);
```

```properties
template(name="SqlFormatWin" type="string" option.sql="on"
  string="INSERT INTO remote_logs (received_at, event_time, hostname, facility, severity, program, message, port) VALUES ('%timegenerated:::date-mysql%', '%timereported:::date-mysql%', '%hostname%', '%syslogfacility-text%', %syslogseverity%, '%programname%', '%msg%', %$!port%)")
```

Check time zones: `received_at` uses the collector's local time (UTC+05:30 in the sample log) while `event_time` will be UTC from the agent. Normalise either by running the collector in UTC or by converting in the parser. If the new template is not adopted yet, create `SqlFormatWin` with the same columns as the existing `SqlFormat`.

### 13.4 synalyze.net Windows Parser

- Detect Windows rows by a body that starts with `Source: ` and contains `Agent: WinAgent` (or by `program = 'synalyze-winagent'` if the extra column is added). The tag is not stored, so the body labels are the reliable marker. Read `Source` as the installation name.
- Parse the `Label: value` fields per the contract in §7.3, matching on fixed labels and treating `Message` as the free-text remainder.
- Reuse the existing Synology file-activity views for Windows file events, since `Event`, `Path`, `User`, and `IP` share the same layout; handle the missing `Size` label.
- Use `EventTime` (not `received_at`) for event timelines.
- Parse `agent_*` events for an agent health page.
- Add golden-sample tests for each event ID in the starter set.

### 13.5 Windows Detections (Starter Ideas)

| Detection | Source events |
|---|---|
| Brute-force or password-spray attempts | Many 4625 from one source or against many accounts |
| Successful logon after repeated failures | 4624 following 4625 bursts |
| Account lockouts | 4740 |
| New account or account re-enabled | 4720, 4722 |
| Privileged group membership change | 4728, 4732, 4756 |
| Audit log cleared | 1102, 104 |
| Audit policy changed | 4719 |
| New service installed | 7045, 4697 |
| Suspicious process creation | 4688 with process rules |
| PowerShell script block activity | 4104 |
| Unexpected shutdown | 6008 |
| Mass deletion | Many `delete` events by one user in a short window |
| Mass read or copy | Large number of `read` events by one user or client IP |
| Ransomware-style activity | Bursts of `write` events across many files, or unusual new file extensions |
| Access outside working hours | File events outside a configured schedule |
| Unusual user or client on sensitive shares | New user or IP touching a sensitive share |
| Permission changes | `permission_change` events |
| Kerberos pre-authentication failure bursts (domain controllers) | 4771 |
| Account unlocked or password reset by an administrator | 4767, 4724 |
| New or changed privileged group membership (domain controllers) | 4728, 4732, 4756 with privileged groups |
| Directory object changes (GPOs, OUs, AdminSDHolder) | 5136, 5137, 5141 |
| New computer account | 4741 |
| SID history added | 4765 |
| DSRM password set | 4794 |
| Agent silent (heartbeat missing) | `agent_heartbeat` absent |
| Agent dropping events | `agent_heartbeat` `Dropped` rising or `agent_gap` |

### 13.6 Collector Hardening

- Use a dedicated MySQL user with `INSERT` permission on `remote_logs` only, instead of a general `Admin` account, and keep its password out of plain-text configs where possible.
- Rotate any credential that has been pasted into chats, tickets, or documents.
- Restrict the Windows port to known source addresses with a firewall or security group.
- Add log rotation for `/var/log/remote_syslog.log`, since Windows volume is higher than NAS logs.
- Plan retention and purge for `remote_logs` (and indexes, possibly partitioning by `received_at`) because Windows logs will grow the table faster.

### 13.7 Optional TLS Listener

When ready, add one TLS TCP listener on the collector (for example port `6514`) with a server certificate, using rsyslog's GnuTLS driver on that input only so the existing plain inputs are unaffected. The agent verifies the server certificate (CA or pinned fingerprint). Client certificates are not needed in v1. Confirm the exact per-input TLS parameters against the deployed rsyslog version.

### 13.8 Fleet Registry for Thousands of Servers

With thousands of installations, synalyze.net needs a registry built from the agents' own `agent_start` and `agent_heartbeat` messages (no separate backend).

```sql
-- Review against the actual schema before running
CREATE TABLE windows_agents (
  agent_id        CHAR(36)     PRIMARY KEY,
  source_name     VARCHAR(64)  NOT NULL,
  machine_name    VARCHAR(255),
  roles           VARCHAR(128),
  role_mode       VARCHAR(8),
  source_assigned TINYINT(1)   NOT NULL DEFAULT 0,
  agent_version   VARCHAR(32),
  os_version      VARCHAR(64),
  first_seen      DATETIME     NOT NULL,
  last_heartbeat  DATETIME     NOT NULL,
  last_event_at   DATETIME     NULL,
  KEY ix_windows_agents_source (source_name),
  KEY ix_windows_agents_heartbeat (last_heartbeat)
);
```

Features:

- **Fleet list** with filters by customer or site (from the source name prefix), role, version, operating system, and last heartbeat.
- **Duplicate detection:** two active agent IDs using the same source name raise an alert; an old silent agent with the same name is treated as a replacement.
- **Unassigned list:** servers whose heartbeat says `SourceAssigned: false`, as a to-do list for technicians.
- **Rename tracking:** the agent ID links old and new source names, and `agent_config_changed` messages show who renamed what.
- **Version distribution** to plan upgrades.
- **Silent agents:** no heartbeat for more than 10 minutes (adjust at scale).
- **Role changes:** a server whose roles differ from its previous heartbeat.

## 14. Repository Structure

```text
synalyze-windows-agent/
├─ plan.md
├─ README.md
├─ LICENSE
├─ .editorconfig
├─ .gitignore
├─ Directory.Build.props
├─ Directory.Packages.props
├─ global.json
├─ SynalyzeWinAgent.sln
│
├─ src/
│  └─ Agent/
│     ├─ Synalyze.WinAgent.Service/
│     ├─ Synalyze.WinAgent.Core/
│     ├─ Synalyze.WinAgent.EventReading/
│     ├─ Synalyze.WinAgent.Filtering/
│     ├─ Synalyze.WinAgent.Syslog/
│     ├─ Synalyze.WinAgent.Queue/
│     ├─ Synalyze.WinAgent.Health/
│     ├─ Synalyze.WinAgent.Config/
│     ├─ Synalyze.WinAgent.Roles/
│     ├─ Synalyze.WinAgent.Settings/
│     └─ Synalyze.WinAgent.Cli/
│
├─ installer/
│  ├─ wix/
│  └─ scripts/
│
├─ deploy/
│  └─ rsyslog/
│     ├─ windows-ruleset.conf
│     └─ windows-template.conf
│
├─ db/
│  └─ remote_logs_windows.sql
│
├─ tests/
│  ├─ Agent.UnitTests/
│  ├─ Agent.IntegrationTests/
│  ├─ Collector.IntegrationTests/
│  ├─ Load.Tests/
│  └─ samples/                # golden event and message samples shared with synalyze.net
│
├─ docs/
│  ├─ architecture.md
│  ├─ message-contract.md
│  ├─ server-roles.md
│  ├─ source-naming.md
│  ├─ runbook.md
│  └─ event-field-mapping.md
│
├─ tools/
│  ├─ sign.ps1
│  └─ generate-test-events.ps1
│
└─ .github/
   └─ workflows/
      ├─ ci.yml
      ├─ release.yml
      └─ security-scan.yml
```

### 14.1 Agent Projects

```text
src/Agent/
├─ Synalyze.WinAgent.Service/       Program.cs, Worker.cs, appsettings
├─ Synalyze.WinAgent.Core/          Abstractions, models, pipeline
│  ├─ Abstractions/                 IEventReader, IEventFilter, IEventQueue, ISyslogSender, IBookmarkStore
│  ├─ Models/                       WindowsEventRecord, AgentConfig, DestinationOptions
│  └─ Pipeline/                     LogPipeline, PipelineOptions
├─ Synalyze.WinAgent.EventReading/  WindowsEventReader, EventQueryFactory, BookmarkStore, LogEpochProvider, ChannelAccessChecker
├─ Synalyze.WinAgent.Filtering/     FilterEngine, FilterRule, FilterEvaluator
├─ Synalyze.WinAgent.Syslog/        Rfc5424Formatter, BodyBuilder, MessageFlattener, OctetCountingFramer, SeverityMapper,
│                                   SyslogTcpSender, SyslogTlsSender, SyslogUdpSender, ConnectionTester
├─ Synalyze.WinAgent.Queue/         SqliteEventQueue, QueueOptions, QueueMaintenanceService
├─ Synalyze.WinAgent.Health/        HeartbeatService, AgentMessageBuilder, MetricsCollector, DiagnosticsBundler
├─ Synalyze.WinAgent.Config/        ConfigModel, ConfigValidator, SourceNameValidator, ConfigWriter (atomic), shared by Service, Cli, and Settings
├─ Synalyze.WinAgent.Roles/         RoleProfiles, RoleDetector, EventOverrideResolver, RoleOptions
├─ Synalyze.WinAgent.Settings/      Settings application (pages: Status, General, Destination, Events, Advanced, Diagnostics), StatusReader
└─ Synalyze.WinAgent.Cli/           CommandLine handlers (validate-config, test-destination, send-test, status, diagnostics, show-config, set-source, set-roles, detect-roles, set-destination)
```

## 15. Testing Strategy

| Test type | Scope | Tools |
|---|---|---|
| Unit tests | Filters, formatter, flattening, escaping, framing, severity, truncation, queue, bookmarks, config validation | xUnit |
| Integration tests | Agent to an rsyslog container using a copy of the SYNALYZE Windows ruleset, writing to MySQL | Testcontainers |
| Parser tests | Golden message samples through the synalyze.net Windows parser | Shared samples |
| Chaos tests | Collector down, network cut, agent restart, MySQL slow or down | Custom scripts |
| Load tests | 1,000–5,000 events per second sustained, burst handling | Custom generator |
| Compatibility tests | Supported Windows Server versions and locales | Test VMs |
| Installer tests | Install, upgrade, rollback, uninstall, service account setup | Automated VM tests |

### 15.1 Acceptance Tests

- No duplicate events after agent restart.
- No event loss during a one-hour collector outage.
- Events arrive in order after recovery, and `EventTime` shows true event time.
- Multi-line Windows messages arrive as one clean line with no `#012` sequences.
- Multibyte UTF-8 text survives octet-counted framing.
- Messages over the limit are truncated at `Message` and marked with `Truncated: 1`, not dropped.
- Values containing commas, `"`, and `\` round-trip correctly through the body contract and the MySQL insert.
- A file read on a share produces `Event: read` with `Path`, `User`, and `IP` in the same layout as a Synology row, and the existing parser handles it.
- Repeated events for the same user, path, action, and IP inside the coalescing window produce one message.
- Ignored shares, name patterns (`~$*`, `.tmp`, `.lnk`), and machine accounts produce no file messages.
- Paths follow the configured `pathStyle` and start with the share name.
- Each role, and each combination of roles, produces the expected effective event list, and `eventOverrides` survive an agent upgrade.
- Auto role detection returns `domain_controller`, `file_server`, and `general_server` on matching test servers, and manual mode overrides it.
- A domain controller with default options sends no machine-account logons and no service tickets.
- The source name validator rejects spaces, commas, colons, and names outside 3–64 characters, in the Settings application, the CLI, and the installer.
- With `hostnameMode: source`, `remote_logs.hostname` equals the source name; changing it takes effect without a restart and sends `agent_config_changed`.
- The Settings application requires elevation, saves atomically, and cannot save an invalid value; the CLI `--set-source` and `--set-roles` produce the same configuration.
- The fleet registry flags two active agents with the same source name, and does not flag a replacement once the old agent is silent.
- 1,000 simulated agents started together spread their connections and heartbeats, and the collector stays within its connection limits.
- Clearing the Security log produces a new log epoch, an `agent_gap` message, and no suppression of new events with reused record IDs.
- A lost or invalid bookmark recovers without crashing and reports a gap.
- A crash between enqueue and bookmark update neither loses nor duplicates events.
- `--test-destination` reports the correct failing step for DNS failure, closed port, and (when enabled) TLS errors.
- The service account can read each configured channel, and unreadable channels are reported.
- A heartbeat arrives at the configured interval and stops when the service stops.
- An invalid `config.json` keeps the last good configuration.
- The Synology ports and rulesets behave exactly as before after the collector changes.

## 16. Monitoring

### 16.1 Agent Metrics (Carried in Heartbeats and `--status`)

- Events read, filtered, sent, failed, dropped.
- Queue depth and bytes.
- Send latency and reconnect count.
- Last successful send time and last error.
- Channels that cannot be read.
- Log-cleared and bookmark-lost occurrences.

### 16.2 Alerts (Configured in synalyze.net)

| Alert | Condition |
|---|---|
| Agent silent | No heartbeat for more than 10 minutes |
| Events dropped | `Dropped` increasing or `agent_gap` received |
| Queue growing | Queue depth rising across heartbeats |
| Destination errors | `agent_error` for delivery failure |
| Security log cleared | Any 1102 |
| Unexpected shutdown | Any 6008 |
| Duplicate source name | Two active agent IDs with the same `Source` |
| Unassigned source name | `SourceAssigned: false` for more than an agreed number of days |
| Role changed | `Roles` differs from the previous heartbeat |

### 16.3 Collector Metrics

- Messages per second per port.
- rsyslog action queue depth for the Windows ruleset.
- MySQL insert latency and errors.
- Disk usage for `remote_syslog.log` and the database.

## 17. Implementation Phases

| Phase | Duration | Deliverables |
|---|---|---|
| Phase 0: Confirm and decide | 1 week | Confirm collector inputs and rulesets, `message` column size, how synalyze.net identifies message types (the tag is not stored), Windows port, source naming convention, role event lists, TLS yes or no, supported Windows Server versions, collector connection capacity; lightweight threat model; start signing certificate procurement |
| Phase 1: Agent core | 4–5 weeks | Event reader, bookmarks and log epoch, filters (including EventData filters), role profiles and auto-detect, source name and agent ID, formatter and body contract, flattening, framing, SQLite queue, TCP and UDP sender, service host, shared config library, CLI |
| Phase 2: SYNALYZE side | 2–3 weeks | Windows port, ruleset and template, optional table changes, Windows parser, fleet registry (sources, duplicates, unassigned, versions), first detections for each role, agent health page, collector capacity changes |
| Phase 3: Installer, Settings application, operations | 3 weeks | MSI with `SOURCE_NAME` and `ROLE`, signing pipeline, Settings application, silent install and upgrades, service account setup, heartbeat and config-change messages, diagnostics bundle, optional TLS listener |
| Phase 4: Hardening and pilot | 2 weeks | Load, chaos, and compatibility testing with each role (including domain controller volume); pilot on a few servers of each role; tune filters |
| Phase 5: Rollout | 1–2 weeks | Documentation, technician guide (naming and Settings), runbook, RMM deployment scripts, support handover |

Estimated total: about 13–16 weeks for one or two developers. Phases 1 and 2 can run in parallel once the message contract in §7 is agreed, and the Settings application can start once the configuration model in §6.5 is stable.

## 18. Risks and Mitigations

| Risk | Mitigation |
|---|---|
| Event loss during outage | Durable local queue; collector action queue |
| Duplicate events | Unique key with log epoch; bookmarks committed with the queue |
| Log cleared or bookmark lost | New log epoch, `agent_gap` message, detection in synalyze.net |
| Structured fields lost in storage | Self-contained `Label: value` body; optional extra columns |
| Wrong event times after replays | `EventTime` in body; optional `event_time` column |
| Plain-text transport of Security events | Private network or VPN; restrict source addresses; optional TLS listener |
| Message too long for the `message` column | Confirm column size; `maxBodyBytes`; truncate and mark |
| MySQL slowness blocks the collector | rsyslog action queue on the Windows ruleset |
| Windows logs overwhelm `remote_logs` | Indexes, retention and purge, partitioning, log rotation |
| Agent flagged by EDR | Code signing; publisher allowlisting |
| Event message rendering fails on some locales | Fallback to EventData fields; `render=fallback`; locale testing |
| Insufficient service account rights | Event Log Readers by default; startup channel checks; heartbeat reporting |
| Parser and agent drift apart | Versioned body contract; shared golden samples in `tests/samples` |
| Credentials exposed in configs or chats | Insert-only MySQL user; rotate exposed credentials; secret store |
| File-access auditing not enabled on servers | Document required audit policy and SACLs; verify on each pilot server |
| File-activity volume far above NAS volume | Coalescing, ignore lists, per-share scope, events-per-second cap, retention and purge |
| Windows file events are less precise than Synology (no size, create vs write) | Document differences; keep the vocabulary shared; refine in later versions |
| Existing Synology ingestion disturbed | Separate port, ruleset, and template; regression check in acceptance tests |
| Scope creep back toward a console | Fixed v1 scope; revisit central management only after the pilot |
| Duplicate or mistyped source names | Validation in Settings, CLI, and installer; naming convention; duplicate detection and unassigned list in the fleet registry; agent ID for stable identity |
| Technician leaves the default name | `SourceAssigned: false` is reported and listed in synalyze.net |
| Wrong role chosen or detected | Auto-detect with manual override; roles and event-list hash in heartbeats; pilot each role |
| Domain controller volume swamps the collector | Logon-type and machine-account filters, 4769 off by default, per-role load testing |
| Thousands of persistent TCP connections exceed collector limits | Raise `imtcp` session limits and file-descriptor limits, jittered reconnects, test with simulated agents |
| Renaming a source breaks history continuity | Agent ID links old and new names; `agent_config_changed` marks the change |
| Settings changed without an audit trail | `agent_config_changed` messages with the Windows user, plus a Windows Event Log entry |

## 19. Security Checklist

- [ ] All binaries and the installer are signed and timestamped.
- [ ] Agent opens no listening ports.
- [ ] `config.json` and `queue.db` are ACL-restricted.
- [ ] The Settings application requires elevation and cannot be used by standard users.
- [ ] Source name validation is enforced by the Settings application, the CLI, and the installer.
- [ ] Configuration changes emit `agent_config_changed` messages.
- [ ] Collector connection limits are sized for the full fleet.
- [ ] Service account is least-privilege (Event Log Readers) and channel access is verified.
- [ ] Windows port is restricted to known source addresses.
- [ ] Logs travel over a private network or VPN, or the TLS listener is enabled.
- [ ] Collector uses an insert-only MySQL user; exposed credentials are rotated.
- [ ] Maximum body size is enforced on the agent and fits the database column.
- [ ] Synology ingestion regression test passes after collector changes.
- [ ] Dependency scanning passes and an SBOM is produced.
- [ ] Install, upgrade, and uninstall are tested, including data preservation.
- [ ] Runbook covers agent offline, queue full, and collector unreachable.

## 20. Open Items

| # | Item | Notes |
|---|---|---|
| 1 | Confirm `remote_logs.message` holds only the text after the tag (starting `Event: ...`, possibly with a leading space), and how synalyze.net identifies message types | The tag (for example `WinFileService`) is not stored by the current template |
| 2 | `message` column type and size | Sets `maxBodyBytes` |
| 3 | Windows port number and whether UDP is needed | Example uses TCP 2100 |
| 4 | Do any rulesets for the listed inputs (512–517) differ from the shown 520/521 rulesets | Confirm every input has a matching ruleset |
| 5 | Is a TLS listener wanted in v1 | Otherwise plan for private network or VPN |
| 6 | Facility handling in synalyze.net | Default `local0` |
| 7 | Who installs the agent and how | Active Solutions staff, customer admins, or RMM |
| 8 | Supported Windows Server versions | Check against the chosen .NET LTS |
| 9 | Time zone handling in the database and parser | Sample log shows collector time at UTC+05:30; agent times are UTC |
| 10 | Role presets: confirm the event lists for general, file, and domain controller servers | All three roles are in scope; technicians choose in Settings; auto-detect is the default |
| 11 | Who enables and maintains file-share auditing | Audit policy and SACLs are set outside the agent |
| 12 | Is the normalised style acceptable to synalyze.net | Posix-style paths starting with the share name, account name without domain, and no `Size` label |
| 13 | Source naming convention | Customer code and site code format, for example `<CUSTOMER>-<SITE>-<ROLE><NN>` |
| 14 | Where source names are registered and who resolves duplicates | Proposed: the synalyze.net fleet registry (§13.8) |
| 15 | Extra protection for the Settings application | Elevation only, or an additional PIN |
| 16 | Server Core support | CLI only, or also require Desktop Experience |
| 17 | Heartbeat interval at scale | 5 minutes gives about 17 messages per second per 5,000 servers |
| 18 | Collector connection capacity | `imtcp` session limit and file-descriptor limits for thousands of agents |

## 21. Final Recommended Stack

```text
C#
+ modern .NET LTS (self-contained)
+ .NET Worker Service
+ EventLogWatcher / EventLogReader with bookmarks
+ SQLite durable queue
+ single-line RFC 5424 syslog with a Synology-style `Label: value` body (`Source: <unique name>, Agent: WinAgent` contract)
+ TCP (default) / UDP / optional TLS sender, octet-counting framing
+ local JSON config with server role profiles (general, file server, domain controller)
+ technician-assigned unique source name plus a stable agent ID
+ local Settings application (WinForms or WPF), CLI tools, heartbeat messages
+ WiX MSI installer
+ Authenticode code signing
+ existing rsyslog collector with a dedicated Windows port and ruleset
+ existing MySQL remote_logs (optionally extended)
+ Windows parser and detections in synalyze.net
```

This gives SYNALYZE Windows Server coverage alongside Synology NAS, using the ingestion path it already runs, with no hosted components to operate.
