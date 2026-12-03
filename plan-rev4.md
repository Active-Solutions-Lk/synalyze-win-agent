# Implementation Plan: SYNALYZE Windows Agent

**Revision 4.0** — Agent-only implementation plan scoped strictly to `WIN-AGENT/`.  
Previous plan `plan.md` (Revision 3.1) is preserved untouched for reference.

---

## 1. Core Constraints & Boundaries

1. **`COLLECTOR/` is strictly read-only:** Nothing in `COLLECTOR/` (`50-mysql.conf`, `bypass_activation.sh`, `db_schema/syslog_db.sql`, `permissions/`, `api/`) will be edited. The Windows Agent adapts 100% to the collector as it runs today.
2. **All implementation lives inside `WIN-AGENT/`:** All C# projects, tests, WiX MSI packaging, signing/test scripts, docs, and CI workflows live inside `WIN-AGENT/`. No files that conflict with or mutate `COLLECTOR/` are added.
3. **No hardcoded destination port or host:** `destination.host`, `destination.port`, and `destination.protocol` are never hardcoded in source code, default config templates, or installer defaults. Technicians enter them in the Settings application (`SynalyzeAgent.Settings.exe`), via CLI (`--set-destination`), or via MSI install properties (`DEST_HOST`, `DEST_PORT`, `DEST_PROTOCOL`).
4. **External `synalyze.net` scope:** The `synalyze.net` web/analyzer parser, detections, and fleet registry live in a separate codebase outside this workspace. `WIN-AGENT/` provides the exact message contract (`docs/message-contract.md`) and golden samples (`tests/samples/`) for `synalyze.net` integration.

---

## 2. Collector Compatibility Contract (Verified Against `COLLECTOR/` As-Is)

From inspecting `COLLECTOR/50-mysql.conf`, `COLLECTOR/bypass_activation.sh`, and `COLLECTOR/db_schema/syslog_db.sql`:

| Collector Characteristic | Verified Fact | Agent Adaptation |
|---|---|---|
| **Listening inputs** | UDP `514`, `2000–2100`; TCP `512, 513, 515–521`. No TLS listener today. | `destination.host`, `destination.port` (`1–65535`), and `destination.protocol` (`tcp`/`udp`) are entered by the technician in Settings/CLI/MSI — never assumed or hardcoded (note UDP `2100` is already bound in `50-mysql.conf`). |
| **Database table (`syslog_db.remote_logs`)** | Columns: `id (int PK)`, `received_at (datetime)`, `hostname (varchar 255)`, `facility (varchar 50)`, `message (text, utf8mb4)`, `port (int)`. No secondary indexes. | Put unique installation `Source` in syslog `HOSTNAME` (`hostnameMode: "source"`) and embed all metadata (`Source`, `Agent: WinAgent`, `Event`, `EventTime`, etc.) in `message`. |
| **Message storage & encoding** | `%msg%` only (syslog tag is dropped). `message` is `TEXT` (`utf8mb4`, 65,535 bytes max). Real NAS data includes multi-byte UTF-8 paths. | Self-contained single-line `Label: value, Label: value` body starting with `Source: <name>, Agent: WinAgent`. Enforce `maxBodyBytes` by **UTF-8 byte count** (`Encoding.UTF8.GetByteCount`), not character length. |
| **Collector queuing & `imtcp` limits** | `50-mysql.conf` writes directly via `ommysql` with no rsyslog action disk queue, and `imtcp` defaults to low `MaxSessions` (~200). | Agent provides durable SQLite WAL buffering, exponential backoff with jitter, rate limiting (`maxEventsPerSecond`), and a configurable TCP `connectionMode` (`persistent` or `onDemand` with `idleDisconnectSeconds`) to avoid exhausting `imtcp` sessions at fleet scale. |
| **Timestamps** | `received_at` uses collector local time (`timegenerated`). | Always send UTC ISO-8601 with milliseconds in syslog header and `EventTime` in the body. |

---

## 3. Technology Stack

| Layer | Choice | Notes |
|---|---|---|
| **Language & Runtime** | C# / `.NET 8.0 LTS` (`net8.0-windows` / `net8.0`) | Matches installed `.NET SDK 8.0.422`. Target OS: Windows Server 2016, 2019, 2022, 2025 (plus Windows 10/11 for dev). |
| **Service + CLI Host** | `SynalyzeAgent.exe` (`<OutputType>Exe</OutputType>`) | Runs as a Windows Service (`UseWindowsService()`) when started by SCM with no args, and as a console CLI when invoked with arguments (full Server Core parity). |
| **Settings UI** | `SynalyzeAgent.Settings.exe` (WinForms, `.NET 8`) | Lightweight, UAC-elevated (`requireAdministrator`), shares the same self-contained publish folder as `SynalyzeAgent.exe` so runtime DLLs are not duplicated. |
| **Event Log Reading** | `System.Diagnostics.Eventing.Reader` (`EventLogWatcher`, `EventLogReader`, `EventBookmark`) | Real-time subscription + bookmark catch-up. |
| **Durable Queue** | SQLite via `Microsoft.Data.Sqlite` (WAL mode) | Single-file durable queue + bookmarks + quarantine + agent state. |
| **Logging** | `Serilog` (rolling file in `%ProgramData%\SynalyzeAgent\logs\`) + Windows Event Log source `SynalyzeAgent` | Event source registered during MSI installation (requires Admin). |
| **Installer** | WiX Toolset v4/v5 (`WixToolset.Sdk`) | MSI installing service, Settings UI, Start Menu shortcut, and Event Log Readers permission. |
| **Signing** | `signtool.exe` (Authenticode SHA-256 + RFC 3161 timestamp) | Signs all `Synalyze*.exe`, `Synalyze.*.dll`, scripts, and `.msi`. |
| **Testing** | `xUnit` | Unit tests run locally via `dotnet test`; Docker-based collector tests run where Docker is available. |

---

## 4. Architecture & Design Fixes (Over `plan.md` Rev 3.1)

### 4.1 Unconfigured Destination State (No Hardcoded Port)
Because `destination.host` and `destination.port` are supplied by the technician and never hardcoded:
- A fresh `config.json` (when MSI properties are omitted) initializes `destination.host` = `""`, `destination.port` = `null`, `destination.protocol` = `"tcp"`.
- **Config validation separates two states:**
  1. **Unconfigured (`IsDestinationConfigured == false`):** `host` is empty or `port` is `null`. Valid to save/load as an initial state; the service starts cleanly, sets `SenderState = NeedsConfiguration` in `status.json`, logs an informational warning, and buffers or waits without attempting any network connection. Once the technician enters host + port in Settings or CLI and saves, the service immediately begins sending.
  2. **Invalid (`port` provided outside `1..65535`, invalid `host`, invalid `source.name`, invalid `roles`):** Rejected by `ConfigValidator` in Settings UI, CLI, and service reload (service keeps last-known-good config in memory and emits `agent_error`).

### 4.2 Atomic Pipeline, Bookmarks & Coalescing Safety
Corrected pipeline order:
```text
EventLogWatcher / EventLogReader
  -> Filter Engine (Channel, EventId, Level, LogonType, EventData, Ignore patterns)
  -> Enricher (EventData extraction, FormatDescription + fallback)
  -> Coalescer (optional per-role window for file_server events)
  -> Formatter (Single-line RFC 5424 + Label: value body, UTF-8 byte-safe truncation)
  -> SQLite Transaction: Insert into queue_events + Update bookmarks (watermark-safe)
  -> Sender (TCP persistent/onDemand, UDP, optional TLS) with exponential backoff + jitter
```
- **Coalescing + Bookmark Watermark Rule:** If a channel has events waiting in the in-memory coalesce window (e.g., `2s` on `Security`), the channel's persisted `bookmarks` row only advances up to the `RecordId` immediately preceding the oldest un-flushed coalesced record. On graceful shutdown (`StopAsync`), all pending coalesced records are flushed to SQLite before exit. This prevents losing events on crash when file events and security events share the `Security` channel.

### 4.3 Reliable `log_epoch` Tracking
Do not rely on `.evtx` NTFS file creation timestamps (which often remain unchanged when `ClearEventLog` / `wevtutil cl` clears a log in-place):
- Store `(log_epoch INTEGER, last_record_id INTEGER, bookmark_xml TEXT)` per channel in SQLite `bookmarks`.
- Increment `log_epoch` and emit `agent_gap` (`Reason: log_cleared` or `Reason: bookmark_invalid`) whenever:
  1. Event ID `1102` (`Security`) or `104` (`System`) is observed, OR
  2. An incoming event has `RecordId <= last_record_id`, OR
  3. Loading the saved `EventBookmark` fails / misses records (with `OldestRecordNumber` check).

### 4.4 File-Server Preset (`file_server`) & Event Normalization
- **Default `file_server` event IDs:** `[5145, 4670]` (plus `5140` optional, `4663` **opt-in** via `roleOptions.file_server.includeObjectAccess4663: false`).
  - *Why:* `5145` carries `ShareName`, `RelativeTargetName`, `SubjectUserName`, and `IpAddress`. `4663` carries local disk paths (`D:\...`) without `ShareName` or `IpAddress`, so enabling both by default doubles volume and breaks coalescing (`(user, path, action, ip)`). When `4663` is opted in, resolve local drive paths to `/Share/...` using local SMB share mappings where possible.
- **Path & Edge-Case Handling:**
  - Strip `\\*\` prefix from `5145` `ShareName`; map `RelativeTargetName == "\\"` to `/<Share>/`.
  - Map `AccessMask` / `AccessList` to `read`, `write`, `delete`, `permission_change` (matching Synology vocabulary).
  - Include `File/Folder` only when determinable; omit otherwise. Omit `Size` and `Message` for file events by default (`includeMessageForFileEvents: false`).
- **Auto Role Detection (`NT SERVICE\SynalyzeAgent`-safe):**
  - `domain_controller`: Check OS product type (`VER_NT_DOMAIN_CONTROLLER` via Win32 `GetVersionEx`/Registry `HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions\ProductType == "LanmanNT"`).
  - `file_server`: Enumerate shares via Win32 `NetShareEnum` (level 1) or `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares` (avoids WMI `MSFT_SmbShare` permission failures under virtual service accounts), ignoring `ADMIN$`, `C$`..`Z$`, `IPC$`, `print$`, `NETLOGON`, `SYSVOL`.
  - Otherwise `general_server`.

### 4.5 Cross-Process `agent_config_changed` Audit Trail
`SynalyzeAgent.Settings.exe` and CLI `--set-*` run as an elevated administrator, whereas the service runs as `NT SERVICE\SynalyzeAgent` and holds SQLite WAL locks on `queue.db`.
- Settings UI and CLI **never** open `queue.db` directly.
- On save, they:
  1. Atomically write `config.json` (write temp file + `File.Replace` / `File.Move(..., overwrite: true)`).
  2. Write a pending audit record `%ProgramData%\SynalyzeAgent\config-change.pending.json` containing `changedBy` (`DOMAIN\user`), `changeSummary` (diff of changed fields), and `timestampUtc`.
  3. Signal/wait or let `FileSystemWatcher` in the service reload `config.json`, consume the pending audit record, and enqueue `agent_config_changed` into SQLite durably.

### 4.6 Localization & Installer Hardening
- **Event Log Readers SID:** Installer and setup scripts must resolve the built-in `Event Log Readers` group by well-known SID **`S-1-5-32-573`**, never by English display name, so installation succeeds on non-English Windows Server editions.
- **Event Source Registration:** MSI creates the `SynalyzeAgent` event source under `Application` during install/uninstall (Admin context).
- **ACL Protection:** `%ProgramData%\SynalyzeAgent\` restricted to `SYSTEM`, `Administrators`, and `NT SERVICE\SynalyzeAgent` (with `config.json` and pending-audit readable/writable by Administrators + Service, and `queue.db` owned by Service + Administrators/SYSTEM).

---

## 5. Configuration Schema (`%ProgramData%\SynalyzeAgent\config.json`)

```json
{
  "source": {
    "name": "WIN-SERVER01",
    "assigned": false
  },
  "roles": {
    "mode": "auto",
    "selected": []
  },
  "hostnameMode": "source",
  "initialPosition": "now",
  "destination": {
    "host": "",
    "port": null,
    "protocol": "tcp",
    "framing": "octet",
    "facility": "local0",
    "connectionMode": "persistent",
    "idleDisconnectSeconds": 60,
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
      "eventIds": [5145, 4670],
      "includeObjectAccess4663": false,
      "includeShareAccess5140": false,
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
    "include": [],
    "exclude": []
  },
  "heartbeat": {
    "enabled": true,
    "intervalSeconds": 300
  }
}
```

Key validation rules (`ConfigValidator`, shared by Service, CLI, Settings UI, and MSI verification):
- `source.name`: 3–64 chars matching `^[A-Za-z0-9._-]+$` (no spaces, commas, or colons).
- `destination.host`: non-empty valid hostname or IPv4/IPv6 when configured.
- `destination.port`: `1–65535` when configured (`null` allowed only in initial unconfigured state; Settings UI & `--set-destination` require `1–65535`).
- `destination.protocol`: `tcp` or `udp`.
- `destination.framing`: `octet` or `newline` (TCP only).
- `destination.tls.enabled`: allowed only when `protocol == "tcp"`.
- `limits.maxBodyBytes`: `512–65535` (enforced via UTF-8 byte count; UDP sender also clamps datagrams to `<= 1400` UTF-8 bytes).

---

## 6. Repository Structure Inside `WIN-AGENT/`

```text
WIN-AGENT/
├─ plan.md                                 (Revision 3.1 — untouched)
├─ plan-rev4.md                            (this plan)
├─ README.md
├─ .editorconfig
├─ .gitignore
├─ Directory.Build.props                   (central TFMs, nullable, analyzers, version)
├─ Directory.Packages.props                (central NuGet package versions)
├─ global.json                             (.NET 8 SDK pinning)
├─ SynalyzeWinAgent.sln
│
├─ src/
│  └─ Agent/
│     ├─ Synalyze.WinAgent.Core/           Abstractions, domain models, pipeline coordinator
│     ├─ Synalyze.WinAgent.Config/         AgentConfig, ConfigValidator, SourceNameValidator, AtomicConfigStore, PendingAuditStore
│     ├─ Synalyze.WinAgent.Roles/          RoleProfiles, RoleDetector (NetShareEnum + ProductType), EventOverrideResolver
│     ├─ Synalyze.WinAgent.Filtering/      FilterEngine, LogonFilter, FileEventMapper, Coalescer
│     ├─ Synalyze.WinAgent.Syslog/         Rfc5424Formatter, BodyBuilder, MessageFlattener, Utf8Truncator, OctetCountingFramer, Tcp/Udp/Tls senders, ConnectionTester
│     ├─ Synalyze.WinAgent.Queue/          SqliteEventQueue, SqliteBookmarkStore, Quarantine & Maintenance
│     ├─ Synalyze.WinAgent.EventReading/   WindowsEventReader, EventQueryFactory, LogEpochManager, ChannelAccessChecker
│     ├─ Synalyze.WinAgent.Health/         HeartbeatService, StatusWriter (status.json), AgentMessageBuilder, DiagnosticsBundler
│     ├─ Synalyze.WinAgent.Cli/            CLI verb parser & handlers (validate-config, test-destination, send-test, status, diagnostics, show-config, set-source, set-roles, detect-roles, set-destination)
│     ├─ Synalyze.WinAgent.Service/        Program.cs (SCM service + CLI dispatch), Worker.cs
│     └─ Synalyze.WinAgent.Settings/       WinForms elevated Settings UI (Status, General, Destination, Events, Advanced, Diagnostics)
│
├─ installer/
│  ├─ wix/                                 WiX v4/v5 .wixproj + Product.wxs (DEST_HOST, DEST_PORT, DEST_PROTOCOL, SOURCE_NAME, ROLE, SERVICE_ACCOUNT)
│  └─ scripts/                             Post-install / ACL / EventSource / local verification helpers
│
├─ tests/
│  ├─ Agent.UnitTests/                     xUnit tests for Config, Roles, Filtering, Coalescing, Syslog formatting/truncation/framing, SQLite queue & bookmarks
│  ├─ Agent.IntegrationTests/              Windows Service, live EventLog, and local loopback TCP/UDP socket tests
│  ├─ Collector.IntegrationTests/          Optional Testcontainers rsyslog+MariaDB test harness (mirrors COLLECTOR config locally in test container)
│  ├─ Load.Tests/                          Throughput, burst, and queue-pressure benchmarks
│  └─ samples/                             Golden Synology + WinAgent event samples for synalyze.net parser alignment
│
├─ docs/
│  ├─ architecture.md
│  ├─ message-contract.md
│  ├─ server-roles.md
│  ├─ source-naming.md
│  ├─ event-field-mapping.md
│  └─ runbook.md
│
├─ tools/
│  ├─ sign.ps1                             Authenticode signing via Windows SDK signtool.exe
│  └─ generate-test-events.ps1             Generates sample Windows events for QA
│
└─ .github/
   └─ workflows/
      ├─ ci.yml                            Build, unit tests, format check
      └─ release.yml                       Publish, sign, WiX MSI build, SBOM
```

---

## 7. Phased Implementation Plan

### Phase 1: Solution Foundation, Config, Roles & Filtering
- Create `SynalyzeWinAgent.sln`, `global.json`, `Directory.Build.props`, `Directory.Packages.props`, `.editorconfig`, `.gitignore`.
- Implement `Synalyze.WinAgent.Core` (pipeline interfaces, `WindowsEventRecord`, `SyslogPayload`, `AgentStatus`).
- Implement `Synalyze.WinAgent.Config` (`AgentConfig` with `port: int?` = `null` default, `ConfigValidator`, `SourceNameValidator`, atomic `AtomicConfigStore`, `PendingAuditStore`).
- Implement `Synalyze.WinAgent.Roles` (`general_server`, `file_server`, `domain_controller`, `NetShareEnum` share detection, `ProductType` DC detection, `EventOverrideResolver`).
- Implement `Synalyze.WinAgent.Filtering` (base & role filters, logon type/machine-account filters, `5145`/`4670`/`4663` normalization to Synology vocabulary, `ignoreShares`/`ignorePatterns`, `Coalescer` with watermark tracking).
- Write unit tests for Config validation (including unconfigured vs invalid port), Role resolution, Filtering, and Coalescing.

### Phase 2: Syslog Formatter, Transport, SQLite Queue & Event Reader
- Implement `Synalyze.WinAgent.Syslog`:
  - `MessageFlattener` (CR/LF/tab -> single space, whitespace collapse).
  - `BodyBuilder` (strict §7.3 label order, `Source: <name>, Agent: WinAgent`, omitting empty labels, `Message` last).
  - `Utf8Truncator` (UTF-8 byte-safe truncation keeping `Truncated: 1` within `maxBodyBytes`).
  - `Rfc5424Formatter` & `OctetCountingFramer` (UTF-8 byte length prefix).
  - `SyslogTcpSender` (`persistent` and `onDemand` modes, backoff + jitter), `SyslogUdpSender` (1400-byte guard), `SyslogTlsSender` (optional fingerprint/CA pinning), `ConnectionTester`.
- Implement `Synalyze.WinAgent.Queue`:
  - `SqliteEventQueue` (WAL mode, `queue_events`, `bookmarks`, `quarantine_events`, `agent_state` with persistent `agent_id`, drop policies `oldest`/`newest`, age/size pruning).
  - Single-transaction enqueue + watermark bookmark commit.
- Implement `Synalyze.WinAgent.EventReading`:
  - `WindowsEventReader` (startup catch-up from saved bookmark + live `EventLogWatcher`, fallback rendering `Render: fallback`, `LogEpochManager`, `ChannelAccessChecker`).
- Write unit + loopback socket integration tests for UTF-8 truncation, octet-counting, queue overflow/quarantine, and log-epoch reset.

### Phase 3: Health, CLI & Windows Service Host
- Implement `Synalyze.WinAgent.Health` (`HeartbeatService` with 10% jitter, `agent_start`/`agent_stop`/`agent_heartbeat`/`agent_gap`/`agent_error`/`agent_test`/`agent_config_changed`, `StatusWriter` -> `status.json`, `DiagnosticsBundler` zip).
- Implement `Synalyze.WinAgent.Cli` (all 10 CLI commands; elevated check for `--set-*`; `--set-destination <host:port[/tcp|udp]>`).
- Implement `Synalyze.WinAgent.Service` (`Program.cs` routing SCM vs CLI, `Worker.cs` hosting pipeline, `FileSystemWatcher` hot-reload with last-known-good fallback and pending audit pickup).

### Phase 4: Settings Application (`SynalyzeAgent.Settings.exe`)
- Build WinForms UI (`requireAdministrator` manifest) sharing `Synalyze.WinAgent.Config`, `Roles`, `Syslog` (`ConnectionTester`), and `Health` (`StatusReader`):
  - **Status:** Service Start/Stop/Restart, version, source name, active roles, queue depth, last send/error, unreadable channels.
  - **General:** Editable validated `Source` name (warning banner when `assigned == false`), role mode (`Auto` / manual multi-select), `hostnameMode`.
  - **Destination:** Required **Host**, **Port** (`1–65535`, blank/highlighted until entered), **Protocol** (`tcp`/`udp`), **Framing**, **Connection Mode** (`persistent`/`onDemand`), TLS options, live **Test connection** and **Send test message**.
  - **Events:** Effective event list, `eventOverrides` toggles, `file_server` / `domain_controller` / `logon` options.
  - **Advanced & Diagnostics:** Queue/batch/limit/heartbeat settings, diagnostics zip export, open logs folder.

### Phase 5: Installer, Signing, Docs, Golden Samples & CI
- Author WiX v4/v5 installer (`installer/wix/`):
  - Installs `SynalyzeAgent.exe` + `SynalyzeAgent.Settings.exe` into `Program Files\Synalyze\SynalyzeAgent\`.
  - Registers service (`NT SERVICE\SynalyzeAgent` default, recovery actions, `S-1-5-32-573` `Event Log Readers` membership), registers `SynalyzeAgent` Event Log source, sets `%ProgramData%\SynalyzeAgent\` ACLs.
  - Supports optional `DEST_HOST`, `DEST_PORT`, `DEST_PROTOCOL`, `SOURCE_NAME`, `ROLE`, `SERVICE_ACCOUNT` MSI properties; preserves `config.json`, `queue.db`, and bookmarks across upgrades.
- Author `tools/sign.ps1`, `tools/generate-test-events.ps1`, `docs/*`, `tests/samples/*`, and `.github/workflows/*`.
- Run `dotnet build`, `dotnet test` (unit + loopback tests), and verify local publish layout.

---

## 8. Acceptance Criteria (Agent Scope)

- Zero files modified inside `COLLECTOR/`; `plan.md` remains unmodified.
- No destination port hardcoded anywhere in agent code, defaults, or installer; entering any valid port (`1–65535`) in `SynalyzeAgent.Settings.exe` or `--set-destination` immediately configures and activates delivery.
- Unconfigured agent (`port == null` or `host == ""`) starts cleanly as a service without errors or bogus connections and reports `NeedsConfiguration` in `status.json` / Settings UI.
- At-least-once delivery with zero duplicates on restart, graceful handling of log clear (`log_epoch` bump + `agent_gap`), UTF-8 multi-byte safety under `maxBodyBytes`, and single-line `Label: value` output compatible with `COLLECTOR`'s `remote_logs` table.
