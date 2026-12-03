# evtx-triage

A Rust CLI that reads Windows event logs (`.evtx`) offline and produces a timeline for triage, with suspicion flags mapped to MITRE ATT&CK. It also reads journald exports and Linux `audit.log` files.

[Hayabusa](https://github.com/Yamato-Security/hayabusa) and [Chainsaw](https://github.com/WithSecureLabs/chainsaw) do this better: they ship thousands of Sigma rules, cover far more event types and have years of use in real incidents. For a real case, use one of them. This project exists to understand the EVTX format from the inside and to leave that knowledge in code you can read in an afternoon. The section [What is inside an .evtx file](#what-is-inside-an-evtx-file) sums up what I learned.

## Install

Every version tag (`x.y.z`) publishes binaries for Linux (glibc and musl) and Windows on the Releases page, with a `SHA256SUMS` file.

From source, with stable Rust:

```
cargo build --release
./target/release/evtx-triage --help
```

## Usage

```
evtx-triage timeline Security.evtx System.evtx
evtx-triage timeline ./winevt/Logs --flagged-only
evtx-triage timeline ./logs --format csv -o timeline.csv
evtx-triage timeline ./logs --from 2024-05-01T00:00:00Z --to 2024-05-02T00:00:00Z
evtx-triage timeline audit.log --host web01
evtx-triage timeline ./logs --rules ./my-rules
evtx-triage timeline ./logs --format html -o report.html
evtx-triage stats ./logs
evtx-triage sessions Security.evtx
evtx-triage inspect Security.evtx
```

`timeline` takes files and directories (searched recursively). Each file is recognized by its content, not by its extension. On a terminal it prints a table; into a pipe or with `-o` it writes JSONL, unless `--format` says otherwise.

```
TIME (UTC)           HOST                  ID  EVENT               SUMMARY
2019-02-13 18:01:41  PC01.example.corp   1102  log_clear           Audit log cleared by EXAMPLE\admin01
                     ! high   log_cleared: Security audit log cleared by EXAMPLE\admin01
2019-02-13 18:03:28  PC01.example.corp   4688  process_create      Process C:\Users\user01\Desktop\plink.exe (pid 3324) by EXAMPLE\user01
```

`stats` and `sessions` take the same inputs and the same options that choose events (`--from`, `--to`, `--profile`, `--rules` and the rest) and work on the events `timeline` would print with those options.

When it finishes, a summary on stderr says how many events came out, which rules fired and whether anything could not be read. `--quiet` hides it.

Exit status: 0 if everything was read, 1 if nothing could be produced, 2 if there is output but part of the input was damaged. For `inspect`, 2 means the file shows damage or signs of tampering.

All times are UTC. Colors follow `NO_COLOR` and `CLICOLOR_FORCE`.

## Events

| Source | Event | Kind in the timeline |
|---|---|---|
| Security | 4624 | `logon_success` |
| Security | 4625 | `logon_failure` |
| Security | 4634, 4647 | `logoff` |
| Security | 4648 | `explicit_logon` |
| Security | 4672 | `special_privileges` |
| Security | 4688 | `process_create` |
| Security | 4697 | `service_install` |
| Security | 4698 | `task_create` |
| Security | 4699 | `task_delete` |
| Security | 4702 | `task_update` |
| Security | 4720 | `user_create` |
| Security | 4728, 4732, 4756 | `group_member_add` |
| Security | 4768 | `kerberos_tgt` |
| Security | 4769 | `kerberos_service_ticket` |
| Security | 4771 | `kerberos_preauth_failure` |
| Security | 4776 | `ntlm_auth` |
| Security | 1102 | `log_clear` |
| System | 104 | `log_clear` |
| System | 7045 | `service_install` |
| Sysmon | 1 | `process_create` |
| Sysmon | 3 | `network_connect` |
| Sysmon | 7 | `image_load` |
| Sysmon | 8 | `remote_thread` |
| Sysmon | 10 | `process_access` |
| Sysmon | 11 | `file_create` |
| Sysmon | 12, 13, 14 | `registry_change` |
| Sysmon | 17, 18 | `named_pipe` |
| Sysmon | 19, 20, 21 | `wmi_persistence` |
| Sysmon | 22 | `dns_query` |
| Sysmon | 23 | `file_delete` |
| TerminalServices-RemoteConnectionManager | 1149 | `rdp_connect` |
| TerminalServices-LocalSessionManager | 21, 24, 25 | `rdp_session` |
| Bits-Client | 59, 60 | `bits_job` |
| WMI-Activity | 5861 | `wmi_persistence` |
| Windows Defender | 1116, 1117 | `defender_detection` |
| Windows Defender | 5001 | `defender_config_change` |
| PowerShell | 4103 | `powershell_pipeline` |
| PowerShell | 4104 | `script_block` |
| Windows PowerShell (classic) | 800 | `powershell_pipeline` |
| Windows PowerShell (classic) | 400, 600 | `powershell_engine` |
| journald | sshd, sudo, su, useradd, logind, unit starts | `logon_*`, `privileged_command`, `user_create`, `service_start` |
| auditd | execve, `USER_LOGIN`, `USER_AUTH`, `USER_CMD`, `ADD_USER`, `SERVICE_START` | `process_create`, `logon_*`, `privileged_command`, `user_create`, `service_start` |

Every other record is counted and dropped.

Sysmon image loads, file creations and registry changes run to millions on a real host. The default profile, `--profile triage`, leaves them out unless a rule flags one, and the summary says how many it left out. `--profile full` keeps them. `--kind` keeps only the kinds you list (the profile then does not apply) and `--exclude-kind` drops kinds.

## Suspicion flags

These are simple heuristics and they give false positives. They help decide where to look first. Each flag carries the ATT&CK techniques it points to.

| Rule | Severity | ATT&CK | Fires when |
|---|---|---|---|
| `remote_logon_then_service` | high | T1021.002, T1569.002 | A service is installed (4697) by the same logon session as a network logon (4624 type 3), matched by logon id; or, without a logon id, a service is installed (7045) up to the window after a network logon on the same host. This is the trace PsExec leaves. |
| `encoded_powershell` | high | T1059.001, T1027 | A command line carries `-EncodedCommand` or any of its abbreviations and the argument decodes to text. The flag includes the decoded command. Command lines of PowerShell pipeline and engine events and of WMI consumers are checked too. |
| `encoded_powershell` | medium | T1059.001, T1027 | A script or command calls `FromBase64String`. |
| `log_cleared` | high | T1070.001 | Someone cleared the Security log (1102) or another event log (104). |
| `service_suspicious_path` | medium | T1543.003, T1569.002 | A new service runs from `Temp`, `ADMIN$` or a UNC path, runs a command interpreter (`cmd`, PowerShell) or `rundll32` and the like, or has an image path with no directory. |
| `failed_logon_burst` | medium | T1110 | Five failed logons on one host from the same origin inside the window. |
| `logon_after_failed_burst` | high | T1078, T1110 | A successful logon from that same origin after the burst. |
| `password_spray` | medium, high | T1110.003 | Failed logons or Kerberos and NTLM failures for five different accounts from one origin inside the window. High, and the success flagged too, when a logon from that origin then succeeds. |
| `kerberoasting` | high | T1558.003 | One account requests RC4 service tickets (4769) for five different services inside the window. Machine accounts and `krbtgt` are left out. |
| `user_added_to_admins` | high, medium | T1098, T1136.001 | An account is added to Administrators, Domain Admins, Schema Admins or Enterprise Admins (high), or to Account Operators, Backup Operators or Remote Desktop Users (medium). The reason says so when the same account was created inside the window before. |
| `rdp_from_public_ip` | medium | T1021.001, T1133 | An RDP logon or connection comes from a public IP address. |
| `rdp_tunnel` | high | T1572, T1021.001 | An RDP logon or connection comes from a loopback address, the trace of a tunnel such as plink or ngrok forwarding port 3389. |
| `task_created_and_deleted` | medium | T1053.005, T1070 | A scheduled task is deleted (4699) inside the window after it was created (4698). |
| `lsass_access` | high | T1003.001 | A process opens `lsass.exe` with memory read access (Sysmon 10), leaving out Windows components that do it for their own work by their full path, or a command line dumps it with `comsvcs.dll MiniDump` or `procdump`. |
| `remote_thread` | high, medium | T1055 | A process creates a thread in another one (Sysmon 8). High when the target is `lsass.exe` or the source runs from a user-writable directory. |
| `lolbin_download` | medium | T1105, T1140, T1197, T1218.005, T1218.010, T1218.011 | `certutil`, `bitsadmin`, `mshta`, `regsvr32`, `rundll32` or `desktopimgdownldr` is used to fetch or decode a payload. Only the techniques of the matching program are attached. |
| `office_spawns_shell` | high, medium | T1204.002, T1566.001 (T1189, T1204 for browsers) | An Office program or PDF reader (high) or a browser (medium) starts a shell or script host. |
| `defender_disabled` | high | T1562.001 | Defender real-time protection is turned off (5001), a command line or script calls `Set-MpPreference` to disable a protection or `Add-MpPreference` to add an exclusion, or a registry write (Sysmon 13) disables Defender. |
| `defender_detection` | medium, low | T1204 | Defender detected malware (1116, medium) or acted on it (1117, low). |
| `wmi_persistence` | high, medium | T1546.003 | A WMI event filter, consumer or binding is created (Sysmon 19 to 21, WMI-Activity 5861). High when the consumer runs a command or a script. |
| `bits_remote_download` | medium | T1197 | A BITS job starts a download over HTTP or HTTPS from a host that is not a known Windows, OneDrive or Chrome update source (`microsoft.com`, `windowsupdate.com`, `gvt1.com` and a few exact hosts). File hosting services such as `storage.googleapis.com` stay flagged. |
| `exec_from_tmp` | medium | T1059.004 | On Linux, something runs from `/tmp`, `/var/tmp` or `/dev/shm`. |

`--window` changes the correlation window (5 minutes by default). The rules see the whole timeline before `--from`, `--to` and `--event-id` are applied, so a filter cannot hide the event another one correlates with.

## Rules in YAML

`--rules <DIR>` adds rules of your own, read from the `*.yml` and `*.yaml` files of a directory (not its subdirectories). A rule looks at one event at a time: no correlation, and this is not Sigma. A file holds one rule or a list of them.

```yaml
# whoami run as SYSTEM
id: whoami_as_system
title: whoami run by {user}
severity: medium
attack: [T1033]
kinds: [process_create]
all:
  - field: command_line
    contains: whoami
  - field: user
    equals: NT AUTHORITY\SYSTEM
    case_insensitive: true
```

- `id`: `[a-z0-9_]+`, unique among the loaded rules and the built-in ones.
- `title`: the reason of the flag. `{field}` is replaced by the value of that field in the event, cut to 200 characters, or by `-` when the event lacks it.
- `severity`: `low`, `medium` or `high`. `attack`: optional technique ids. `kinds`: optional event kinds from the [Events](#events) table; without it, every kind.
- `all` (every condition must hold) and `any` (at least one), one or both.
- A condition names a `field` and one operator, `equals`, `contains`, `starts_with`, `ends_with` or `regex`, with `case_insensitive: true` when needed. Fields are the common ones of the JSONL output (`host`, `user`, `src_ip`, `process`, `parent_process`, `command_line`, `target`, `channel`, `provider`, `summary`, `logon_id`, `event_id`, `logon_type`, `pid`, `ppid`, `source`, `kind`) and `details.<key>`. Numbers compare by their decimal text. A missing field makes the condition false.

Any error stops the run with exit status 1 and names the file, line and column: an unknown key, field, kind or operator, a bad regex, a duplicate id. A directory holds at most 1000 rules and a file at most 1 MiB; the YAML parser limits nesting depth and alias expansion, and each regex has a compiled size limit. `rules/examples/` has three working rules.

## Output formats

JSONL is the lossless format: one object per event with `ts`, `host`, `source`, `channel`, `provider`, `event_id`, `record_id`, `kind`, `summary`, the common fields that apply (`user`, `src_ip`, `logon_type`, `logon_id`, `process`, `pid`, `parent_process`, `ppid`, `command_line`, `target`), a `details` map with whatever is specific to that event, the `flags` list (each with `rule`, `severity`, `reason`, `attack` and the `related` events it correlates with), and `file`, the path of the log the event came from.

```
evtx-triage timeline ./logs | jq -r 'select(.flags | length > 0) | [.ts, .host, .summary] | @tsv'
```

CSV has one column per field, with `details` as JSON in one cell and the flags in three columns: `flags` (the rule ids), `flag_reasons` and `attack`. The content of a log is written by whoever generated the events, the attacker included, and a CSV ends up open in a spreadsheet. So text cells that start with `=`, `+`, `-`, `@`, a tab or a carriage return get a leading apostrophe, which keeps them from running as a formula. For the same reason the table replaces control characters before printing: an escape sequence inside a command line never reaches the terminal.

`--format timesketch` writes JSONL ready for import into [Timesketch](https://timesketch.org): `message`, `datetime` and `timestamp_desc`, which it requires, plus the same fields as JSONL. Each `details` key becomes a `details_<key>` field holding text, because Timesketch rejects a field that is a number in one event and a string in another. Flags become `tag`, `severity`, `attack` and `flag_reasons`.

`--format bodyfile` writes a body file for The Sleuth Kit's `mactime`, one line per event with the event time in all four time fields. The name field is `<host> [<kind>] <summary>`, with the rule ids appended when the event is flagged. A `|` in a log value is written as `¦` so it cannot shift the fields.

`--format html` writes one HTML file that opens offline, with the run's counts, a text filter, a "flagged only" switch, a minimum severity and a detail panel per event. Log text never becomes markup: the events travel as JSON inside a `<script type="application/json">` block, with `<`, `>` and `&` escaped, and the page builds every cell with `textContent`. A Content Security Policy allows only the page's own script and style, by hash, and no network access. The report needs JavaScript; the visual design is still basic.

## stats

`stats` counts events by host, user, source address, event kind and rule, with the first and last time each value was seen. Hosts and users are grouped without regard to case. The text output shows the 20 most frequent values per table (`--top` changes it); `--json` gives every row.

```
$ evtx-triage stats ./logs --top 3
Events: 207 (47 flagged)
Range:  2016-06-29 15:24:36 .. 2023-11-14 22:15:50 (UTC)

Hosts
COUNT  FIRST                LAST                 HOST
   40  2018-11-06 21:45:50  2019-05-26 04:01:43  IEWIN7
   39  2019-01-29 23:00:10  2019-03-19 23:34:25  PC01.example.corp
   32  2020-07-22 20:29:27  2021-12-12 17:58:04  01566s-win16-ir.threebeesco.com
... and 8 more
```

## sessions

`sessions` groups events into logon sessions, one row per session: who, from where, what logon type, from when to when, how many events, which processes and which flags.

On Windows a 4624 opens a session and a 4634 or 4647 with the same logon id on the same host closes it. The events that carry that logon id in between belong to it: the 4672 that marks it as privileged, the processes it started (4688, Sysmon 1), and the services, tasks and accounts it created. On Linux, events are grouped by audit session (`ses` in auditd, the logind session in journald); those sessions have no end, because the readers do not extract one.

```
$ evtx-triage sessions DE_RDP_Tunnel_5156.evtx
START                DURATION  HOST               USER             TYPE                FROM       EVENTS  PROCS  FLAGS
2019-02-13 18:02:04  open      PC01.example.corp  EXAMPLE\user01   cached interactive  127.0.0.1       1      0
2019-02-13 18:04:43  open      PC01.example.corp  EXAMPLE\admin01  network             -               2      0
2019-02-13 18:04:58  open      PC01.example.corp  EXAMPLE\admin01  remote interactive  127.0.0.1       2      0  rdp_tunnel
```

`--json` writes one object per session, with the processes, the flags and references to the opening and closing events.

## inspect

`inspect` does not use the `evtx` crate. It reads the file header, each chunk header and the framing of each record by hand, recomputes the three CRC32 checksums and reports what does not add up:

```
$ evtx-triage inspect sample_with_a_bad_chunk_magic.evtx
...
Findings (14):
  warning dirty_flag: file has the dirty flag set (not closed cleanly; header counters can be stale)
  error   chunk_data_checksum_mismatch (chunk 0): chunk 0 data CRC32 mismatch: stored 0xded42440, computed 0x292f55e7
  error   bad_chunk_magic (chunk 6): chunk 6 at offset 0x61000 has zeroed header magic 00 00 00 00 00 00 00 00 with non-zero payload
  warning record_id_gap (chunk 0): between chunk 9 (last id 45949) and chunk 0 (first id 46728): missing record ids 45950..=46727
```

It reports: the dirty flag, a CRC32 mismatch in the file header, a chunk header or the chunk data, an invalid chunk magic, a badly framed record, gaps in the record ids (records may have been removed), header counters that disagree with what was walked, and a truncated file. `--json` gives the report as JSON. `--records` adds every record with its offset, in both forms.

## What is inside an .evtx file

The file starts with a 4096-byte header (`ElfFile\0`), followed by 65536-byte chunks (`ElfChnk\0`). Each chunk has a 512-byte header and then records one after another. A record opens with `2a 2a 00 00`, its size, its id and a FILETIME, carries the event as binary XML and closes with a copy of the size.

What a summary of the format leaves out, and what showed up when testing against real files:

- There are three CRC32 checksums. The file header one covers the first 120 bytes, and the flags sit at offset 0x78, outside that range. Marking a file as dirty does not break its checksum. The chunk header one covers bytes 0 to 120 and 128 to 512, skipping its own field.
- A file can declare that it does not use CRC32 (flag `0x4`). In the samples, each chunk repeats that flag in its own header and stores zero checksums; `inspect` decides by the chunk's flag.
- An unused chunk is 65536 zero bytes. A chunk with a zeroed magic and data further in is damaged. Looking only at the first 8 bytes confuses the two.
- A log exported from Event Viewer is renumbered: the id in the record framing starts at 1, and the original stays in `System.EventRecordID` inside the XML. Some exported records also have a zero FILETIME in the framing. Reading the time from the framing puts those events in the year 1601. The timeline takes the time and the id from the XML, and keeps the framing id in `details.file_record_id` when the two differ.
- The EventID alone does not identify an event. Sysmon's 1 and PowerShell's 4104 exist with other meanings under other providers, so dispatch is by provider and EventID.
- `EventID` arrives as a number or as an object with `Qualifiers` (7045 is one of the second kind).
- 1102 keeps its data in `UserData`, not in `EventData`.
- In 4688, `ProcessId` is the parent process and is written in hexadecimal. `CommandLine` is empty when command line auditing is off, which is the default.
- PowerShell splits a long script across several 4104 records with the same `ScriptBlockId`. They are reassembled before anything is searched in them.
- In `audit.log`, auditd almost never writes the `EOE` record that closes an event, and it hex-encodes any value that contains a space.

## Limits

- About fifty Windows event types and twenty-one built-in rules. No Sigma engine, no live analysis, no memory or disk forensics.
- 4647, 4697, 4728 and 4756 do not appear in any of the public samples used; their extractors are tested with records built from the documented schema. The same holds for PowerShell 4103, 400 and 600, WMI-Activity 5861, Defender 5001 and the LocalSessionManager events.
- Some fields are logged as references to the provider's message table (`%%1843`, `%%809` in Defender). They are kept as logged, because resolving them needs the message DLLs of a Windows host.
- Binary XML is decoded by the [`evtx`](https://github.com/omerbenamram/evtx) crate. The hand-written parser stops at the record framing.
- The thresholds of `password_spray` and `kerberoasting` (five accounts, five services) are fixed. Defender 5001, `Set-MpPreference`, Defender registry tampering and WMI-Activity 5861 do not appear in the fixtures, so those parts of `defender_disabled` and `wmi_persistence` are tested with hand-built events.
- `remote_logon_then_service` is tested with hand-built events. Among the 278 public samples used, there is no pair of Security and System logs from the same host and time where it could be seen firing.
- The Linux fixtures are synthetic. The journald reader was also checked against a real export of 20000 entries; the auditd reader has not been run on a real log.
- The selected events are sorted in memory.
- `sessions` sees only the events that pass the filters: with `--from` after a logon, that session does not appear. Logon ids are reused after a reboot; a new logon with an id that is still open closes the earlier session without an end time.
- The HTML report was checked in one browser engine, with up to 3736 events. All events are embedded in the file, so a very large timeline makes a large and slow page; filter it first.
- `inspect` stops walking a chunk at the first record whose size does not lead to the next one. The `evtx` crate recovers more records from damaged chunks.

## Tests

```
cargo test
```

The tests read real samples from `tests/fixtures/`: 23 logs from [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (GPL-3.0) and three from the `evtx` crate's samples (Apache-2.0), unmodified. `tests/fixtures/SOURCES.md` lists the origin, commit and SHA-256 of each one. They are not part of the package or of the published binaries.

Over the full EVTX-ATTACK-SAMPLES set (278 files, 37364 records) the timeline comes out in 0.4 s on the development machine. A pass of 1200 runs on mutated inputs (flipped bits, truncation, zeroed ranges) ended with no panic.

## License

Code under MIT or Apache-2.0, at your option. The samples in `tests/fixtures/` keep the license of the project they come from.
