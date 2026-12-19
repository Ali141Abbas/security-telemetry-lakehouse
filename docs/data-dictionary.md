# Data dictionary

> Rule from the brief: never assume a field exists, check it in the data.
> Everything on this page was profiled from the loaded bronze layer
> (51,320 events, 7 datasets), not copied from documentation.

## Source datasets

| Dataset ID | Title | ATT&CK technique | Tactics | Events |
|---|---|---|---|---:|
| SDWIN-201022042947 | PurpleSharp Active Directory Playbook I | T1110.003 Password Spraying | Credential Access | 25,993 |
| SDWIN-200914080546 | Empire Remote WMIC Add User | T1047 Windows Management Instrumentation | Execution, Lateral Movement | 12,278 |
| SDWIN-190518202151 | Empire Mimikatz LogonPasswords | T1003.001 LSASS Memory | Credential Access | 6,026 |
| SDWIN-190518210652 | Empire Invoke PsExec | T1021 Remote Services | Execution, Lateral Movement | 4,348 |
| SDWIN-190518182022 | Empire VBS Execution | T1059.005 Visual Basic | Execution | 2,067 |
| SDWIN-201023023651 | Bitsadmin Download Malicious File | T1197 BITS Jobs | Persistence, Defense Evasion | 424 |
| SDWIN-201018195009 | Lsass Memory Dump via Comsvcs.dll | T1003.001 LSASS Memory | Credential Access | 184 |

## Bronze tables

### `bronze.raw_events` — one row per event, exactly as recorded

| Column | Type | Notes |
|---|---|---|
| `raw_event_id` | bigint identity | surrogate key |
| `dataset_id` | text | FK to `raw_dataset_metadata` |
| `source_file` | text | JSON file name inside the zip |
| `line_number` | integer | 1-based; `(source_file, line_number)` is unique |
| `payload` | jsonb | the untouched event |
| `loaded_at` | timestamptz | load time |

### `bronze.raw_dataset_metadata` — one row per dataset

`dataset_id` (PK), `title`, `description`, `technique_id`, `sub_technique`,
`tactics text[]`, `host_file_url`, `metadata jsonb` (the full YAML), `loaded_at`.

### `bronze.load_audit` — one row per file load

`dataset_id`, `source_file`, `rows_read`, `rows_loaded`, `rows_rejected`,
`duration_ms`, `loaded_at`.

## Log channels found

| Channel | Events |
|---|---:|
| Microsoft-Windows-Sysmon/Operational | 33,231 |
| Security | 10,697 |
| Windows PowerShell | 3,972 |
| Microsoft-Windows-PowerShell/Operational | 2,977 |
| security *(lower-case variant)* | 383 |
| Microsoft-Windows-WMI-Activity/Operational | 62 |
| System | 18 |
| others | 5 |

## The SOC events and the fields that are always present

| Log | Event ID | Meaning | Events | Key fields for silver |
|---|---|---|---:|---|
| Security | 4624 | Successful logon | 96 | `TargetUserName`, `TargetDomainName`, `LogonType`, `IpAddress`, `IpPort`, `WorkstationName`, `AuthenticationPackageName` |
| Security | 4625 | Failed logon | 7 | `TargetUserName`, `LogonType`, `IpAddress`, `FailureReason`, `Status`, `SubStatus` |
| Security | 4688 | Process created | 65 | `NewProcessName`, `CommandLine`, `ParentProcessName`, `SubjectUserName`, `TokenElevationType` |
| Security | 4720 | User account created | 1 | `TargetUserName`, `SamAccountName`, `SubjectUserName` |
| Sysmon | 1 | Process creation | 64 | `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `User`, `Hashes`, `IntegrityLevel` |
| Sysmon | 3 | Network connection | 328 | `Image`, `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort`, `Protocol`, `User` |

Fields present on every event: `EventID`, `Channel`, `Hostname`. Time is in
`@timestamp` (ISO 8601, UTC) for 51,136 events and in `TimeCreated`
(no zone, UTC) for the other 184.
