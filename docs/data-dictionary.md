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

## Silver tables

| Table | Grain | Rows | Key columns |
|---|---|---:|---|
| `silver.stg_events` | one row per bronze event | 51,320 | `raw_event_id`, `dataset_id`, `event_time`, `event_id`, `channel`, `log_source`, `host`, `host_fqdn`, `provider`, `payload` |
| `silver.stg_logons` | logon attempt (4624, 4625) | 103 | `is_success`, `target_user`, `target_domain`, `user_key`, `is_machine_account`, `logon_type`, `logon_type_name`, `source_ip inet`, `source_port`, `source_workstation`, `auth_package`, `failure_status`, `failure_sub_status` |
| `silver.stg_process_creations` | process start (4688, Sysmon 1) | 129 | `source`, `process_path`, `process_name`, `command_line`, `parent_process_path`, `parent_process_name`, `parent_command_line`, `user_key`, `process_id`, `integrity_level` |
| `silver.stg_network_connections` | connection (Sysmon 3) | 328 | `process_name`, `user_key`, `protocol`, `is_outbound`, `source_ip`, `source_port`, `destination_ip`, `destination_port`, `destination_hostname`, `is_internal_destination` |

Account domains are normalised to the NetBIOS form (`theshire`, not
`theshire.local`) so one person is one account across every log.

All silver tables carry `raw_event_id` (primary key, traceable back to bronze),
`dataset_id`, `event_time` and `host`.

## Gold tables

| Table | Grain | Rows | Key columns |
|---|---|---:|---|
| `gold.dim_hosts` | host | 4 | `host_id` (PK), `host_name` (unique), `host_fqdn`, `is_domain_controller`, `first_seen`, `last_seen`, `event_count`, `dataset_count` |
| `gold.dim_users` | account | 19 | `user_id` (PK), `account_name` (unique, `domain\user`), `user_name`, `domain`, `is_machine_account`, `is_builtin_account`, `first_seen`, `last_seen`, `logon_count`, `failed_logon_count`, `last_successful_logon` |
| `gold.dim_techniques` | ATT&CK technique | 6 | `technique_id` (PK), `technique_name`, `primary_tactic`, `tactics`, `sub_techniques`, `dataset_count`, `attack_url` |
| `gold.fct_logons` | logon attempt | 103 | `logon_id` (PK), `event_time`, `event_date`, `host_id` → dim_hosts, `user_id` → dim_users, `technique_id` → dim_techniques, `dataset_id`, `is_success`, `logon_type`, `logon_type_name`, `source_ip`, `source_workstation`, `auth_package`, `failure_status`, `failure_sub_status`, `is_machine_account` |
| `gold.fct_process_executions` | process start | 77 | `execution_id` (PK), `event_time`, `event_date`, `host_id`, `user_id`, `technique_id`, `dataset_id`, `process_name`, `process_path`, `command_line`, `parent_process_name`, `parent_process_path`, `parent_command_line`, `process_id`, `integrity_level`, `command_line_length`, `seen_by_sysmon`, `seen_by_security` |

## Detection marts

| Table | Grain | Rows | Key columns |
|---|---|---:|---|
| `gold.mart_failed_logon_bursts` | source and burst window with 5+ failures in 10 min | 1 | `burst_id` (PK), `source_type` (`ip`/`host`), `source_key`, `host_id`, `technique_id`, `window_start`, `window_end`, `duration_seconds`, `failed_attempts`, `peak_failures_10m`, `distinct_users`, `targeted_users`, `pattern` (`password_spray`/`brute_force`), `followed_by_success` |
| `gold.mart_suspicious_commands` | flagged process start | 12 | `execution_id` (PK → fct_process_executions), `event_time`, `host_id`, `user_id`, `technique_id`, `process_name`, `parent_process_name`, `lineage`, `command_line`, `rule_ids`, `rule_names`, `rules_matched`, `severity`, `severity_rank`, `attack_hints` |
| `gold.mart_event_volume` | technique, host, log source, 5 s bucket | 571 | `technique_id`, `host_id`, `dataset_id`, `log_source`, `seconds_since_start`, `bucket_start`, `events` |
| `gold.mart_technique_summary` | ATT&CK technique | 6 | `technique_id` (PK), `technique_name`, `primary_tactic`, `tactics`, `total_events`, `hosts`, `users`, `logon_attempts`, `failed_logons`, `process_executions`, `suspicious_commands`, `critical_commands`, `failed_logon_bursts`, `detected`, `first_seen`, `last_seen`, `attack_url` |
