-- gold.mart_suspicious_commands
-- Grain: one row per process start whose command line (or parent -> child
--        lineage) matches at least one known-bad rule.
--
-- Rules are data, not code: add a row to `rules` to add a detection. Each rule
-- matches a case-insensitive regular expression against one field.
-- (PostgreSQL regex note: \y is a word boundary; \b would mean backspace.)
DROP TABLE IF EXISTS gold.mart_suspicious_commands CASCADE;

CREATE TABLE gold.mart_suspicious_commands AS
WITH rules (rule_id, rule_name, severity, attack_hint, field, pattern) AS (
    VALUES
    ('SC01', 'Encoded PowerShell command',        'critical', 'T1059.001', 'command_line',
        'powershell.*\s-(e|ec|en|enc|enco|encod|encode|encodedcommand)\s'),
    ('SC02', 'Hidden or non-interactive PowerShell', 'high', 'T1059.001', 'command_line',
        'powershell.*\s-(w|win|window|windowstyle)\s+(1|h|hidden)\y|powershell.*\s-nop?\y'),
    ('SC03', 'File download with a living-off-the-land binary', 'high', 'T1105', 'command_line',
        'bitsadmin.*/transfer|certutil.*-urlcache|downloadstring|downloadfile|invoke-webrequest|start-bitstransfer|net\.webclient'),
    ('SC04', 'LSASS memory dump',                 'critical', 'T1003.001', 'command_line',
        'comsvcs(\.dll)?[ ,]+#?(minidump|24)\y|procdump.*lsass|sekurlsa|lsass[^ ]*\.dmp'),
    ('SC05', 'Local account created from the command line', 'high', 'T1136.001', 'command_line',
        'net1?(\.exe)?"?\s+user\s+.*/add'),
    ('SC06', 'Remote process creation with WMIC', 'high', 'T1047', 'command_line',
        'wmic.*/node:.*process\s+call\s+create'),
    ('SC07', 'Script host running a script file', 'medium', 'T1059.005', 'command_line',
        '(wscript|cscript)(\.exe)?"?\s+.*\.(vbs|vbe|js|jse|wsf)\y'),
    ('SC08', 'Known offensive tool',              'medium', NULL, 'command_line',
        '(mimikatz|purplesharp|rubeus|sharphound|psexec|invoke-mimikatz)'),
    ('SC09', 'Shell or net command spawned by WMI', 'high', 'T1047', 'lineage',
        '^wmiprvse\.exe > (cmd|powershell|pwsh|net|net1)\.exe$')
),
candidates AS (
    SELECT p.*,
           coalesce(p.parent_process_name, '?') || ' > ' || p.process_name AS lineage
    FROM gold.fct_process_executions p
),
matches AS (
    SELECT c.execution_id, r.rule_id, r.rule_name, r.severity, r.attack_hint,
           CASE r.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END AS severity_rank
    FROM candidates c
    JOIN rules r
      ON (r.field = 'command_line' AND c.command_line ~* r.pattern)
      OR (r.field = 'lineage'      AND c.lineage      ~* r.pattern)
)
SELECT
    c.execution_id,
    c.event_time,
    c.host_id,
    c.user_id,
    c.technique_id,
    c.dataset_id,
    c.process_name,
    c.parent_process_name,
    c.lineage,
    c.command_line,
    array_agg(m.rule_id ORDER BY m.rule_id)                              AS rule_ids,
    string_agg(m.rule_name, '; ' ORDER BY m.severity_rank DESC, m.rule_id) AS rule_names,
    count(*)                                                             AS rules_matched,
    (array_agg(m.severity ORDER BY m.severity_rank DESC))[1]             AS severity,
    max(m.severity_rank)                                                 AS severity_rank,
    array_remove(array_agg(DISTINCT m.attack_hint), NULL)                AS attack_hints
FROM candidates c
JOIN matches m USING (execution_id)
GROUP BY c.execution_id, c.event_time, c.host_id, c.user_id, c.technique_id, c.dataset_id,
         c.process_name, c.parent_process_name, c.lineage, c.command_line;

ALTER TABLE gold.mart_suspicious_commands ADD PRIMARY KEY (execution_id);
