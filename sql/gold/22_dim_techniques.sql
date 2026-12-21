-- gold.dim_techniques
-- Grain: one row per MITRE ATT&CK technique observed in the datasets.
-- OTRF metadata carries only IDs; names come from https://attack.mitre.org.
DROP TABLE IF EXISTS gold.dim_techniques CASCADE;

CREATE TABLE gold.dim_techniques AS
WITH technique_names (technique_id, technique_name) AS (
    VALUES ('T1003', 'OS Credential Dumping'),
           ('T1021', 'Remote Services'),
           ('T1047', 'Windows Management Instrumentation'),
           ('T1059', 'Command and Scripting Interpreter'),
           ('T1110', 'Brute Force'),
           ('T1197', 'BITS Jobs')
),
tactic_names (tactic_id, tactic_name, kill_chain_order) AS (
    VALUES ('TA0001', 'Initial Access', 3),   ('TA0002', 'Execution', 4),
           ('TA0003', 'Persistence', 5),      ('TA0004', 'Privilege Escalation', 6),
           ('TA0005', 'Defense Evasion', 7),  ('TA0006', 'Credential Access', 8),
           ('TA0007', 'Discovery', 9),        ('TA0008', 'Lateral Movement', 10),
           ('TA0009', 'Collection', 11),      ('TA0011', 'Command and Control', 12),
           ('TA0010', 'Exfiltration', 13),    ('TA0040', 'Impact', 14)
),
tactics AS (
    SELECT DISTINCT m.technique_id, t.tactic_id, tn.tactic_name, tn.kill_chain_order
    FROM bronze.raw_dataset_metadata m
    CROSS JOIN LATERAL unnest(m.tactics) AS t(tactic_id)
    LEFT JOIN tactic_names tn USING (tactic_id)
    WHERE m.dataset_id NOT LIKE 'TEST-%'
),
datasets AS (
    SELECT technique_id,
           count(*)                                                     AS dataset_count,
           array_agg(DISTINCT technique_id || '.' || sub_technique)
               FILTER (WHERE sub_technique IS NOT NULL)                 AS sub_techniques
    FROM bronze.raw_dataset_metadata
    WHERE dataset_id NOT LIKE 'TEST-%'
    GROUP BY technique_id
)
SELECT
    d.technique_id,
    coalesce(n.technique_name, d.technique_id)                          AS technique_name,
    (SELECT tactic_name FROM tactics t WHERE t.technique_id = d.technique_id
     ORDER BY kill_chain_order LIMIT 1)                                 AS primary_tactic,
    (SELECT string_agg(tactic_name, ', ' ORDER BY kill_chain_order)
     FROM tactics t WHERE t.technique_id = d.technique_id)              AS tactics,
    coalesce(d.sub_techniques, '{}')                                    AS sub_techniques,
    d.dataset_count,
    'https://attack.mitre.org/techniques/' || d.technique_id || '/'     AS attack_url
FROM datasets d
LEFT JOIN technique_names n USING (technique_id);

ALTER TABLE gold.dim_techniques ADD PRIMARY KEY (technique_id);
