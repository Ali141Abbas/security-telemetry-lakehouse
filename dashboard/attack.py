"""MITRE ATT&CK names for the techniques and tactics in the chosen datasets.

OTRF metadata only carries IDs. Phase 3 moves this lookup into gold.dim_techniques.
Source: https://attack.mitre.org
"""

TACTICS = {
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0008": "Lateral Movement",
}

TECHNIQUES = {
    "T1003": "OS Credential Dumping",
    "T1021": "Remote Services",
    "T1047": "Windows Management Instrumentation",
    "T1059": "Command and Scripting Interpreter",
    "T1110": "Brute Force",
    "T1197": "BITS Jobs",
}

# The Windows / Sysmon events the warehouse models (from the project brief).
SOC_EVENTS = [
    # (event_id, channel family, name, why a SOC cares)
    (4624, "security", "Successful logon", "Who got in, from where, and how"),
    (4625, "security", "Failed logon", "Brute force and password spraying"),
    (4688, "security", "Process created", "What ran on the machine"),
    (4720, "security", "User account created", "Backdoor accounts"),
    (1, "sysmon", "Process creation", "Full command line of every process"),
    (3, "sysmon", "Network connection", "Which process talked to which IP"),
]
