"""Alert kind -> MITRE ATT&CK technique + plain-English wording (single table).

Technical ids stay in the report's ``technical`` part; everything else is for non-experts.
"""

from __future__ import annotations

# kind: (technique id, tactic, plain name of what happened, incident title, what to do)
TABLE: dict[str, tuple[str, str, str, str, str]] = {
    "port_scan": (
        "T1046",
        "discovery",
        "Someone checked which doors on your network are open",
        "Someone is probing your network",
        "Block the address doing it and keep an eye on your devices.",
    ),
    "network_sweep": (
        "T1018",
        "discovery",
        "A device looked for other devices on your network",
        "A device is looking around your network",
        "Check that you recognise the device doing this.",
    ),
    "dos": (
        "T1498",
        "impact",
        "A flood of traffic aimed at your device",
        "Your network is being flooded with traffic",
        "Block the address sending the flood.",
    ),
    "ddos": (
        "T1498",
        "impact",
        "A flood of traffic aimed at your device",
        "Your network is being flooded with traffic",
        "Block the address sending the flood.",
    ),
    "brute_force": (
        "T1110",
        "credential_access",
        "Someone kept guessing passwords",
        "Someone is trying to guess a password",
        "Block the address and use a strong, unique password.",
    ),
    "web_attack": (
        "T1190",
        "initial_access",
        "An attack on a website or web service you run",
        "Someone is attacking a web service on your network",
        "Block the address and update the service.",
    ),
    "botnet": (
        "T1071",
        "command_and_control",
        "A device keeps contacting an outside computer that may be giving it orders",
        "A device may be taking orders from an outside computer",
        "Block the outside address and check the device.",
    ),
    "dns_tunnel": (
        "T1071.004",
        "command_and_control",
        "Strange website-name lookups that may hide a secret channel",
        "A device may be sending hidden messages out",
        "Check the device for unknown programs.",
    ),
    "exfiltration": (
        "T1041",
        "exfiltration",
        "A large amount of data was sent to an outside computer",
        "A lot of your data may be leaving your network",
        "Block the outside address and check what was sent.",
    ),
    "flagged_by_rule": (
        "T1071",
        "command_and_control",
        "Contact with an address you asked to be warned about",
        "Contact with an address you flagged",
        "Decide if you recognise this connection.",
    ),
    "unusual_activity": (
        "T1071",
        "command_and_control",
        "Network behaviour that is unlike this device's normal",
        "A device is acting unusually",
        "Check whether you were using the device in a new way.",
    ),
    "host_service_shell": (
        "T1059.004",
        "execution",
        "A web or database service started a command line",
        "A service on a device was tricked into running commands",
        "Stop the program and update the service.",
    ),
    "host_reverse_shell": (
        "T1059.004",
        "execution",
        "A program gave someone remote control of the device",
        "Someone may have taken control of a device",
        "Stop the program and block the outside address.",
    ),
    "host_download_exec": (
        "T1105",
        "command_and_control",
        "Something was downloaded from the internet and run straight away",
        "A device downloaded and ran an unknown program",
        "Stop the program and quarantine its file.",
    ),
    "host_shell_outbound": (
        "T1095",
        "command_and_control",
        "A command line opened a connection to the internet",
        "A hidden program is talking to the internet",
        "Stop the program and block the outside address.",
    ),
    "host_miner": (
        "T1496",
        "impact",
        "A program is using your computer to mine crypto-currency",
        "A device is being used to mine crypto-currency",
        "Stop the program and quarantine its file.",
    ),
    "host_tmp_exec": (
        "T1059",
        "execution",
        "A program ran from a temporary folder",
        "A hidden program started on a device",
        "Stop the program and quarantine its file.",
    ),
    "host_exe_deleted": (
        "T1070.004",
        "defense_evasion",
        "A running program deleted its own file to hide",
        "A program on a device is hiding itself",
        "Stop the program.",
    ),
    "host_scanner": (
        "T1046",
        "discovery",
        "A network-scanning tool was started",
        "A network-scanning tool was started on a device",
        "Check that you started it.",
    ),
    "host_new_suid": (
        "T1548.001",
        "privilege_escalation",
        "A file that runs with administrator rights appeared",
        "A device got a file with extra powers",
        "Review the file; quarantine it if you do not know it.",
    ),
    "host_tmp_exec_file": (
        "T1105",
        "command_and_control",
        "A new program was dropped into a temporary folder",
        "A new program appeared on a device",
        "Quarantine the file.",
    ),
    "host_system_bin": (
        "T1554",
        "persistence",
        "A core system program was changed",
        "A core program on a device was changed",
        "Reinstall the program from a trusted source.",
    ),
    "host_credentials": (
        "T1003.008",
        "credential_access",
        "The file that controls logins and passwords was changed",
        "Login settings on a device were changed",
        "Check the account list and change passwords.",
    ),
    "host_timer_persist": (
        "T1053.006",
        "persistence",
        "Something was set to run on a timer",
        "A program was set to run by itself on a timer",
        "Remove the timer if you did not add it.",
    ),
    "host_cron_drop": (
        "T1053.003",
        "persistence",
        "A script was placed where the system runs it on a schedule",
        "A script was set to run on a schedule",
        "Delete the script if you did not add it.",
    ),
    "host_ld_preload": (
        "T1574.006",
        "defense_evasion",
        "Extra code was forced into other programs",
        "A program was made to load hidden code",
        "Remove the setting and check the device for malware.",
    ),
    "host_masquerade": (
        "T1036.004",
        "defense_evasion",
        "A program is pretending to be a system program",
        "A program is disguised as a system program",
        "Find the real program behind the name and stop it.",
    ),
    "host_cred_hunt": (
        "T1552.001",
        "credential_access",
        "Someone searched the computer for passwords",
        "Someone is looking for saved passwords",
        "Check who was logged in; change passwords if unsure.",
    ),
    "host_timestomp": (
        "T1070.006",
        "defense_evasion",
        "A program changed a file's date to hide it",
        "A file's date was changed to hide it",
        "Look at the file; it may have been planted.",
    ),
    "host_kill_security": (
        "T1562.001",
        "defense_evasion",
        "A security or monitoring program was stopped",
        "A security program was switched off",
        "Turn it back on and check who stopped it.",
    ),
    "host_persistence": (
        "T1053.003",
        "persistence",
        "Something was set up to start automatically",
        "A program was set to start by itself",
        "Quarantine the file if you did not add it.",
    ),
    "host_obfuscated_exec": (
        "T1027",
        "defense_evasion",
        "Hidden (encoded) text was decoded and run as commands",
        "A program ran disguised commands",
        "Stop the program and check where the text came from.",
    ),
    "host_log_tamper": (
        "T1070.002",
        "defense_evasion",
        "Activity records or command history were erased",
        "Someone may be covering their tracks",
        "Treat the device as compromised and review who logged in.",
    ),
    "host_exfil": (
        "T1048",
        "exfiltration",
        "Files were packed up and sent to another computer",
        "Files may be leaving a device",
        "Find out where the files went and what they contained.",
    ),
    "host_bruteforce": (
        "T1110",
        "credential_access",
        "Many password guesses were made over SSH",
        "Someone is guessing passwords",
        "Block the address and use keys instead of passwords.",
    ),
    "host_discovery": (
        "T1082",
        "discovery",
        "Several 'look around the machine' commands ran in a row",
        "Someone is exploring a device",
        "Check whether you ran these commands yourself.",
    ),
    "host_ml": (
        "T1059",
        "execution",
        "A program looks a little like known malware",
        "A program looks slightly suspicious",
        "Check whether you installed this program.",
    ),
    "host_new_program": (
        "T1204",
        "execution",
        "A program never seen on this device before started",
        "A new program started on a device",
        "Check whether you installed this program.",
    ),
}

FALLBACK = (
    "T1071",
    "command_and_control",
    "Suspicious activity",
    "Suspicious activity on your network",
    "Check the device.",
)
TACTIC_WORDS = {
    "initial_access": "got in",
    "execution": "ran a program",
    "persistence": "set itself up to stay",
    "privilege_escalation": "gained extra powers",
    "defense_evasion": "tried to hide",
    "credential_access": "went after passwords",
    "discovery": "looked around",
    "lateral_movement": "moved to other devices",
    "collection": "gathered files",
    "command_and_control": "contacted an outside computer",
    "exfiltration": "sent data out",
    "impact": "caused harm",
    "reconnaissance": "scouted the network",
}


def info(kind: str | None) -> tuple[str, str, str, str, str]:
    return TABLE.get(kind or "", FALLBACK)


def technique(kind: str | None) -> str:
    return info(kind)[0]


def tactic(kind: str | None) -> str:
    return info(kind)[1]
