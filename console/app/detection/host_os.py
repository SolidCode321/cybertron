"""Windows and macOS host rules (docs/CONTRACT.md, Phase 3; ATT&CK ids in app/analyst/attack.py).

Called from ``host.process_rules`` / ``host.file_rules`` before the Linux-shaped rules. Every
rule matches on the command line or path of one event; the discovery burst lives with the Linux
one in ``HostDetector._context`` (see ``recon_key``). Reasons are short and plain-English.
"""

from __future__ import annotations

import re
from typing import Any

from app.detection.host import HostVerdict, _hit, _short

WIN_PATH = re.compile(r"^(?:\\\\[?.]\\|\\\?\?\\)?[a-z]:\\", re.I)


def is_windows(e: dict[str, Any]) -> bool:
    exe, path = e.get("exe") or "", e.get("path") or ""
    return bool(
        WIN_PATH.match(exe)
        or WIN_PATH.match(path)
        or path.startswith(("HKLM\\", "HKU\\"))
        or (e.get("name") or "").lower().endswith(".exe")
    )


def wname(name: str | None) -> str:
    return (name or "").lower().removesuffix(".exe")


# ------------------------------------------------------------------ Windows, processes
PS = {"powershell", "pwsh", "powershell_ise"}
PS_ENCODED = re.compile(r"\s[-/](?:e|ec|en[a-z]*)\s+['\"]?[a-z0-9+/]{16,}={0,2}", re.I)
PS_HIDDEN = re.compile(r"\s[-/]w[a-z]*\s+['\"]?(?:hidden|1)\b", re.I)
PS_IEX = re.compile(r"\b(?:iex|invoke-expression)\b|\[scriptblock\]::create", re.I)
PS_FETCH = re.compile(
    r"downloadstring|downloaddata|downloadfile|net\.webclient|invoke-webrequest|\biwr\b|"
    r"invoke-restmethod|\birm\b|start-bitstransfer|frombase64string",
    re.I,
)
URLISH = re.compile(r"\b(?:https?|ftp)://|\\\\[\w.-]+\\", re.I)
REG_RUN = re.compile(r"\\currentversion\\(?:policies\\explorer\\)?run(?:once)?(?:\b|\\)", re.I)
REG_WINLOGON = re.compile(r"\\winlogon\b.*\b(?:shell|userinit)\b", re.I)
REG_IFEO = re.compile(r"image file execution options\\.*\bdebugger\b", re.I)
STARTUP = re.compile(r"\\start menu\\programs\\startup\\", re.I)
WMI_SUB = re.compile(
    r"__eventfilter|commandlineeventconsumer|activescripteventconsumer|"
    r"__filtertoconsumerbinding|root\\subscription|register-wmievent|register-cimindicationevent",
    re.I,
)
DEFENDER_OFF = re.compile(
    r"set-mppreference\b[^|;]*-disable\w+\b(?!\s+(?:\$false|0|false)\b)|"
    r"add-mppreference\b[^|;]*-exclusion(?:path|process|extension|ipaddress)|"
    r"\b(?:sc|sc\.exe)\s+(?:stop|config|delete)\s+windefend\b|\bnet1?\s+stop\s+windefend\b|"
    r"\bdisableantispyware\b|"
    r"\bnetsh\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+disable)",
    re.I,
)
AUDIT_OFF = re.compile(r"\bauditpol\b.*(?:/clear|/remove|disable)", re.I)
LOG_CLEAR = re.compile(
    r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\bclear-eventlog\b|\bremove-eventlog\b|"
    r"\bwevtutil(?:\.exe)?\s+(?:sl|set-log)\b.*\s/e:false",
    re.I,
)
RECOVERY = re.compile(
    r"\bvssadmin(?:\.exe)?\s+(?:delete\s+shadows|resize\s+shadowstorage)|"
    r"\bwmic(?:\.exe)?\b.*\bshadowcopy\s+delete|"
    r"win32_shadowcopy\b.*(?:delete|remove-)|"
    r"\bbcdedit(?:\.exe)?\b.*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)|"
    r"\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup|backup)",
    re.I,
)
CRED_DUMP = re.compile(
    r"\breg(?:\.exe)?\s+save\s+(?:hklm|hkey_local_machine)\\(?:sam|system|security)\b|"
    r"comsvcs(?:\.dll)?[\s,#]+.*minidump|\bminidump\b.*\blsass|\blsass\b.*\bminidump\b|"
    r"procdump\w*(?:\.exe)?\b.*\blsass|sekurlsa::|lsadump::|kerberos::|\bmimikatz\b|"
    r"\bntdsutil\b.*\bifm\b|out-minidump",
    re.I,
)
CRED_NAMES = {"mimikatz", "mimikatz64", "pypykatz", "lazagne", "procdump", "procdump64", "nanodump"}
PASSWORD_WORDS = re.compile(r"\b(?:c?password|passwd|pwd|credential\w*|secret)\b", re.I)
# Windows processes that only ever run from System32 (explorer.exe from %SystemRoot%).
SYSTEM_NAMES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "services.exe", "winlogon.exe",
    "wininit.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "lsm.exe",
    "rundll32.exe", "runtimebroker.exe", "sihost.exe", "taskmgr.exe", "dwm.exe", "explorer.exe",
}  # fmt: skip
SYS_DIR = re.compile(r"^[a-z]:\\windows\\(?:system32|syswow64)\\[^\\]+$", re.I)
EXPLORER = re.compile(r"^[a-z]:\\windows\\explorer\.exe$", re.I)


def _brief(cmd: str) -> str:
    """Command line for a reason: the program's folder dropped, 60 characters."""
    m = re.match(r'\s*"([^"]*)"\s*(.*)|\s*(\S+)\s*(.*)', cmd, re.S)
    if m:
        prog, rest = (m.group(1), m.group(2)) if m.group(1) is not None else m.group(3, 4)
        base = re.split(r"[\\\\/]", prog)[-1]
        cmd = f"{base} {rest}".strip()
    return _short(cmd, 60)


def _flags(cmd: str) -> set[str]:
    """findstr-style flags: '/si' -> {'s', 'i'}; '-s' too."""
    out: set[str] = set()
    for t in cmd.split()[1:]:
        if re.fullmatch(r"[/-][a-z]+", t, re.I):
            out |= set(t[1:].lower())
    return out


def windows_process(e: dict[str, Any]) -> HostVerdict | None:
    n, exe, cmd = wname(e.get("name")), e.get("exe") or "", e.get("cmdline") or ""
    low = cmd.lower().replace('"', "")
    parent = wname(e.get("parent_name"))
    subject = exe or n
    d = {"name": e.get("name"), "exe": exe or None, "cmdline": _short(cmd, 200) or None}
    if n == "net1" and parent == "net":  # net.exe re-runs itself as net1.exe: one alert, not two
        return None
    s = _brief(cmd)
    # 4688 keeps the command line as the parent wrote it: PowerShell quotes the full path
    # ("C:\Windows\system32\reg.exe" save ...). Match on 'reg save ...' either way.
    cmdx = re.sub(r"(?i)\.exe\b", "", cmd.replace('"', ""))

    # 1. obfuscated / hidden / download-and-run PowerShell
    if n in PS:
        why = []
        if PS_ENCODED.search(cmd):
            why.append("hidden (encoded) commands")
        if PS_IEX.search(cmd) and PS_FETCH.search(cmd):
            why.append("code fetched or decoded and run straight away")
        if why:
            return _hit(
                "ps_obfuscated", "high",
                f"PowerShell was started with {' and '.join(why)} ({s}).", subject,
                {**d, "also": "T1027"},
            )  # fmt: skip
        if PS_HIDDEN.search(cmd) and PS_FETCH.search(cmd):
            return _hit(
                "ps_obfuscated", "medium",
                f"PowerShell was started in a hidden window to fetch something ({s}).",
                subject, {**d, "also": "T1027"},
            )  # fmt: skip

    # 2. built-in Windows programs abused to download or run code
    if n == "certutil" and re.search(r"[-/](?:urlcache|verifyctl)\b", low) and URLISH.search(cmd):
        return _hit(
            "lolbin_download", "high",
            f"A built-in Windows tool (certutil) was used to download a file ({s}).", subject, d,
        )  # fmt: skip
    if n == "certutil" and re.search(r"[-/]decode(?:hex)?\b", low):
        return _hit(
            "lolbin_decode", "medium",
            f"A built-in Windows tool (certutil) decoded a hidden file ({s}).", subject, d,
        )  # fmt: skip
    if n == "bitsadmin" and re.search(r"/(?:transfer|addfile)\b", low) and URLISH.search(cmd):
        return _hit(
            "lolbin_download", "high",
            f"A built-in Windows tool (bitsadmin) was used to download a file ({s}).",
            subject, d,
        )  # fmt: skip
    proxy = (
        (n == "mshta" and re.search(r"https?://|javascript:|vbscript:", low))
        or (n == "rundll32" and re.search(r"javascript:|url\.dll,|ieframe\.dll,|https?://", low))
        or (n == "regsvr32" and re.search(r"/i:\s*https?://|scrobj(?:\.dll)?", low))
        or (n == "msiexec" and re.search(r"[-/](?:i|package)\b.*https?://", low))
    )
    if proxy:
        return _hit(
            "proxy_exec", "high",
            f"A built-in Windows program was used to run code from the internet or a script "
            f"({s}).", subject, d,
        )  # fmt: skip

    # 3. persistence
    if (n == "schtasks" and re.search(r"[-/]create\b", low)) or (
        n in PS and "register-scheduledtask" in low
    ):
        return _hit(
            "sched_task", "medium",
            f"A scheduled task was created so a program starts by itself ({s}).", subject, d,
        )  # fmt: skip
    if (n == "reg" and re.search(r"\sadd\s", low)) or (
        n in PS and re.search(r"(?:set|new)-itemproperty", low)
    ):
        if REG_RUN.search(cmd):
            return _hit(
                "run_key", "medium",
                f"A program was added to the list that starts at every log-in ({s}).",
                subject, d,
            )  # fmt: skip
        if REG_WINLOGON.search(cmd):
            return _hit(
                "winlogon", "high",
                f"The Windows log-in program was told to start something extra ({s}).",
                subject, d,
            )  # fmt: skip
        if REG_IFEO.search(cmd):
            return _hit(
                "ifeo", "high",
                f"A Windows program was rigged to start something else instead ({s}).",
                subject, d,
            )  # fmt: skip
    writes = re.search(r"\b(?:copy|move|xcopy|robocopy|copy-item|move-item|set-content|"
                       r"out-file)\b|>", low)  # fmt: skip
    if (n in ("cmd", "xcopy", "robocopy") or n in PS) and STARTUP.search(cmd) and writes:
        return _hit(
            "run_key", "medium",
            f"A file was put in the Startup folder so it runs at every log-in ({s}).",
            subject, d,
        )  # fmt: skip
    if (n == "sc" and re.search(r"\screate\s", low)) or (n in PS and "new-service" in low):
        return _hit(
            "new_service", "medium",
            f"A new Windows service was created; it can start by itself at boot ({s}).",
            subject, d,
        )  # fmt: skip
    if (n == "wmic" or n in PS or n == "mofcomp") and WMI_SUB.search(cmd):
        return _hit(
            "wmi_persist", "high",
            f"A hidden WMI trigger was set up to run a program automatically ({s}).", subject, d,
        )  # fmt: skip

    # 4. accounts
    if n in ("net", "net1"):
        if re.search(
            r"\slocalgroup\s+(?:administrators|\"?remote desktop users\"?)\s.*/add\b", low
        ):
            return _hit(
                "admin_grant", "high",
                f"An account was given administrator rights ({s}).", subject, d,
            )  # fmt: skip
        if re.search(r"\suser\s+\S+.*\s/add\b", low):
            return _hit(
                "new_account", "medium", f"A new user account was created ({s}).", subject, d
            )  # fmt: skip
    if n in PS:
        if re.search(r"add-localgroupmember\b.*\badministrators\b", low):
            return _hit(
                "admin_grant", "high",
                f"An account was given administrator rights ({s}).", subject, d,
            )  # fmt: skip
        if "new-localuser" in low:
            return _hit(
                "new_account", "medium", f"A new user account was created ({s}).", subject, d
            )  # fmt: skip

    # 5. credential theft
    if n in CRED_NAMES or CRED_DUMP.search(cmdx):
        return _hit(
            "cred_dump", "high",
            f"A program tried to copy Windows' stored passwords ({s}).", subject, d,
        )  # fmt: skip
    hunt = (
        (n == "findstr" and "s" in _flags(cmd) and PASSWORD_WORDS.search(cmd))
        or (n == "reg" and re.search(r"\squery\s", low) and re.search(r"/f\s+\"?\w*pass", low))
        or (n == "cmdkey" and "/list" in low)
        or (n in PS and re.search(r"select-string\b.*-pattern\s+\S*pass", low)
            and re.search(r"\s-recurse\b|get-childitem\b.*-recurse", low))
    )  # fmt: skip
    if hunt:
        return _hit(
            "cred_hunt", "medium",
            f"Someone searched the computer for saved passwords ({s}).", subject, d,
        )  # fmt: skip

    # 6. turning off defences, wiping logs and backups
    if (n in PS or n in ("sc", "net", "net1", "reg", "netsh", "cmd")) and DEFENDER_OFF.search(cmdx):
        return _hit(
            "kill_security", "high",
            f"Windows' built-in protection was switched off or told to look away ({s}).",
            subject, d,
        )  # fmt: skip
    if n == "auditpol" and AUDIT_OFF.search(cmdx):
        return _hit(
            "kill_security", "high",
            f"Windows' activity recording was switched off ({s}).", subject, d,
        )  # fmt: skip
    if LOG_CLEAR.search(cmdx) and (n in PS or n in ("wevtutil", "cmd")):
        return _hit(
            "log_clear", "high",
            f"Windows' event logs were wiped. Intruders do this to hide ({s}).", subject, d,
        )  # fmt: skip
    if RECOVERY.search(cmdx) and (
        n in PS or n in ("vssadmin", "wmic", "bcdedit", "wbadmin", "cmd")
    ):
        return _hit(
            "inhibit_recovery", "high",
            f"Backups or recovery options were deleted. Ransomware does this first ({s}).",
            subject, d,
        )  # fmt: skip
    if n in ("takeown", "icacls") and re.search(r"\\windows\\system32\\\S+\.exe", low):
        return _hit(
            "system_bin", "medium",
            f"Someone took control of a core Windows program file ({s}).", subject, d,
        )  # fmt: skip

    # 7. a system program name running from the wrong folder
    nm = (e.get("name") or "").lower()
    xe = re.sub(r"^(?:\\\\\?\\|\\\?\?\\)", "", exe)
    if nm in SYSTEM_NAMES and WIN_PATH.match(xe):
        ok = EXPLORER.match(xe) if nm == "explorer.exe" else SYS_DIR.match(xe)
        if not ok and xe.lower().rsplit("\\", 1)[-1] == nm:
            return _hit(
                "masq_location", "high",
                f"A program named like a Windows system program runs from an unusual folder "
                f"({_short(exe)}).", f"{nm}>{exe}", d,
            )  # fmt: skip
    return None


# ------------------------------------------------------------------ macOS, processes
LAUNCH_DIRS = re.compile(r"/Library/Launch(Agents|Daemons)/", re.I)


def macos_process(e: dict[str, Any]) -> HostVerdict | None:
    name = (e.get("name") or "").lower()
    exe, cmd = e.get("exe") or "", e.get("cmdline") or ""
    low, t = cmd.lower(), cmd.split()[1:]
    subject = exe or name
    d = {"name": e.get("name"), "exe": exe or None, "cmdline": _short(cmd, 200) or None}
    s = _brief(cmd)
    if (
        name == "osascript"
        and "display dialog" in low
        and ("hidden answer" in low or re.search(r"passw", low))
    ):
        return _hit(
            "fake_prompt", "high",
            f"A pop-up asking for your password was shown by a script, not by macOS ({s}).",
            subject, d,
        )  # fmt: skip
    # Sub-commands are looked up anywhere in the arguments (not only first), so wrappers and
    # option orders do not hide them.
    if name == "security" and (
        "dump-keychain" in t
        or ({"find-generic-password", "find-internet-password"} & set(t) and {"-w", "-g"} & set(t))
    ):
        return _hit(
            "keychain", "high",
            f"A program read saved passwords out of the macOS keychain ({s}).", subject, d,
        )  # fmt: skip
    if (name == "spctl" and any(x in ("--master-disable", "--global-disable", "--disable")
                                for x in t)) or (
        name == "xattr" and "com.apple.quarantine" in low
        and any(re.fullmatch(r"-[a-z]*d[a-z]*", x) for x in t)
    ):  # fmt: skip
        return _hit(
            "gatekeeper_off", "medium",
            f"macOS's check on downloaded apps was switched off or removed ({s}).", subject, d,
        )  # fmt: skip
    if (name == "csrutil" and "disable" in t) or (name == "tccutil" and "reset" in t):
        return _hit(
            "kill_security", "high",
            f"A macOS security protection was switched off or reset ({s}).", subject, d,
        )  # fmt: skip
    if name == "log" and "erase" in t:
        return _hit(
            "log_tamper", "high",
            f"The macOS activity log was erased. Intruders do this to hide ({s}).", subject, d,
        )  # fmt: skip
    if name == "tmutil" and {"disable", "delete"} & set(t):
        return _hit(
            "inhibit_recovery", "high",
            f"Time Machine backups were switched off or deleted ({s}).", subject, d,
        )  # fmt: skip
    if name == "dscl":
        if {"-append", "-merge"} & set(t) and re.search(r"/groups/admin\b", low):
            return _hit(
                "admin_grant", "high", f"An account was given administrator rights ({s}).",
                subject, d,
            )  # fmt: skip
        if "-create" in t and re.search(r"/users/[^\s/]+(?:\s|$)", low):
            return _hit("new_account", "medium", f"A new user account was created ({s}).",
                        subject, d)  # fmt: skip
    if name == "dseditgroup" and "admin" in t and "-a" in t:
        return _hit(
            "admin_grant", "high", f"An account was given administrator rights ({s}).",
            subject, d,
        )  # fmt: skip
    if name == "sysadminctl" and "-adduser" in low:
        return _hit("new_account", "medium", f"A new user account was created ({s}).",
                    subject, d)  # fmt: skip
    if name == "launchctl" and {"load", "bootstrap", "submit"} & set(t):
        m = LAUNCH_DIRS.search(cmd)
        if m and not re.search(r"(?:^|\s)/System/", cmd) and "com.cybertron.agent" not in cmd:
            daemon = m.group(1).lower() == "daemons"
            return _hit(
                "launch_daemon" if daemon else "launch_agent", "medium",
                f"A program was set to start by itself at "
                f"{'boot' if daemon else 'log-in'} ({s}).", subject, d,
            )  # fmt: skip
    return None


MAC_ONLY = {"osascript", "security", "spctl", "xattr", "csrutil", "tccutil", "log", "tmutil",
            "dscl", "dseditgroup", "sysadminctl", "launchctl"}  # fmt: skip


def os_process_rules(e: dict[str, Any]) -> HostVerdict | None:
    if is_windows(e):
        return windows_process(e)
    if (e.get("name") or "").lower() in MAC_ONLY:
        return macos_process(e)
    return None


# ------------------------------------------------------------------ discovery keys
WIN_RECON = {"whoami", "systeminfo", "nltest", "quser", "hostname", "arp", "netstat", "route",
             "ipconfig", "tasklist", "net", "wmic", "query", "sw_vers", "system_profiler",
             "dscl", "scutil", "networksetup", "csrutil", "spctl"}  # fmt: skip


def recon_key(name: str, cmd: str) -> str | None:
    """'Look around' label for a Windows or macOS command, else None (Linux: host._recon_key)."""
    n = wname(name)
    if n not in WIN_RECON:
        return None
    t = [x.lower() for x in cmd.split()[1:]]
    if n == "net":
        sub = next((x for x in t if not x.startswith("/")), "")
        ok = {"user", "users", "group", "localgroup", "view", "accounts", "share", "session"}
        return f"net-{sub}" if sub in ok else None
    if n == "ipconfig":
        return "ipconfig" if "/all" in t else None
    if n == "tasklist":
        return "tasklist" if {"/v", "/svc"} & set(t) else None
    if n == "query":
        return "quser" if t[:1] in (["user"], ["session"]) else None
    if n == "wmic":
        return "wmic" if re.search(r"computersystem|useraccount|qfe|\bos\b|group", " ".join(t)) \
            else None  # fmt: skip
    if n == "dscl":
        return "dscl" if any(x in ("list", "-list", "read", "-read") for x in t) else None
    if n == "scutil":
        return "scutil" if any(x in ("--get", "--dns", "--nwi", "--proxy") for x in t) else None
    if n == "networksetup":
        return "networksetup" if any(x.startswith("-list") for x in t) else None
    if n in ("csrutil", "spctl"):
        return n if "status" in t or "--status" in t else None
    return n


# ------------------------------------------------------------------ files and registry
WIN_SERVICING_TMP = re.compile(
    r"\\(?:dismhost|mpsigstub|mpam-fe|mpam-d|mpas-fe|am_delta\w*|am_base\w*|nis_full\w*)\.exe$",
    re.I,
)
ACCESSIBILITY = re.compile(
    r"\\(?:sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe$", re.I
)
INSTALLERS = {"installd", "system_installd", "package_script_service", "installer"}


def os_file_rules(e: dict[str, Any]) -> tuple[bool, HostVerdict | None]:
    """(handled, verdict). handled=False: fall through to the Linux-shaped file rules."""
    path, cat, change = e.get("path") or "", e.get("category"), e.get("change")
    d = {"path": path, "category": cat, "change": change}
    low = path.lower()
    s = _short(path)
    if low.startswith(("hklm\\", "hku\\")):  # registry value reported by the Windows agent
        if change == "deleted":
            return True, None
        if "\\currentcontrolset\\services\\" in low:
            return True, _hit("new_service", "medium",
                              f"A new Windows service was added; it can start by itself at "
                              f"boot ({s}).", path, d)  # fmt: skip
        if "\\image file execution options\\" in low:
            return True, _hit("ifeo", "high", "A Windows program was rigged to start "
                              f"something else instead ({s}).", path, d)  # fmt: skip
        if "\\winlogon\\" in low:
            return True, _hit("winlogon", "high", "The Windows log-in program was told to "
                              f"start something extra ({s}).", path, d)  # fmt: skip
        return True, _hit("run_key", "medium", "A program was added to the list that starts "
                          f"at every log-in ({s}).", path, d)  # fmt: skip
    if WIN_PATH.match(path):
        if "\\system32\\tasks\\" in low:
            if change != "created" or "\\system32\\tasks\\microsoft\\" in low:
                return True, None  # Windows updates rewrite their own tasks
            return True, _hit("sched_task", "medium", "A scheduled task was created so a "
                              f"program starts by itself ({s}).", path, d)  # fmt: skip
        if STARTUP.search(path):
            if change == "deleted" or low.endswith("\\desktop.ini"):
                return True, None
            return True, _hit("run_key", "medium", "A file was put in the Startup folder so "
                              f"it runs at every log-in ({s}).", path, d)  # fmt: skip
        if cat == "tmp_exec" and WIN_SERVICING_TMP.search(path):
            return True, None  # Windows Update / Defender helpers unpack into Temp
        if cat == "system_bin":
            if ACCESSIBILITY.search(path) and change != "deleted":
                why = f"A Windows accessibility program was replaced, a known backdoor ({s})."
                return True, _hit("system_bin", "high", why, path, d)
            if change != "created":
                return True, None  # monthly updates rewrite System32
        if low.endswith("\\drivers\\etc\\hosts") and change != "deleted":
            return True, _hit("hosts_file", "medium", "The file that decides which address "
                              f"a website name goes to was changed ({s}).", path, d)  # fmt: skip
        return False, None
    # macOS
    if (e.get("by_name") or "") in INSTALLERS:
        return False, None
    m = LAUNCH_DIRS.search(path)
    if m and path.endswith(".plist"):
        if change == "deleted" or path.endswith("/com.cybertron.agent.plist"):  # our own
            return True, None
        daemon = m.group(1).lower() == "daemons"
        return True, _hit(
            "launch_daemon" if daemon else "launch_agent", "medium",
            f"A program was set to start by itself at {'boot' if daemon else 'log-in'} "
            f"({s}).", path, d,
        )  # fmt: skip
    if "backgroundtaskmanagement" in low:
        # macOS's login-item database (.btm) is rewritten every few minutes on its own; a change
        # says nothing about what was added, so it is never an alert (agents up to 0.8.0 still
        # send it). Login items installed as LaunchAgent/LaunchDaemon plists are caught above.
        return True, None
    if path in ("/etc/hosts", "/private/etc/hosts") and change != "deleted":
        return True, _hit("hosts_file", "medium", "The file that decides which address a "
                          f"website name goes to was changed ({s}).", path, d)  # fmt: skip
    return False, None
