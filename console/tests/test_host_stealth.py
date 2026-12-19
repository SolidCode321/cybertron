"""Host rules: timers, cron drops, LD_PRELOAD, masquerading, cred hunting, timestomp, kills."""

from __future__ import annotations

import pytest

from app.detection.host import rules


def proc(name: str, cmd: str, exe: str = "", **kw) -> dict:
    return {"kind": "process", "name": name, "cmdline": cmd, "exe": exe, "parent_chain": [], **kw}


HITS = [
    (proc("systemd-run", "systemd-run --on-calendar=hourly /bin/true"), "host_timer_persist"),
    (proc("systemctl", "systemctl enable --now x.timer"), "host_timer_persist"),
    (proc("cp", "cp x.timer /etc/systemd/system/x.timer"), "host_timer_persist"),
    (proc("tee", "tee /etc/cron.daily/zz"), "host_cron_drop"),
    (proc("env", "env LD_PRELOAD=/x/y.so ls"), "host_ld_preload"),
    (proc("tee", "tee /etc/ld.so.preload"), "host_ld_preload"),
    (proc("sleep", "[kworker/0:1] 4", "/usr/bin/sleep"), "host_masquerade"),
    (proc("sleep", "sshd 9", "/usr/bin/sleep"), "host_masquerade"),
    (proc("grep", "grep -rIl password /etc /home", "/usr/bin/grep"), "host_cred_hunt"),
    (proc("find", "find / -name id_rsa", "/usr/bin/find"), "host_cred_hunt"),
    (proc("cat", "cat /root/.aws/credentials"), "host_cred_hunt"),
    (proc("touch", "touch -r /bin/ls /tmp/x"), "host_timestomp"),
    (proc("touch", "touch -d 2019-01-01 /etc/x"), "host_timestomp"),
    (proc("pkill", "pkill -9 auditd"), "host_kill_security"),
    (proc("systemctl", "systemctl disable --now rsyslog"), "host_kill_security"),
]
QUIET = [
    proc("sshd", "sshd: ubuntu [priv]", "/usr/sbin/sshd"),
    proc("sh", "sh -c true", "/usr/bin/dash"),
    proc("python3", "python3 app.py", "/usr/bin/python3.12"),
    proc("systemd", "(sd-pam)", "/usr/lib/systemd/systemd"),
    proc("grep", "grep -r token /home/ubuntu/proj/src", "/usr/bin/grep"),
    proc("grep", "grep -i error /var/log/syslog", "/usr/bin/grep"),
    proc("touch", "touch /tmp/x"),
    proc("touch", "touch -d now /tmp/x"),
    proc("systemctl", "systemctl restart rsyslog"),
    proc("systemctl", "systemctl stop nginx"),
    proc("cat", "cat /etc/hostname"),
    proc("ssh", "ssh -i /home/u/.ssh/id_rsa host"),
    proc("sleep", "[x] 1", "/usr/bin/sleep", mnt_ns_host=False),
]


@pytest.mark.parametrize(("e", "kind"), HITS)
def test_hits(e, kind):
    v = rules(e)
    assert v is not None
    assert v.kind == kind


@pytest.mark.parametrize("e", QUIET)
def test_quiet(e):
    assert rules(e) is None


def test_cron_drop_file_event():
    e = {
        "kind": "file",
        "path": "/etc/cron.hourly/x",
        "change": "created",
        "category": "persistence",
    }
    assert rules(e).kind == "host_cron_drop"
