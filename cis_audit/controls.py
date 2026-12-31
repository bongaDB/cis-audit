"""The CIS control catalog (a read-only subset).

Control numbers follow the **CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0**
numbering. Each control carries its real CIS id, reference, check logic, and
remediation. Checks that cannot be reliably automated are returned as MANUAL
rather than guessed.
"""
from __future__ import annotations

import os

from .checks_core import (Check, Result, check_file_perms, file_mode, run,
                          sshd_option, sysctl)

CIS = "CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0"


# --- filesystem / kernel modules (section 1) --------------------------------

def _module_disabled(mod: str):
    def f():
        rc, out, _ = run(["modprobe", "-n", "-v", mod])
        loaded_rc, loaded, _ = run(["lsmod"])
        # "install /bin/true" or "install /bin/false" => effectively disabled
        disabled = ("install /bin/true" in out or "install /bin/false" in out
                    or rc != 0)
        is_loaded = any(line.split() and line.split()[0] == mod
                        for line in loaded.splitlines())
        if is_loaded:
            return Result.FAIL, f"module {mod} is currently loaded"
        if disabled:
            return Result.PASS, f"module {mod} is not loadable"
        return Result.FAIL, f"module {mod} appears loadable"
    return f


# --- permissions (section 6.1 / 7.1) ----------------------------------------

def _perm(path, mode):
    return lambda: check_file_perms(path, mode)


def _world_writable():
    # read-only scan of a few common dirs (full-fs scan is slow; keep bounded)
    rc, out, _ = run(["find", "/etc", "/usr/bin", "/usr/sbin",
                      "-xdev", "-type", "f", "-perm", "-0002"])
    hits = [l for l in out.splitlines() if l.strip()]
    if hits:
        return Result.FAIL, f"{len(hits)} world-writable file(s), e.g. {hits[0]}"
    return Result.PASS, "no world-writable files in /etc,/usr/bin,/usr/sbin"


# --- SSH (section 5.3) ------------------------------------------------------

def _sshd_equals(opt, want, control_desc=""):
    def f():
        val = sshd_option(opt)
        if val is None:
            return Result.MANUAL, f"could not read sshd -T ({opt}); run as root with sshd installed"
        if val.lower() == want.lower():
            return Result.PASS, f"{opt} = {val}"
        return Result.FAIL, f"{opt} = {val} (expected {want})"
    return f


def _sshd_maxauth(limit=4):
    def f():
        val = sshd_option("maxauthtries")
        if val is None:
            return Result.MANUAL, "could not read sshd -T (maxauthtries); run as root"
        try:
            n = int(val)
        except ValueError:
            return Result.ERROR, f"maxauthtries not an int: {val}"
        if n <= limit:
            return Result.PASS, f"maxauthtries = {n} (<= {limit})"
        return Result.FAIL, f"maxauthtries = {n} (> {limit})"
    return f


# --- sysctl / network (section 3.3) -----------------------------------------

def _sysctl_equals(key, want):
    def f():
        val = sysctl(key)
        if val is None:
            return Result.ERROR, f"could not read sysctl {key}"
        if val == want:
            return Result.PASS, f"{key} = {val}"
        return Result.FAIL, f"{key} = {val} (expected {want})"
    return f


# --- auditd (section 4.1) ---------------------------------------------------

def _pkg_installed(pkg):
    def f():
        rc, out, _ = run(["dpkg-query", "-W", "-f=${Status}", pkg])
        if rc == 0 and "install ok installed" in out:
            return Result.PASS, f"{pkg} is installed"
        return Result.FAIL, f"{pkg} is not installed"
    return f


def _service_enabled(svc):
    def f():
        rc, out, _ = run(["systemctl", "is-enabled", svc])
        state = out.strip()
        if state == "enabled":
            return Result.PASS, f"{svc} is enabled"
        if state in ("", "unknown") or rc == 127:
            return Result.MANUAL, f"could not determine {svc} state ({state or 'no systemd?'})"
        return Result.FAIL, f"{svc} is {state or 'not enabled'}"
    return f


# --- login.defs password policy (section 5.4.1) -----------------------------

def _login_defs(key, want_max=None, want_min=None):
    def f():
        try:
            with open("/etc/login.defs", "r", encoding="utf-8") as fh:
                lines = fh.readlines()
        except OSError:
            return Result.ERROR, "/etc/login.defs not found"
        val = None
        for ln in lines:
            s = ln.strip()
            if s and not s.startswith("#") and s.split()[0] == key:
                val = s.split()[1]
                break
        if val is None:
            return Result.FAIL, f"{key} not set in /etc/login.defs"
        try:
            n = int(val)
        except ValueError:
            return Result.MANUAL, f"{key} = {val} (non-numeric, review)"
        if want_max is not None and n > want_max:
            return Result.FAIL, f"{key} = {n} (expected <= {want_max})"
        if want_min is not None and n < want_min:
            return Result.FAIL, f"{key} = {n} (expected >= {want_min})"
        return Result.PASS, f"{key} = {n}"
    return f


# --- user/account hygiene (section 6.2) -------------------------------------

def _no_empty_passwords():
    try:
        with open("/etc/shadow", "r", encoding="utf-8") as fh:
            empties = [ln.split(":")[0] for ln in fh if ln.count(":") >= 1
                       and ln.split(":")[1] == ""]
    except OSError:
        return Result.MANUAL, "cannot read /etc/shadow (run as root)"
    if empties:
        return Result.FAIL, f"accounts with empty password: {', '.join(empties)}"
    return Result.PASS, "no accounts with empty password"


def _root_is_only_uid0():
    try:
        with open("/etc/passwd", "r", encoding="utf-8") as fh:
            uid0 = [ln.split(":")[0] for ln in fh if ln.count(":") >= 2
                    and ln.split(":")[2] == "0"]
    except OSError:
        return Result.ERROR, "cannot read /etc/passwd"
    if uid0 == ["root"]:
        return Result.PASS, "only root has UID 0"
    return Result.FAIL, f"UID 0 accounts: {', '.join(uid0)}"


# ---------------------------------------------------------------------------
# The catalog
# ---------------------------------------------------------------------------

CONTROLS: list[Check] = [
    # Filesystem kernel modules
    Check("1.1.1.1", "Ensure cramfs kernel module is not available", "Filesystem",
          CIS, "Unneeded filesystems increase attack surface.",
          "Add 'install cramfs /bin/false' and 'blacklist cramfs' under /etc/modprobe.d/.",
          _module_disabled("cramfs")),
    Check("1.1.1.2", "Ensure freevxfs kernel module is not available", "Filesystem",
          CIS, "Unneeded filesystems increase attack surface.",
          "Blacklist freevxfs in /etc/modprobe.d/.",
          _module_disabled("freevxfs")),
    Check("1.1.1.4", "Ensure squashfs kernel module is not available", "Filesystem",
          CIS, "Unneeded filesystems increase attack surface.",
          "Blacklist squashfs in /etc/modprobe.d/ (note: snaps use squashfs).",
          _module_disabled("squashfs")),
    Check("1.1.1.5", "Ensure udf kernel module is not available", "Filesystem",
          CIS, "Unneeded filesystems increase attack surface.",
          "Blacklist udf in /etc/modprobe.d/.",
          _module_disabled("udf")),

    # Permissions on critical files
    Check("6.1.1", "Ensure permissions on /etc/passwd are configured", "Permissions",
          CIS, "/etc/passwd must be readable but not writable by non-root.",
          "chown root:root /etc/passwd ; chmod 644 /etc/passwd",
          _perm("/etc/passwd", 0o644)),
    Check("6.1.2", "Ensure permissions on /etc/passwd- are configured", "Permissions",
          CIS, "Backup of passwd must be protected.",
          "chown root:root /etc/passwd- ; chmod 644 /etc/passwd-",
          _perm("/etc/passwd-", 0o644)),
    Check("6.1.3", "Ensure permissions on /etc/group are configured", "Permissions",
          CIS, "/etc/group must not be writable by non-root.",
          "chown root:root /etc/group ; chmod 644 /etc/group",
          _perm("/etc/group", 0o644)),
    Check("6.1.5", "Ensure permissions on /etc/shadow are configured", "Permissions",
          CIS, "/etc/shadow holds password hashes; must be tightly restricted.",
          "chown root:shadow /etc/shadow ; chmod 640 /etc/shadow",
          lambda: check_file_perms("/etc/shadow", 0o640, want_uid=0, want_gid=_gid("shadow"))),
    Check("6.1.7", "Ensure permissions on /etc/gshadow are configured", "Permissions",
          CIS, "/etc/gshadow holds group password hashes.",
          "chown root:shadow /etc/gshadow ; chmod 640 /etc/gshadow",
          lambda: check_file_perms("/etc/gshadow", 0o640, want_uid=0, want_gid=_gid("shadow"))),
    Check("6.1.9", "Ensure no world-writable files exist (sampled)", "Permissions",
          CIS, "World-writable files can be modified by any user.",
          "Review and remove the world-writable bit: chmod o-w <file>.",
          _world_writable),

    # SSH server
    Check("5.3.1", "Ensure permissions on /etc/ssh/sshd_config are configured", "SSH",
          CIS, "sshd_config must not be writable by non-root.",
          "chown root:root /etc/ssh/sshd_config ; chmod 600 /etc/ssh/sshd_config",
          _perm("/etc/ssh/sshd_config", 0o600)),
    Check("5.3.7", "Ensure sshd PermitRootLogin is disabled", "SSH",
          CIS, "Root should not log in directly over SSH.",
          "Set 'PermitRootLogin no' in sshd_config and reload sshd.",
          _sshd_equals("permitrootlogin", "no")),
    Check("5.3.8", "Ensure sshd PermitEmptyPasswords is disabled", "SSH",
          CIS, "Empty passwords must never be accepted.",
          "Set 'PermitEmptyPasswords no' in sshd_config.",
          _sshd_equals("permitemptypasswords", "no")),
    Check("5.3.9", "Ensure sshd HostbasedAuthentication is disabled", "SSH",
          CIS, "Host-based auth is weak and should be off.",
          "Set 'HostbasedAuthentication no' in sshd_config.",
          _sshd_equals("hostbasedauthentication", "no")),
    Check("5.3.10", "Ensure sshd IgnoreRhosts is enabled", "SSH",
          CIS, "Rhosts files must be ignored.",
          "Set 'IgnoreRhosts yes' in sshd_config.",
          _sshd_equals("ignorerhosts", "yes")),
    Check("5.3.12", "Ensure sshd MaxAuthTries is <= 4", "SSH",
          CIS, "Limiting auth attempts slows brute force.",
          "Set 'MaxAuthTries 4' in sshd_config.",
          _sshd_maxauth(4)),
    Check("5.3.14", "Ensure sshd X11Forwarding is disabled", "SSH",
          CIS, "X11 forwarding exposes the X server.",
          "Set 'X11Forwarding no' in sshd_config.",
          _sshd_equals("x11forwarding", "no")),

    # sysctl / network
    Check("3.3.1", "Ensure IP forwarding is disabled", "Network",
          CIS, "A host that is not a router should not forward packets.",
          "sysctl net.ipv4.ip_forward=0 (persist in /etc/sysctl.d/).",
          _sysctl_equals("net.ipv4.ip_forward", "0")),
    Check("3.3.2", "Ensure packet redirect sending is disabled", "Network",
          CIS, "Only routers should send ICMP redirects.",
          "sysctl net.ipv4.conf.all.send_redirects=0.",
          _sysctl_equals("net.ipv4.conf.all.send_redirects", "0")),
    Check("3.3.5", "Ensure ICMP redirects are not accepted", "Network",
          CIS, "Accepting redirects allows route table manipulation.",
          "sysctl net.ipv4.conf.all.accept_redirects=0.",
          _sysctl_equals("net.ipv4.conf.all.accept_redirects", "0")),
    Check("3.3.7", "Ensure reverse path filtering is enabled", "Network",
          CIS, "rp_filter mitigates spoofed source addresses.",
          "sysctl net.ipv4.conf.all.rp_filter=1.",
          _sysctl_equals("net.ipv4.conf.all.rp_filter", "1")),
    Check("3.3.8", "Ensure TCP SYN cookies are enabled", "Network",
          CIS, "SYN cookies mitigate SYN flood DoS.",
          "sysctl net.ipv4.tcp_syncookies=1.",
          _sysctl_equals("net.ipv4.tcp_syncookies", "1")),

    # auditd
    Check("4.1.1.1", "Ensure auditd is installed", "Auditing",
          CIS, "auditd records security-relevant events.",
          "apt install auditd audispd-plugins.",
          _pkg_installed("auditd")),
    Check("4.1.1.2", "Ensure auditd service is enabled", "Auditing",
          CIS, "auditd must run at boot to capture events.",
          "systemctl --now enable auditd.",
          _service_enabled("auditd")),

    # password policy
    Check("5.4.1.1", "Ensure PASS_MAX_DAYS is configured (<= 365)", "Password Policy",
          CIS, "Passwords should expire periodically.",
          "Set PASS_MAX_DAYS 365 in /etc/login.defs.",
          _login_defs("PASS_MAX_DAYS", want_max=365)),
    Check("5.4.1.2", "Ensure PASS_MIN_DAYS is configured (>= 1)", "Password Policy",
          CIS, "Prevent users cycling passwords instantly.",
          "Set PASS_MIN_DAYS 1 in /etc/login.defs.",
          _login_defs("PASS_MIN_DAYS", want_min=1)),
    Check("5.4.1.4", "Ensure PASS_WARN_AGE is configured (>= 7)", "Password Policy",
          CIS, "Warn users before expiry.",
          "Set PASS_WARN_AGE 7 in /etc/login.defs.",
          _login_defs("PASS_WARN_AGE", want_min=7)),

    # account hygiene
    Check("6.2.1", "Ensure no accounts have empty password fields", "Accounts",
          CIS, "Empty-password accounts allow passwordless login.",
          "Lock or set passwords: passwd -l <user>.",
          _no_empty_passwords),
    Check("6.2.9", "Ensure root is the only UID 0 account", "Accounts",
          CIS, "Only root should have UID 0.",
          "Remove UID 0 from other accounts.",
          _root_is_only_uid0),
]


def _gid(group: str) -> int:
    """Look up a group's gid (read-only); fall back to 0 if unknown."""
    try:
        import grp
        return grp.getgrnam(group).gr_gid
    except (KeyError, ImportError):
        return 0
