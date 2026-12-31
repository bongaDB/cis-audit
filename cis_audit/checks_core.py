"""Core types and read-only helpers for the CIS auditor.

Everything here is strictly READ-ONLY: we run stat/grep/sysctl/sshd -T and
inspect their output. Nothing writes to or changes the host.
"""
from __future__ import annotations

import os
import stat as stat_mod
import subprocess
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional


class Result(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    MANUAL = "MANUAL"   # needs human judgement; we never guess pass/fail
    ERROR = "ERROR"     # the check itself couldn't run (missing file/tool)


@dataclass
class Check:
    id: str                       # CIS control number, e.g. "5.3.21"
    title: str
    category: str                 # grouping for the report
    cis_ref: str                  # benchmark + version string
    rationale: str
    remediation: str
    # func returns (Result, detail_message). It must not modify the system.
    func: Callable[[], tuple[Result, str]]
    level: str = "L1"             # CIS profile level


@dataclass
class Finding:
    check: Check
    result: Result
    detail: str


# --- read-only command / fs helpers ----------------------------------------

def run(cmd: list[str], timeout: int = 15) -> tuple[int, str, str]:
    """Run a read-only command; return (rc, stdout, stderr). Never raises."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout running: {' '.join(cmd)}"
    except Exception as exc:  # defensive; a check must never crash the run
        return 1, "", str(exc)


def file_mode(path: str) -> Optional[int]:
    """Return the file's permission bits (e.g. 0o600) or None if absent."""
    try:
        return stat_mod.S_IMODE(os.stat(path).st_mode)
    except OSError:
        return None


def file_owner(path: str) -> Optional[tuple[int, int]]:
    """Return (uid, gid) of path, or None."""
    try:
        st = os.stat(path)
        return (st.st_uid, st.st_gid)
    except OSError:
        return None


def check_file_perms(path: str, max_mode: int, want_uid: int = 0,
                     want_gid: int = 0) -> tuple[Result, str]:
    """PASS if path exists, is owned by want_uid:want_gid, and its mode is no
    more permissive than max_mode (i.e. sets no bits outside max_mode)."""
    mode = file_mode(path)
    if mode is None:
        return Result.ERROR, f"{path} not found"
    owner = file_owner(path)
    problems = []
    # no permission bit may be set that isn't allowed by max_mode
    if mode & ~max_mode:
        problems.append(f"mode {oct(mode)} more permissive than {oct(max_mode)}")
    if owner and (owner[0] != want_uid or owner[1] != want_gid):
        problems.append(f"owner {owner[0]}:{owner[1]} != {want_uid}:{want_gid}")
    if problems:
        return Result.FAIL, f"{path}: " + "; ".join(problems)
    return Result.PASS, f"{path}: mode {oct(mode)} owner {owner[0]}:{owner[1]}"


# --- sshd effective config (read-only) -------------------------------------

_sshd_cache: Optional[dict[str, list[str]]] = None


def sshd_effective() -> Optional[dict[str, list[str]]]:
    """Parse `sshd -T` (effective config). Cached. Returns None if unavailable
    (not installed, or needs root). Keys are lowercased."""
    global _sshd_cache
    if _sshd_cache is not None:
        return _sshd_cache or None
    rc, out, _ = run(["sshd", "-T"])
    if rc != 0 or not out.strip():
        _sshd_cache = {}
        return None
    cfg: dict[str, list[str]] = {}
    for line in out.splitlines():
        parts = line.split()
        if parts:
            cfg.setdefault(parts[0].lower(), []).extend(parts[1:])
    _sshd_cache = cfg
    return cfg


def sshd_option(name: str) -> Optional[str]:
    cfg = sshd_effective()
    if not cfg:
        return None
    vals = cfg.get(name.lower())
    return vals[0] if vals else None


# --- sysctl (read-only) -----------------------------------------------------

def sysctl(key: str) -> Optional[str]:
    rc, out, _ = run(["sysctl", "-n", key])
    if rc != 0:
        return None
    return out.strip()
