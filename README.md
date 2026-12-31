# cis-audit

A **read-only** CIS Benchmark auditor for Ubuntu/Debian hosts. It runs a subset
of CIS controls, prints a colored terminal report, and writes an HTML report with
a compliance score and per-category breakdown.

**It never changes the system** — only `stat`, `grep`, `sysctl -n`, `sshd -T`,
`systemctl is-enabled`, and reads of config files.

![report preview](demo/report.png)

## What it covers

29 controls, numbered per the **CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0**,
across these categories:

| Category | Controls | Examples |
| --- | --- | --- |
| Filesystem | 4 | cramfs / freevxfs / squashfs / udf modules not loadable (1.1.1.x) |
| Permissions | 6 | `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow` perms; world-writable scan (6.1.x) |
| SSH | 7 | sshd_config perms, PermitRootLogin, PermitEmptyPasswords, MaxAuthTries, X11Forwarding (5.3.x) |
| Network | 5 | IP forwarding, redirects, rp_filter, SYN cookies (3.3.x) |
| Auditing | 2 | auditd installed + enabled (4.1.1.x) |
| Password Policy | 3 | PASS_MAX_DAYS / PASS_MIN_DAYS / PASS_WARN_AGE (5.4.1.x) |
| Accounts | 2 | no empty passwords, root is only UID 0 (6.2.x) |

Each control carries: CIS id, title, benchmark reference, rationale, the
read-only check, a `PASS` / `FAIL` / `MANUAL` / `ERROR` result, and remediation
guidance.

> Control numbers follow CIS Ubuntu 22.04 v3.0.0. On 24.04 (benchmark v2.0.0)
> some sections are renumbered (e.g. SSH moves under 6.x); the *checks* are the
> same, only the ids differ. The id shown is the reference, not a guarantee the
> exact number matches every benchmark revision.

## Install & run

No third-party dependencies (standard library only).

```bash
# terminal report
python3 -m cis_audit.cli

# + HTML and JSON reports
python3 -m cis_audit.cli --html report.html --json report.json
```

### Do I need root?

Run with **sudo for full coverage.** Several checks read `/etc/shadow` or call
`sshd -T`, which require root:

- Without root, those checks return **MANUAL** (the tool never guesses PASS/FAIL).
- With root, they are evaluated automatically.

```bash
sudo python3 -m cis_audit.cli --html report.html
```

### Result meanings

| Result | Meaning |
| --- | --- |
| `PASS` | control satisfied |
| `FAIL` | control not satisfied — see detail + remediation |
| `MANUAL` | couldn't be auto-determined (needs root, or needs human judgement) — review it yourself |
| `ERROR` | the check couldn't run (file/tool absent on this host) |

**Compliance %** counts only scored checks (PASS + FAIL); MANUAL and ERROR are
reported separately so they don't distort the score.

Exit code: `0` if no FAILs, `1` if any FAIL — convenient for CI gating.

## Example output

Terminal:

```
[Network]
  PASS   3.3.1      Ensure IP forwarding is disabled
  FAIL   3.3.5      Ensure ICMP redirects are not accepted
         net.ipv4.conf.all.accept_redirects = 1 (expected 0)
...
  Compliance: 66.7% (14/21 scored checks passed)
  PASS 14   FAIL 7   MANUAL 6   ERROR 2
```

The HTML report adds summary cards and the per-category breakdown shown in the
screenshot above, plus a findings table with remediation for each control.

## Read-only guarantee

The tool only reads. This was verified by snapshotting file permissions, owners,
mtimes, and sysctl values before and after a run — they are byte-for-byte
identical. No check function writes to the filesystem, changes sysctl, or
restarts services.

## Scope / caveats

- This is a **subset** for quick triage, not a full CIS-CAT assessment. For
  formal/complete compliance use CIS-CAT Pro or the official benchmark PDF.
- Numbering tracks CIS Ubuntu 22.04 v3.0.0; verify ids against your exact
  benchmark version if you need an audit trail.
- `MANUAL` results genuinely need review — don't treat them as passes.

## License

MIT.
