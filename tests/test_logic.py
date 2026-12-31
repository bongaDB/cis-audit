import os
import tempfile

from cis_audit.checks_core import Finding, Result, check_file_perms
from cis_audit.controls import CONTROLS
from cis_audit.report import by_category, compliance_stats


def test_check_file_perms_pass_and_fail(tmp_path):
    p = tmp_path / "f"
    p.write_text("x")
    os.chmod(p, 0o600)
    res, _ = check_file_perms(str(p), 0o644, want_uid=os.getuid(), want_gid=os.getgid())
    assert res == Result.PASS          # 600 is within 644 (less permissive)

    os.chmod(p, 0o666)
    res, msg = check_file_perms(str(p), 0o644, want_uid=os.getuid(), want_gid=os.getgid())
    assert res == Result.FAIL          # 666 sets world-write, outside 644
    assert "more permissive" in msg


def test_check_file_perms_missing():
    res, msg = check_file_perms("/no/such/file", 0o644)
    assert res == Result.ERROR
    assert "not found" in msg


def test_controls_have_required_metadata():
    for c in CONTROLS:
        assert c.id and c.title and c.category
        assert c.cis_ref and c.remediation
        assert callable(c.func)


def test_no_duplicate_control_ids():
    ids = [c.id for c in CONTROLS]
    assert len(ids) == len(set(ids)), "duplicate CIS ids in catalog"


def _mk(result):
    c = CONTROLS[0]
    return Finding(check=c, result=result, detail="")


def test_compliance_excludes_manual_and_error():
    findings = [_mk(Result.PASS), _mk(Result.PASS), _mk(Result.FAIL),
                _mk(Result.MANUAL), _mk(Result.ERROR)]
    s = compliance_stats(findings)
    assert s["pass"] == 2 and s["fail"] == 1
    assert s["scored"] == 3            # manual+error excluded from scoring
    assert s["compliance_pct"] == round(2 / 3 * 100, 1)


def test_compliance_all_manual_is_zero_scored():
    s = compliance_stats([_mk(Result.MANUAL), _mk(Result.MANUAL)])
    assert s["scored"] == 0
    assert s["compliance_pct"] == 0.0   # no div-by-zero


def test_by_category_groups():
    findings = [_mk(Result.PASS), _mk(Result.FAIL)]
    cats = by_category(findings)
    assert CONTROLS[0].category in cats
