"""Empty Recycle Bin on Windows: the agent (a SYSTEM task) empties every user's bin folder itself, because
Clear-RecycleBin only empties the bin of the account running it (SYSTEM's own, usually empty: "cannot find the path")."""
import os
import stat
import sys
from types import SimpleNamespace

import pytest

from agent.toolkit import remediation

USER = "S-1-5-21-111-222-333-1001"
OTHER = "S-1-5-21-111-222-333-1002"


@pytest.fixture
def drive(tmp_path, monkeypatch):
    """A fake fixed drive with a $Recycle.Bin, plus a CD drive that must be ignored."""
    root = tmp_path / "C"
    (root / "$Recycle.Bin").mkdir(parents=True)
    cdrom = tmp_path / "D"
    (cdrom / "$Recycle.Bin" / USER).mkdir(parents=True)
    (cdrom / "$Recycle.Bin" / USER / "$Rkeep.txt").write_text("on a CD drive")
    monkeypatch.setattr(remediation.psutil, "disk_partitions", lambda all=False: [
        SimpleNamespace(mountpoint=str(root), opts="rw,fixed"), SimpleNamespace(mountpoint=str(cdrom), opts="cdrom")])
    monkeypatch.setattr(remediation, "os_name", lambda: "Windows")
    return root / "$Recycle.Bin", cdrom


def test_every_users_bin_is_emptied_read_only_files_too(drive):
    bin_root, cdrom = drive
    user = bin_root / USER
    (user / "$Rfolder" / "inner").mkdir(parents=True)
    (user / "$Rfolder" / "inner" / "a.bin").write_bytes(b"x" * 1000)
    (user / "$Rreport.docx").write_bytes(b"y" * 500)
    os.chmod(user / "$Rreport.docx", stat.S_IREAD)  # deleted read-only files keep the attribute
    (user / "$Ireport.docx").write_bytes(b"i" * 10)
    (user / "desktop.ini").write_text("[.ShellClassInfo]")
    (bin_root / OTHER).mkdir()
    (bin_root / OTHER / "$Rold.zip").write_bytes(b"z" * 2000)
    (bin_root / "S-1-5-18").mkdir()  # SYSTEM's own bin: empty, the case Clear-RecycleBin failed on
    (bin_root / "not-a-sid").mkdir()
    (bin_root / "not-a-sid" / "keep.txt").write_text("not a user's bin")

    result = remediation.empty_recycle_bin()

    assert result["ok"] and result["changed"]
    assert result["data"] == {"freed": remediation.human_size(3510), "removed": 4, "failed": 0, "users": 2, "no_access": 0}
    assert "2 user(s)" in result["summary"]
    assert sorted(os.listdir(user)) == ["desktop.ini"] and os.listdir(bin_root / OTHER) == []
    assert (bin_root / "not-a-sid" / "keep.txt").exists()  # only user SID folders are touched
    assert (cdrom / "$Recycle.Bin" / USER / "$Rkeep.txt").exists()  # only fixed drives


def test_an_empty_bin_is_not_a_failure(drive):
    (drive[0] / "S-1-5-18").mkdir()
    result = remediation.empty_recycle_bin()
    assert result["ok"] and not result["changed"] and result["summary"] == "The Recycle Bin was already empty"


def test_without_admin_rights_other_users_bins_are_reported(drive, monkeypatch):
    bin_root = drive[0]
    (bin_root / OTHER).mkdir()
    (bin_root / OTHER / "$Rsecret.txt").write_text("someone else's")
    listdir = os.listdir

    def guarded(path):
        if str(path).endswith(OTHER):
            raise PermissionError("Access is denied")
        return listdir(path)

    monkeypatch.setattr(remediation.os, "listdir", guarded)
    result = remediation.empty_recycle_bin()
    assert not result["ok"] and "need administrator rights" in result["summary"]
    (bin_root / USER).mkdir()
    (bin_root / USER / "$Rmine.txt").write_text("mine")
    result = remediation.empty_recycle_bin()
    assert result["ok"] and result["data"]["removed"] == 1 and result["data"]["no_access"] == 1


@pytest.mark.skipif(sys.platform != "win32", reason="junctions are a Windows feature")
def test_a_planted_junction_is_never_followed(drive, tmp_path):
    import _winapi
    bin_root = drive[0]
    victim = tmp_path / "Windows"
    (victim / "System32").mkdir(parents=True)
    (victim / "System32" / "kernel.dll").write_text("must survive")
    _winapi.CreateJunction(str(victim), str(bin_root / OTHER))  # a whole "user bin" pointing at C:\Windows
    (bin_root / USER).mkdir()
    _winapi.CreateJunction(str(victim), str(bin_root / USER / "$Rlink"))  # an item inside a bin pointing there
    result = remediation.empty_recycle_bin()
    assert (victim / "System32" / "kernel.dll").exists()
    assert not (bin_root / USER / "$Rlink").exists()  # the junction itself is removed
    assert (bin_root / OTHER).exists() and result["data"]["removed"] == 1
