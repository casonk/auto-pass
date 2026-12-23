"""Two-way vault sync, exercised against real KeePass databases."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from auto_pass import cli, consolidate, kdbx, scopes

pytestmark = pytest.mark.skipif(
    shutil.which("keepassxc-cli") is None, reason="keepassxc-cli not installed"
)


def _tick() -> None:
    time.sleep(1.1)  # KeePass times have one-second resolution


class Db:
    def __init__(self, path: Path, password: str) -> None:
        self.path, self.password = str(path), password

    def run(self, verb: str, *args: str, stdin: str = "") -> str:
        flags = [a for a in args if a.startswith("-")]
        rest = [a for a in args if not a.startswith("-")]
        result = subprocess.run(
            ["keepassxc-cli", verb, "-q", *flags, self.path, *rest],
            input=f"{self.password}\n{stdin}",
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
        return result.stdout

    @classmethod
    def create(cls, path: Path, password: str) -> Db:
        subprocess.run(
            ["keepassxc-cli", "db-create", "-q", "-p", str(path)],
            input=f"{password}\n{password}\n",
            capture_output=True,
            text=True,
            check=True,
        )
        return cls(path, password)

    def add(self, path: str, secret: str, user: str = "u") -> None:
        parts = path.split("/")[:-1]
        for depth in range(1, len(parts) + 1):
            folder = "/".join(parts[:depth])
            if f"{folder}/" not in self.run("ls", "-R", "-f").splitlines():
                self.run("mkdir", folder)
        result = subprocess.run(
            ["keepassxc-cli", "add", "-q", "-p", "-u", user, self.path, path],
            input=f"{self.password}\n{secret}\n{secret}\n",
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr

    def edit(self, path: str, secret: str) -> None:
        self.run("edit", "-p", path, stdin=f"{secret}\n{secret}\n")

    def entries(self) -> dict[str, str]:
        found = kdbx.read_entries(self.path, self.password)
        return {path: entry.fields.get("Password", "") for path, entry in found.items()}


class World:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.master = Db.create(tmp_path / "master.kdbx", "mpw")
        self.common = Db.create(tmp_path / "common.kdbx", "cpw")
        self.fin = Db.create(tmp_path / "fin.kdbx", "fpw")
        self.master.add("vaults/common.kdbx", "cpw")
        self.master.add("vaults/fin.kdbx", "fpw")
        self.index = tmp_path / "index.json"
        databases: dict = {"master": {"database_path": self.master.path}}
        for alias, db in (("common", self.common), ("fin", self.fin)):
            databases[alias] = {
                "database_path": db.path,
                "database_password_source": {"entry": f"vaults/{alias}.kdbx"},
            }
        self.index.write_text(json.dumps({"databases": databases}))
        self.state = tmp_path / "state.json"
        self.context = scopes.Master(self.master.path, "mpw")

    def sync(self, **kwargs) -> consolidate.Report:
        return consolidate.apply(self.context, self.index, state_path=self.state, **kwargs)

    def plan(self) -> consolidate.Report:
        return consolidate.plan(self.context, self.index, state_path=self.state)


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def test_entries_flow_both_ways_and_vault_passwords_stay_in_master(world):
    world.fin.add("bank/checking", "B1")
    world.master.add("fin/bank/savings", "S1")
    world.common.add("web/site", "W1")
    world.master.add("web/other", "O1")
    inode = Path(world.master.path).stat().st_ino

    planned = world.plan()
    assert planned.changes and planned.backups == []
    assert "fin/bank/checking" not in world.master.entries()  # a plan writes nothing

    report = world.sync()
    master = world.master.entries()
    assert master["fin/bank/checking"] == "B1" and master["web/site"] == "W1"
    assert world.fin.entries() == {"bank/checking": "B1", "bank/savings": "S1"}
    assert world.common.entries() == {"web/site": "W1", "web/other": "O1"}
    assert Path(world.master.path).stat().st_ino == inode  # overwritten in place
    assert report.backups and all(b.exists() for b in report.backups)

    again = world.sync()
    assert again.changes == [] and again.backups == []


@pytest.mark.parametrize("edit_in_master", [True, False])
def test_newest_edit_wins_in_both_directions(world, edit_in_master):
    world.fin.add("bank/checking", "B1")
    world.sync()
    first, second = (world.fin, "bank/checking"), (world.master, "fin/bank/checking")
    if not edit_in_master:
        first, second = second, first
    _tick()
    first[0].edit(first[1], "OLDER")
    _tick()
    second[0].edit(second[1], "NEWER")
    world.sync()
    assert world.master.entries()["fin/bank/checking"] == "NEWER"
    assert world.fin.entries()["bank/checking"] == "NEWER"


@pytest.mark.parametrize("delete_in_master", [True, False])
def test_deletion_is_carried_over_to_the_recycle_bin(world, delete_in_master):
    world.fin.add("bank/checking", "B1")
    world.common.add("web/site", "W1")
    world.sync()
    _tick()
    if delete_in_master:
        world.master.run("rm", "fin/bank/checking")
        world.master.run("rm", "web/site")
    else:
        world.fin.run("rm", "bank/checking")
        world.common.run("rm", "web/site")
    world.sync()
    assert not {"fin/bank/checking", "web/site"} & set(world.master.entries())
    assert world.fin.entries() == {} and world.common.entries() == {}
    for db in (world.master, world.fin, world.common):
        assert "Recycle Bin/" in db.run("ls")  # recoverable everywhere
    assert world.sync().changes == []


def test_edit_after_a_deletion_restores_the_entry(world):
    world.fin.add("bank/checking", "B1")
    world.sync()
    _tick()
    world.master.run("rm", "fin/bank/checking")
    _tick()
    world.fin.edit("bank/checking", "B2")
    report = world.sync()
    assert [c.action for c in report.changes] == ["restore"]
    assert world.master.entries()["fin/bank/checking"] == "B2"
    assert world.sync().changes == []


def test_permanent_deletion_recycles_and_a_later_edit_still_restores(world):
    world.fin.add("one", "1")
    world.fin.add("two", "2")
    world.sync()
    _tick()
    for name in ("one", "two"):
        world.fin.run("rm", name)
        world.fin.run("rm", f"Recycle Bin/{name}")  # leaves only a deletion record
    _tick()
    world.master.edit("fin/two", "2b")
    world.sync()
    assert "fin/one" not in world.master.entries()
    assert world.master.entries()["fin/two"] == "2b" and world.fin.entries() == {"two": "2b"}
    assert world.sync().changes == []


@pytest.mark.parametrize("move_in_master", [True, False])
def test_folder_moves_follow_the_side_that_moved(world, move_in_master):
    world.fin.add("old/entry", "E")
    world.fin.add("new/anchor", "A")
    world.sync()
    _tick()
    if move_in_master:
        world.master.run("mv", "fin/old/entry", "fin/new")
    else:
        world.fin.run("mv", "old/entry", "new")
    world.sync()
    assert "fin/new/entry" in world.master.entries()
    assert "new/entry" in world.fin.entries()
    assert "old/entry" not in world.fin.entries()
    assert world.sync().changes == []


def test_moving_between_folders_in_master_moves_between_vaults(world):
    world.fin.add("bank/checking", "B1")
    world.master.add("web/anchor", "A")
    world.sync()
    _tick()
    world.master.run("mv", "fin/bank/checking", "web")
    world.sync()
    assert world.fin.entries() == {}
    assert world.common.entries()["web/checking"] == "B1"
    assert world.master.entries()["web/checking"] == "B1"
    _tick()
    world.master.run("mv", "web/checking", "fin/bank")
    world.sync()
    assert world.fin.entries() == {"bank/checking": "B1"}
    assert "web/checking" not in world.common.entries()
    assert world.sync().changes == []


def test_same_login_arriving_twice_keeps_only_the_newest(world):
    world.fin.add("bank/checking", "OLD", user="me@example.com")
    _tick()
    world.master.add("fin/bank/checking", "NEW", user="me@example.com")
    world.sync()
    assert world.master.entries() == {
        "vaults/common.kdbx": "cpw",
        "vaults/fin.kdbx": "fpw",
        "fin/bank/checking": "NEW",
    }
    assert world.fin.entries() == {"bank/checking": "NEW"}
    assert world.sync().changes == []


@pytest.mark.parametrize("attempt", range(6))
def test_same_second_duplicates_still_leave_one_live_copy(world, monkeypatch, attempt):
    world.fin.add("bank/checking", "ONE", user="me@example.com")
    world.master.add("fin/bank/checking", "TWO", user="me@example.com")
    real = consolidate._time
    fixed = consolidate.datetime(2026, 1, 1, tzinfo=consolidate.UTC)
    monkeypatch.setattr(
        consolidate,
        "_time",
        lambda node, name: fixed if name == "LastModificationTime" else real(node, name),
    )
    world.sync()
    kept = world.fin.entries()["bank/checking"]
    assert kept in {"ONE", "TWO"}
    assert world.master.entries()["fin/bank/checking"] == kept
    assert world.sync().changes == []


def test_different_logins_at_one_path_are_both_kept(world):
    world.fin.add("bank/checking", "A", user="first@example.com")
    world.master.add("fin/bank/checking", "B", user="second@example.com")
    world.sync()
    for db, path in ((world.master, "fin/bank/checking"), (world.fin, "bank/checking")):
        found = [
            entry
            for where, entry in kdbx.iter_entries(kdbx.export_xml(db.path, db.password))
            if where == path
        ]
        assert len(found) == 2
    assert world.sync().changes == []


def test_attachments_and_extra_attributes_survive(world, tmp_path):
    world.fin.add("key", "K")
    blob = tmp_path / "blob.txt"
    blob.write_text("attached")
    world.fin.run("attachment-import", "key", "blob.txt", str(blob))
    world.sync()
    out = tmp_path / "out.txt"
    world.master.run("attachment-export", "fin/key", "blob.txt", str(out))
    assert out.read_text() == "attached"


def test_master_only_folders_are_never_copied_out(world):
    world.master.add("auto-pass/scopes/x", "S")
    world.common.add("vaults/planted", "P")
    report = world.sync()
    assert report.ignored == ["common: vaults/planted"]
    assert "vaults/planted" not in world.master.entries()
    assert set(world.common.entries()) == {"vaults/planted"}


def test_too_many_removals_writes_nothing(world):
    world.fin.add("a", "1")
    world.fin.add("b", "2")
    world.sync()
    _tick()
    world.master.run("rm", "fin/a")
    world.master.run("rm", "fin/b")
    with pytest.raises(scopes.ScopeError, match="would be removed"):
        world.sync(max_removals=1)
    assert world.fin.entries() == {"a": "1", "b": "2"}
    world.sync()
    assert world.fin.entries() == {}


def test_only_the_newest_backups_are_kept(world, monkeypatch):
    monkeypatch.setattr(consolidate, "KEEP_BACKUPS", 2)
    for number in range(4):
        world.fin.add(f"e{number}", "x")
        world.sync()
    assert len(list(world.tmp.glob("master.kdbx.sync-bak-*"))) == 2


def test_missing_sub_vault_is_reported_and_the_rest_sync(world):
    Path(world.fin.path).unlink()
    world.common.add("web/site", "W")
    report = world.sync()
    assert report.skipped == {"fin": "database file not found"}
    assert world.master.entries()["web/site"] == "W"


# --- safety stops ------------------------------------------------------------------------------


def test_a_vault_saved_during_the_run_stops_every_write(world, monkeypatch):
    world.fin.add("a", "1")
    real = consolidate._Vault.apply

    def apply_then_edit_elsewhere(vault, ops):
        real(vault, ops)
        world.common.add("late", "L")

    monkeypatch.setattr(consolidate._Vault, "apply", apply_then_edit_elsewhere)
    before = Path(world.master.path).read_bytes()
    with pytest.raises(scopes.ScopeError, match="changed while syncing"):
        world.sync()
    assert Path(world.master.path).read_bytes() == before


@pytest.mark.parametrize("failing_write", [1, 2, 3])
def test_a_failed_write_restores_every_vault(world, monkeypatch, failing_write):
    world.fin.add("bank/checking", "B1")
    world.common.add("web/site", "W1")
    world.master.add("fin/bank/savings", "S1")  # so all three vaults have something to write
    world.master.add("web/other", "O1")
    vaults = [Path(db.path) for db in (world.master, world.common, world.fin)]
    before = [vault.read_bytes() for vault in vaults]
    real, calls = consolidate._write_in_place, []

    def write(source, target):
        calls.append(target)
        if len(calls) == failing_write:
            target.write_bytes(b"half written")
            raise OSError(28, "No space left on device")
        real(source, target)

    monkeypatch.setattr(consolidate, "_write_in_place", write)
    with pytest.raises(scopes.ScopeError, match="every vault was restored"):
        world.sync()
    assert [vault.read_bytes() for vault in vaults] == before
    assert not world.state.exists()


def test_a_vault_that_cannot_be_restored_is_named_with_its_backup(world, monkeypatch):
    world.fin.add("bank/checking", "B1")

    def write(source, target):
        for backup in target.parent.glob(f"{target.name}.sync-bak-*"):
            backup.unlink()  # nothing left to restore from
        raise OSError(30, "Read-only file system")

    monkeypatch.setattr(consolidate, "_write_in_place", write)
    with pytest.raises(
        scopes.ScopeError, match=r"could not restore .*master\.kdbx from .*sync-bak"
    ):
        world.sync()


def test_a_merge_that_does_nothing_is_caught(world, monkeypatch):
    world.fin.add("a", "1")
    monkeypatch.setattr(kdbx, "merge_into", lambda *args: None)
    before = Path(world.master.path).read_bytes()
    with pytest.raises(scopes.ScopeError, match="merge did not add"):
        world.sync()
    assert Path(world.master.path).read_bytes() == before


def test_a_disabled_recycle_bin_stops_the_sync(world):
    root = kdbx.export_xml(world.fin.path, "fpw")
    root.find("./Meta/RecycleBinEnabled").text = "False"
    kdbx.import_xml(root, world.fin.path, "fpw")
    world.master.add("fin/a", "1")
    with pytest.raises(scopes.ScopeError, match="recycle bin is disabled"):
        world.sync()
    assert world.fin.entries() == {}


@pytest.mark.parametrize(
    "stored, reason", [("", "password not resolvable"), ("wrong", "export failed")]
)
def test_a_sub_vault_without_a_working_password_is_skipped(world, stored, reason):
    _tick()
    if stored:
        world.master.edit("vaults/fin.kdbx", stored)
    else:
        world.master.run("rm", "vaults/fin.kdbx")
    report = world.sync()
    assert reason in report.skipped["fin"]


# --- unattended mode ---------------------------------------------------------------------------


class _Daemon:
    def __init__(self, context: dict | None) -> None:
        self.context, self.calls = context, 0

    def admin_context(self) -> dict:
        self.calls += 1
        if self.context is None:
            raise ConnectionRefusedError
        return self.context


@pytest.fixture
def unattended(world, monkeypatch):
    monkeypatch.setenv("AUTO_PASS_DB_INDEX_PATH", str(world.index))
    monkeypatch.setenv("AUTO_PASS_SYNC_STATE", str(world.state))
    monkeypatch.setenv("AUTO_PASS_SCOPES_CONFIG", str(world.tmp / "no-scopes.toml"))
    monkeypatch.delenv("AUTO_PASS_KEEPASSXC_DB_PATH", raising=False)
    monkeypatch.setattr(cli, "_SETTLE_SECONDS", 0.0)

    def run(daemon: _Daemon) -> int:
        monkeypatch.setattr("auto_pass.client.ProvisioningClient", lambda: daemon)
        return cli.main(["--no-env-file", "consolidate", "--auto"])

    return run


def test_auto_waits_quietly_for_an_unlocked_daemon(world, unattended, capsys):
    world.fin.add("a", "1")
    assert unattended(_Daemon(None)) == 0
    assert "sync deferred" in capsys.readouterr().out
    assert "fin/a" not in world.master.entries()


def test_auto_syncs_then_stays_idle_until_a_vault_changes(world, unattended):
    world.fin.add("a", "1")
    daemon = _Daemon({"master_db_path": world.master.path, "master_db_password": "mpw"})
    assert unattended(daemon) == 0
    assert world.master.entries()["fin/a"] == "1"
    assert unattended(daemon) == 0
    assert daemon.calls == 1  # unchanged files: no need to ask for the master password
    _tick()
    world.fin.edit("a", "2")
    assert unattended(daemon) == 0
    assert daemon.calls == 2 and world.master.entries()["fin/a"] == "2"


def _context(world) -> dict:
    return {"master_db_path": world.master.path, "master_db_password": "mpw"}


@pytest.mark.parametrize("writable", [False, True])
def test_auto_syncs_scoped_vaults_after_the_vaults(world, unattended, monkeypatch, writable):
    config = world.tmp / "scopes.toml"
    extra = 'writable = ["fin/*"]\nwriteback = "secret"\n' if writable else ""
    config.write_text(f'[scopes.reader]\nentries = ["fin/*"]\n{extra}')
    monkeypatch.setenv("AUTO_PASS_SCOPES_CONFIG", str(config))
    calls: list = []
    codes = [1, 0, 0]

    def scope_sync(args):
        calls.append(args.apply)
        return codes.pop(0)

    monkeypatch.setattr(cli, "_cmd_scope", scope_sync)
    monkeypatch.setattr(
        cli, "load_config_environment", lambda *a, **k: pytest.fail("env file reloaded")
    )
    daemon = _Daemon(_context(world))
    assert unattended(daemon) == 1  # a failed scope sync is retried
    assert unattended(daemon) == 0
    assert calls == [True, True]
    assert unattended(daemon) == 0
    # A pod can change a writable scope at any time, so those are never considered idle.
    assert len(calls) == (3 if writable else 2)


def test_auto_reports_a_refused_run(world, unattended, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_AUTO_MAX_REMOVALS", 0)
    world.fin.add("a", "1")
    daemon = _Daemon(_context(world))
    assert unattended(daemon) == 0
    _tick()
    world.fin.run("rm", "a")
    assert unattended(daemon) == 1
    assert "would be removed" in capsys.readouterr().err


def test_a_freshly_saved_vault_is_given_time_to_settle(tmp_path, monkeypatch):
    saved = tmp_path / "v.kdbx"
    saved.write_text("x")
    naps: list = []
    clock = [saved.stat().st_mtime]
    monkeypatch.setattr(cli.time, "time", lambda: clock[0])

    def nap(seconds):
        naps.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(cli.time, "sleep", nap)
    cli._wait_until_settled([saved])
    assert len(naps) == 3


# --- the consolidate command -------------------------------------------------------------------


@pytest.fixture
def command(world, monkeypatch):
    monkeypatch.setenv("AUTO_PASS_DB_INDEX_PATH", str(world.index))
    monkeypatch.setenv("AUTO_PASS_SYNC_STATE", str(world.state))
    monkeypatch.setattr(cli, "_master_credentials", lambda: world.context)

    def run(*args: str) -> int:
        return cli.main(["--no-env-file", "consolidate", *args])

    return run


def test_the_command_plans_applies_and_reports_in_sync(world, command, capsys):
    world.fin.add("a", "SECRET-VALUE")
    world.common.add("vaults/planted", "P")
    assert command() == 0
    planned = capsys.readouterr().out
    assert "master: add fin/a" in planned and "plan only" in planned
    assert "ignored, a master-only folder: common: vaults/planted" in planned
    assert "fin/a" not in world.master.entries()

    assert command("--apply") == 0
    applied = capsys.readouterr().out
    assert "backup: " in applied and "plan only" not in applied
    assert command() == 0
    assert "all vaults are in sync" in capsys.readouterr().out
    assert "SECRET-VALUE" not in planned + applied


def test_the_command_emits_json_and_flags_a_skipped_vault(world, command, capsys):
    world.common.add("web/site", "W")
    Path(world.fin.path).unlink()
    assert command("--json") == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["skipped"] == {"fin": "database file not found"}
    assert {"vault": "master", "action": "add", "path": "web/site"} in payload["changes"]
    assert command() == 1
    assert "fin: skipped (database file not found)" in capsys.readouterr().out


def test_the_command_reports_errors_without_a_traceback(world, command, capsys):
    world.context = scopes.Master(world.master.path, "not-the-password")
    assert command() == 1
    assert capsys.readouterr().err.startswith("error: ")
