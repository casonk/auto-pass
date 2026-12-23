"""`auto-pass scope` commands, with the cluster, the daemon and the vault faked."""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path

import pytest

from auto_pass import cli, client, k8s, kdbx, keepassxc, scopes

CONFIG = """
[settings]
scopes_dir = "{dir}"
[scopes.intake]
entries = ["infra/intake-*"]
writable = ["infra/intake-api"]
writeback = "secret"
[scopes.media]
entries = ["media/*"]
"""


@pytest.fixture
def config(tmp_path):
    path = tmp_path / "scopes.toml"
    path.write_text(CONFIG.format(dir=tmp_path))
    return str(path)


@pytest.fixture
def cluster(monkeypatch):
    """Record kubectl calls; `answers` maps a verb to (returncode, stdout)."""
    calls: list[list[str]] = []
    answers: dict[str, tuple[int, str]] = {}

    def run(cfg, args, stdin=""):
        calls.append(args)
        code, out = answers.get(args[0], (0, ""))
        return subprocess.CompletedProcess(args, code, out, "boom" if code else "")

    monkeypatch.setattr(k8s, "_kubectl", run)
    return calls, answers


@pytest.fixture
def master(monkeypatch):
    monkeypatch.setattr(cli, "_master_credentials", lambda: scopes.Master("db", "pw"))
    monkeypatch.setattr(scopes.State, "load", classmethod(lambda cls: _State()))


class _State:
    saved = 0

    def save(self):
        type(self).saved += 1


def _returned(data: bytes) -> str:
    return json.dumps({"data": {"vault.kdbx": base64.b64encode(data).decode()}})


def run(config, *args):
    return cli.main(["scope", "--config", config, *args])


def test_pull_fetches_only_scopes_with_a_return_secret(config, cluster, capsys, tmp_path):
    cluster[1]["get"] = (0, _returned(b"KDBX"))
    assert run(config, "pull") == 0
    out = capsys.readouterr().out
    assert "intake: new" in out and "media: not using a return Secret" in out


def test_manifest_and_verify(config, cluster, capsys):
    assert run(config, "manifest") == 0
    assert 'kind: "Role"' in capsys.readouterr().out
    cluster[1]["auth"] = (0, "yes")  # every account may do everything: isolation fails
    assert run(config, "verify") == 1
    assert "FAIL" in capsys.readouterr().out
    assert run(config, "verify", "--json") == 1
    assert json.loads(capsys.readouterr().out)[0]["ok"] is False


def test_verify_reports_a_cluster_that_cannot_answer(config, cluster, capsys):
    cluster[1]["auth"] = (1, "")
    assert run(config, "verify") == 1
    assert "auth can-i failed" in capsys.readouterr().err


def test_list_marks_writable_entries(config, master, monkeypatch, capsys):
    entries = {
        path: kdbx.Entry(path, {"Title": path}, modified="")
        for path in ("infra/intake-api", "infra/intake-ro")
    }
    monkeypatch.setattr(kdbx, "read_entries", lambda *a: entries)
    assert run(config, "list", "intake") == 0
    out = capsys.readouterr().out
    assert "[rw] infra/intake-api" in out and "[ro] infra/intake-ro" in out


def _sync(monkeypatch, **result):
    payload = result.pop("payload", (b"DB", "hunter2", "d" * 40))

    def sync_scope(scope, cfg, master, state, **options):
        found = scopes.ScopeResult(scope.name, 1, **result)
        found.secret_payload = payload if options["need_payload"] else None
        return found

    marked = []
    monkeypatch.setattr(scopes, "sync_scope", sync_scope)
    monkeypatch.setattr(scopes, "needs_apply", lambda *a: True)
    monkeypatch.setattr(scopes, "mark_applied", lambda state, scope, digest: marked.append(scope))
    return marked


def test_sync_apply_delivers_secrets_without_printing_them(
    config, cluster, master, monkeypatch, capsys
):
    marked = _sync(monkeypatch, written_back=["infra/intake-api"], warnings=["careful"])
    cluster[1]["get"] = (1, "")  # no return Secret yet
    assert run(config, "sync", "--apply") == 0
    seen = capsys.readouterr()
    assert [call[0] for call in cluster[0]].count("apply") == 2
    assert ["create", "-f", "-"] in cluster[0]
    assert len(marked) == 2
    assert "applied" in seen.out and "written back: infra/intake-api" in seen.out
    assert "warning: careful" in seen.err
    assert "warning: intake: cannot read" in seen.err  # the fetch failed; sync went on
    assert "hunter2" not in seen.out + seen.err


def test_sync_reports_conflicts_as_json_and_fails(config, cluster, master, monkeypatch, capsys):
    _sync(monkeypatch, conflicts=["infra/intake-api"])
    assert run(config, "sync", "--json", "--no-write-back") == 1
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["conflicts"] == ["infra/intake-api"] and not cluster[0]


def test_return_needs_no_scope_config(monkeypatch, capsys):
    pushed = []
    monkeypatch.setattr(k8s, "push_return", lambda *a: pushed.append(a))
    assert cli.main(["scope", "return", "--vault", "/v.kdbx", "--secret", "s"]) == 0
    assert pushed == [(Path("/v.kdbx"), "s", "")]


class _Daemon:
    context: dict | None = None

    def admin_context(self):
        if self.context is None:
            raise client.ProvisioningClientError("locked")
        return self.context


def test_master_credentials_prefer_the_unlocked_daemon(monkeypatch):
    monkeypatch.setattr(client, "ProvisioningClient", _Daemon)
    monkeypatch.setattr(_Daemon, "context", {"master_db_path": "db", "master_db_password": "pw"})
    assert cli._master_credentials() == scopes.Master("db", "pw", "")


@pytest.mark.parametrize("typed", ["typed", ""])
def test_master_credentials_fall_back_to_a_prompt(monkeypatch, typed):
    monkeypatch.setattr(client, "ProvisioningClient", _Daemon)
    resolved = type("R", (), {"db_path": "db", "db_password": "", "key_file": ""})()
    monkeypatch.setattr(keepassxc, "_resolve_context", lambda *a, **k: resolved)
    monkeypatch.setattr(cli, "getpass", lambda _prompt: typed)
    if typed:
        assert cli._master_credentials().password == "typed"
    else:
        with pytest.raises(scopes.ScopeError, match="no master password"):
            cli._master_credentials()


def test_kubectl_errors_become_k8s_errors(config, monkeypatch, tmp_path):
    cfg = scopes.load_config(Path(config))

    def fail(*a, **k):
        raise OSError("no kubectl")

    monkeypatch.setattr(subprocess, "run", fail)
    with pytest.raises(k8s.K8sError, match="kubectl failed"):
        k8s.ensure_return_secret(cfg.scopes["intake"], cfg)


@pytest.mark.parametrize(
    "answers, call, message",
    [
        ({"apply": (1, "")}, "apply", "apply of"),
        ({"get": (1, ""), "create": (1, "")}, "ensure", "could not create"),
        ({"get": (1, "")}, "pull", "cannot read"),
    ],
)
def test_a_refused_kubectl_call_is_reported(config, cluster, tmp_path, answers, call, message):
    cfg = scopes.load_config(Path(config))
    scope = cfg.scopes["intake"]
    cluster[1].update(answers)
    calls = {
        "apply": lambda: k8s.apply_secret(scope, cfg, b"DB", "pw", "d" * 40),
        "ensure": lambda: k8s.ensure_return_secret(scope, cfg),
        "pull": lambda: k8s.pull_return(scope, cfg, tmp_path / "r.kdbx"),
    }
    with pytest.raises(k8s.K8sError, match=message):
        calls[call]()


def test_an_empty_return_secret_is_no_change(config, cluster, tmp_path):
    cfg = scopes.load_config(Path(config))
    cluster[1]["get"] = (0, json.dumps({"data": {}}))
    assert k8s.pull_return(cfg.scopes["intake"], cfg, tmp_path / "r.kdbx") is False
    assert k8s.ensure_return_secret(cfg.scopes["intake"], cfg) is False
