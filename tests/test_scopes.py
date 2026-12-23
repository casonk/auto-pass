"""Scoped vaults: config, matching, write-back policy, manifests and Secret delivery."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from auto_pass import k8s, kdbx, scopes
from auto_pass.keepassxc import KeepassCommandError

CONFIG = """
[settings]
scopes_dir = "{dir}"
[scopes.intake]
entries = ["infra/intake-*", "shared/store"]
writable = ["infra/intake-api"]
writeback_path = "{dir}/pod.kdbx"
[scopes.media]
entries = ["media/*"]
"""


def _cfg(tmp_path: Path) -> scopes.ScopeConfig:
    path = tmp_path / "scopes.toml"
    path.write_text(CONFIG.format(dir=tmp_path))
    return scopes.load_config(path)


def _entry(path: str, password: str = "pw", modified: str = "", **extra: str) -> kdbx.Entry:
    fields = {"Title": path.rsplit("/", 1)[-1], "Password": password, **extra}
    return kdbx.Entry(path, fields, modified=modified)


# --- config ------------------------------------------------------------------------------------


def test_load_config_defaults(tmp_path):
    cfg = _cfg(tmp_path)
    assert cfg.scopes["media"].namespace == "media"
    assert cfg.scopes["media"].secret_name == "media-vault"
    assert cfg.output_path(cfg.scopes["media"]) == tmp_path / "media.kdbx"


@pytest.mark.parametrize(
    "body, message",
    [
        ('[scopes.Bad_Name]\nentries = ["a"]', "DNS label"),
        ("[scopes.x]\nentries = []", "at least one glob"),
        ('[scopes.x]\nentries = ["a"]\nwritable = ["a"]', "writeback_path"),
        (
            '[scopes.a]\nentries = ["a"]\nnamespace = "n"\nsecret_name = "s"\n'
            '[scopes.b]\nentries = ["b"]\nnamespace = "n"\nsecret_name = "s"',
            "reuses secret",
        ),
    ],
)
def test_load_config_rejects(tmp_path, body, message):
    path = tmp_path / "s.toml"
    path.write_text(body)
    with pytest.raises(scopes.ScopeError, match=message):
        scopes.load_config(path)


def test_match_entries_excludes_reserved_prefix(tmp_path):
    cfg = _cfg(tmp_path)
    broad = scopes.Scope("x", "x", "x-vault", entries=("*",))
    master = {p: _entry(p) for p in ("infra/intake-api", "auto-pass/scopes/intake", "other")}
    assert set(scopes.match_entries(broad, master)) == {"infra/intake-api", "other"}
    assert set(scopes.match_entries(cfg.scopes["intake"], master)) == {"infra/intake-api"}


# --- state -------------------------------------------------------------------------------------


def test_state_file_is_private_and_roundtrips(tmp_path):
    state = scopes.State.load(tmp_path / "state.json")
    state.scopes["a"] = {"digest": "d"}
    state.save()
    assert (tmp_path / "state.json").stat().st_mode & 0o777 == 0o600
    again = scopes.State.load(tmp_path / "state.json")
    assert again.key == state.key
    assert again.get("a") == {"digest": "d"}


# --- write-back policy (kdbx I/O faked) ---------------------------------------------------------


@pytest.fixture
def wb(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    scope = cfg.scopes["intake"]
    pod = tmp_path / "pod.kdbx"
    pod.write_bytes(b"x")
    state = scopes.State(b"k" * 32, path=tmp_path / "st.json")
    master = scopes.Master("/m.kdbx", "mpw")
    written: dict[str, str] = {}
    monkeypatch.setattr(
        scopes,
        "run_keepassxc_set_password_direct",
        lambda path, value, **kw: written.__setitem__(path, value),
    )

    def run(master_entries, pod_entries, baseline):
        monkeypatch.setattr(kdbx, "read_entries", lambda *a, **k: pod_entries)
        state.scopes["intake"] = {"passwords": baseline}
        result = scopes.ScopeResult("intake")
        scopes._write_back(scope, pod, master, master_entries, "spw", state, result)
        return result

    return run, written, state


def _d(state, value):
    return _entry("x", value).password_digest(state.key)


def test_writeback_applies_change_when_master_unmoved(wb):
    run, written, state = wb
    m = {"infra/intake-api": _entry("infra/intake-api", "old")}
    p = {"infra/intake-api": _entry("infra/intake-api", "new")}
    result = run(m, p, {"infra/intake-api": _d(state, "old")})
    assert written == {"infra/intake-api": "new"}
    assert result.written_back == ["infra/intake-api"]


def _both_changed(wb, master_time, pod_time):
    run, written, state = wb
    path = "infra/intake-api"
    m = {path: _entry(path, "master-new", master_time)}
    p = {path: _entry(path, "pod-new", pod_time)}
    return run(m, p, {path: _d(state, "old")}), written


def test_both_changed_pod_newer_wins(wb):
    result, written = _both_changed(wb, "2026-11-20T10:00:00Z", "2026-11-20T11:00:00Z")
    assert written == {"infra/intake-api": "pod-new"}
    assert result.resolved == ["infra/intake-api: pod newer, applied"]


def test_both_changed_master_newer_wins(wb):
    result, written = _both_changed(wb, "2026-11-20T12:00:00Z", "2026-11-20T11:00:00Z")
    assert written == {}
    assert result.resolved == ["infra/intake-api: master newer, kept"]


def test_both_changed_equal_time_keeps_master(wb):
    _result, written = _both_changed(wb, "2026-11-20T11:00:00Z", "2026-11-20T11:00:00Z")
    assert written == {}


def test_both_changed_future_pod_timestamp_is_not_believed(wb):
    result, written = _both_changed(wb, "2026-11-20T10:00:00Z", "2999-01-01T00:00:00Z")
    assert written == {}
    assert "untrusted pod timestamp" in result.conflicts[0]


def test_both_changed_unparseable_time_keeps_master(wb):
    result, written = _both_changed(wb, "", "2026-11-20T11:00:00Z")
    assert written == {} and result.conflicts


def _kdbx4_time(*parts: int) -> str:
    delta = datetime(*parts, tzinfo=UTC) - datetime(1, 1, 1, tzinfo=UTC)
    return base64.b64encode(int(delta.total_seconds()).to_bytes(8, "little")).decode()


@pytest.mark.parametrize("pod_hour, applied", [(11, True), (9, False)])
def test_both_changed_reads_kdbx4_timestamps(wb, pod_hour, applied):
    result, written = _both_changed(
        wb, _kdbx4_time(2026, 11, 20, 10), _kdbx4_time(2026, 11, 20, pod_hour)
    )
    assert result.conflicts == []
    assert written == ({"infra/intake-api": "pod-new"} if applied else {})


def _unreadable(*a, **k):
    raise KeepassCommandError("transient")


def test_writeback_retries_a_copy_that_could_not_be_read(wb, tmp_path, monkeypatch):
    run, written, state = wb
    path = "infra/intake-api"
    m = {path: _entry(path, "old")}
    p = {path: _entry(path, "new")}
    scope = _cfg(tmp_path).scopes["intake"]

    def attempt():
        result = scopes.ScopeResult("intake")
        master = scopes.Master("/m", "p")
        scopes._write_back(scope, tmp_path / "pod.kdbx", master, m, "spw", state, result)
        return result

    state.scopes["intake"] = {"passwords": {path: _d(state, "old")}}
    monkeypatch.setattr(kdbx, "read_entries", _unreadable)
    assert attempt().warnings and not written
    monkeypatch.setattr(kdbx, "read_entries", lambda *a, **k: p)
    assert attempt().written_back == [path]
    assert written == {path: "new"}


def test_unreadable_writeback_survives_a_rebuild(tmp_path, monkeypatch):
    """A master change rebuilds the scoped vault before the copy can be read again."""
    cfg = _cfg(tmp_path)
    scope = cfg.scopes["intake"]
    api, store = "infra/intake-api", "infra/intake-web"
    scope = scopes.Scope(**{**scope.__dict__, "writable": (api, store)})
    pod = tmp_path / "pod.kdbx"
    pod.write_bytes(b"x")
    master = {
        api: _entry(api, "old", "2026-11-20T08:00:00Z"),
        store: _entry(store, "web-old", "2026-11-20T08:00:00Z"),
        "auto-pass/scopes/intake": _entry("auto-pass/scopes/intake", "spw"),
    }
    written: dict[str, str] = {}
    state = scopes.State(b"k" * 32, path=tmp_path / "st.json")
    state.scopes["intake"] = {"passwords": {api: _d(state, "old"), store: _d(state, "web-old")}}
    monkeypatch.setattr(kdbx, "export_xml", lambda *a, **k: None)
    monkeypatch.setattr(kdbx, "entries_from_xml", lambda xml: master)
    monkeypatch.setattr(kdbx, "filter_xml", lambda *a, **k: None)
    monkeypatch.setattr(kdbx, "import_xml", lambda xml, out, pw: Path(out).write_bytes(b"db"))
    monkeypatch.setattr(
        scopes,
        "run_keepassxc_set_password_direct",
        lambda path, value, **kw: written.__setitem__(path, value),
    )

    def sync():
        return scopes.sync_scope(scope, cfg, scopes.Master("/m", "p"), state)

    # The master moves one entry while the pod's copy (which changed the other) is unreadable.
    master[store] = _entry(store, "web-master", "2026-11-20T09:00:00Z")
    monkeypatch.setattr(kdbx, "read_entries", _unreadable)
    assert sync().rebuilt
    assert sync().warnings  # still unreadable; the older baseline must be kept
    copy = {
        api: _entry(api, "pod-new", "2026-11-20T10:00:00Z"),
        store: _entry(store, "web-old", "2026-11-20T08:00:00Z"),
    }
    monkeypatch.setattr(kdbx, "read_entries", lambda *a, **k: copy)
    result = sync()
    # The pod's change lands, and its stale value does not revert the master's newer one.
    assert result.written_back == [api]
    assert written == {api: "pod-new"}
    written.clear()
    assert not sync().written_back and not written


def test_writeback_ignores_new_readonly_and_unchanged(wb):
    run, written, state = wb
    m = {
        "infra/intake-api": _entry("infra/intake-api", "same"),
        "shared/store": _entry("shared/store", "old"),
    }
    p = {
        "infra/intake-api": _entry("infra/intake-api", "same"),
        "shared/store": _entry("shared/store", "tampered"),  # in scope, not writable
        "infra/evil": _entry("infra/evil", "x"),  # not in the master
    }
    base = {"infra/intake-api": _d(state, "same"), "shared/store": _d(state, "old")}
    result = run(m, p, base)
    assert written == {}
    assert sorted(result.ignored) == ["infra/evil", "shared/store"]
    assert result.conflicts == []


def test_writeback_ignores_entry_outside_scope_even_if_in_master(wb):
    run, written, state = wb
    m = {"infra/intake-api": _entry("infra/intake-api", "a"), "prod/root": _entry("prod/root")}
    p = {"prod/root": _entry("prod/root", "pwned")}
    result = run(m, p, {})
    assert written == {}
    assert result.ignored == ["prod/root"]


def test_writeback_consumes_each_pod_file_once(wb, tmp_path):
    run, written, state = wb
    m = {"infra/intake-api": _entry("infra/intake-api", "old")}
    p = {"infra/intake-api": _entry("infra/intake-api", "new")}
    base = {"infra/intake-api": _d(state, "old")}
    run(m, p, base)
    assert written
    written.clear()
    # Same file, master later changed back: the stale pod copy must not be replayed.
    result = scopes.ScopeResult("intake")
    state.scopes["intake"]["passwords"] = base
    scopes._write_back(
        _cfg(tmp_path).scopes["intake"],
        tmp_path / "pod.kdbx",
        scopes.Master("/m", "p"),
        m,
        "spw",
        state,
        result,
    )
    assert written == {} and not result.written_back


def test_writeback_refusal_is_a_warning_not_a_crash(wb, monkeypatch):
    run, _written, state = wb

    def boom(*a, **k):
        raise KeepassCommandError("nope")

    monkeypatch.setattr(scopes, "run_keepassxc_set_password_direct", boom)
    m = {"infra/intake-api": _entry("infra/intake-api", "old")}
    p = {"infra/intake-api": _entry("infra/intake-api", "new")}
    result = run(m, p, {"infra/intake-api": _d(state, "old")})
    assert result.warnings and not result.written_back


# --- manifests and Secret delivery --------------------------------------------------------------


def test_manifests_give_pods_no_permissions(tmp_path):
    cfg = _cfg(tmp_path)
    docs = k8s.scope_documents(cfg.scopes["intake"], cfg, with_namespace=True)
    kinds = [d["kind"] for d in docs]
    assert kinds == ["Namespace", "ServiceAccount", "Role", "RoleBinding"]
    sa = docs[1]
    assert sa["automountServiceAccountToken"] is False
    role = docs[2]
    named = [r for r in role["rules"] if "resourceNames" in r]
    assert named[0]["resourceNames"] == ["intake-vault"]
    assert set(named[0]["verbs"]) == {"get", "update", "patch"}
    assert [r["verbs"] for r in role["rules"] if "resourceNames" not in r] == [["create"]]
    # No Role or binding grants the pod's own ServiceAccount anything.
    assert all(
        s["name"] != "intake" for d in docs if d["kind"] == "RoleBinding" for s in d["subjects"]
    )
    assert docs[0]["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"


def test_rendered_manifest_has_no_secret_data(tmp_path):
    cfg = _cfg(tmp_path)
    text = k8s.render_manifests(list(cfg.scopes.values()), cfg)
    assert 'kind: "Secret"' not in text
    assert text.count('\nkind: "Role"\n') == 2


def test_apply_secret_sends_data_on_stdin_only(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"], seen["stdin"] = cmd, kw["input"]
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    k8s.apply_secret(cfg.scopes["intake"], cfg, b"DB", "hunter2", "a" * 40)
    assert seen["cmd"] == ["kubectl", "apply", "-f", "-"]
    body = json.loads(seen["stdin"])
    assert body["metadata"]["name"] == "intake-vault"
    assert set(body["data"]) == {"vault.kdbx", "password"}
    assert "hunter2" not in " ".join(seen["cmd"])


def test_verify_isolation_flags_cross_access(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    answers = iter(
        # intake-sa/media-sa vs each secret: get, update (4 each), then the sync check
        ["no", "no", "no", "no", "yes", "no", "yes", "no", "no", "yes"]
    )
    monkeypatch.setattr(k8s, "_can_i", lambda *a, **k: next(answers))
    checks = k8s.verify_isolation(list(cfg.scopes.values()), cfg)
    assert [c.ok for c in checks].count(False) == 1


# --- real keepassxc-cli (skipped where it is not installed) -------------------------------------

real = pytest.mark.skipif(shutil.which("keepassxc-cli") is None, reason="keepassxc-cli missing")


def _cli(*args, stdin=""):
    r = subprocess.run(["keepassxc-cli", *args], input=stdin, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout


@pytest.fixture
def vault(tmp_path):
    db = str(tmp_path / "master.kdbx")
    _cli("db-create", "-q", "-p", db, stdin="mpw\nmpw\n")
    _cli("mkdir", "-q", db, "infra", stdin="mpw\n")
    _cli(
        "add", "-q", "-p", "-u", "bob", "--notes", "a\nb: c", db, "infra/intake-api",
        stdin="mpw\nTOK1\nTOK1\n",
    )  # fmt: skip
    _cli("add", "-q", "-p", db, "infra/other", stdin="mpw\nOTHER\nOTHER\n")
    return db


@real
def test_scoped_vault_contains_only_scope_and_roundtrips_writeback(tmp_path, vault):
    cfg = _cfg(tmp_path)
    scope = cfg.scopes["intake"]
    master = scopes.Master(vault, "mpw")
    state = scopes.State.load(tmp_path / "state.json")

    first = scopes.sync_scope(scope, cfg, master, state)
    assert first.rebuilt and first.matched == 1
    spw = kdbx.read_entries(vault, "mpw")["auto-pass/scopes/intake"].fields["Password"]
    built = kdbx.read_entries(str(cfg.output_path(scope)), spw)
    assert set(built) == {"infra/intake-api"}
    assert built["infra/intake-api"].fields["Notes"] == "a\nb: c"
    # The master password does not open the scoped vault, and vice versa.
    assert subprocess.run(
        ["keepassxc-cli", "ls", "-q", str(cfg.output_path(scope))],
        input="mpw\n", capture_output=True, text=True,
    ).returncode != 0  # fmt: skip
    assert not scopes.sync_scope(scope, cfg, master, state).rebuilt

    pod = tmp_path / "pod.kdbx"
    shutil.copy(cfg.output_path(scope), pod)
    _cli("edit", "-q", "-p", str(pod), "infra/intake-api", stdin=f"{spw}\nTOK2\nTOK2\n")
    _cli("add", "-q", "-p", str(pod), "infra/evil", stdin=f"{spw}\nX\nX\n")
    result = scopes.sync_scope(scope, cfg, master, state)
    assert result.written_back == ["infra/intake-api"] and result.ignored == ["infra/evil"]
    after = kdbx.read_entries(vault, "mpw")
    assert after["infra/intake-api"].fields["Password"] == "TOK2"
    assert "infra/evil" not in after


@real
def test_both_changed_with_real_kdbx_timestamps(tmp_path, vault):
    cfg = _cfg(tmp_path)
    scope = cfg.scopes["intake"]
    # db-create writes KDBX 3.1 (ISO times); entry custom data makes the import KDBX 4 (base64).
    xml = kdbx.export_xml(vault, "mpw")
    for entry in xml.iter("Entry"):
        item = ET.SubElement(ET.SubElement(entry, "CustomData"), "Item")
        ET.SubElement(item, "Key").text = "k"
        ET.SubElement(item, "Value").text = "v"
    vault = str(tmp_path / "v4.kdbx")
    kdbx.import_xml(xml, vault, "mpw")
    assert Path(vault).read_bytes()[10:12] == b"\x04\x00"
    master = scopes.Master(vault, "mpw")
    state = scopes.State.load(tmp_path / "state.json")
    scopes.sync_scope(scope, cfg, master, state)
    spw = kdbx.read_entries(vault, "mpw")["auto-pass/scopes/intake"].fields["Password"]
    pod = tmp_path / "pod.kdbx"
    shutil.copy(cfg.output_path(scope), pod)
    _cli("edit", "-q", "-p", vault, "infra/intake-api", stdin="mpw\nMASTER\nMASTER\n")
    time.sleep(1.1)  # timestamps have one-second resolution
    _cli("edit", "-q", "-p", str(pod), "infra/intake-api", stdin=f"{spw}\nPOD\nPOD\n")
    result = scopes.sync_scope(scope, cfg, master, state)
    assert result.conflicts == []
    assert result.resolved == ["infra/intake-api: pod newer, applied"]
    assert kdbx.read_entries(vault, "mpw")["infra/intake-api"].fields["Password"] == "POD"


@pytest.mark.parametrize(
    "text, expected",
    [
        ("2026-04-03T18:05:53Z", "2026-04-03T18:05:53+00:00"),
        ("cWSf4g4AAAA=", None),
        ("", None),
        ("not a time", None),
    ],
)
def test_parse_time_reads_both_export_formats(text, expected):
    parsed = kdbx.parse_time(text)
    if text.endswith("="):
        raw = int.from_bytes(base64.b64decode(text), "little")
        assert parsed == datetime(1, 1, 1, tzinfo=UTC) + timedelta(seconds=raw)
    else:
        assert (parsed and parsed.isoformat()) == expected


def test_return_secret_rbac_is_limited_to_one_object(tmp_path):
    path = tmp_path / "s.toml"
    path.write_text(
        '[scopes.intake]\nentries = ["a/*"]\nwritable = ["a/x"]\nwriteback = "secret"\n'
    )
    cfg = scopes.load_config(path)
    scope = cfg.scopes["intake"]
    assert cfg.writeback_file(scope) == cfg.scopes_dir / "intake.return.kdbx"
    docs = k8s.scope_documents(scope, cfg)
    role = next(d for d in docs if d["metadata"]["name"] == "intake-return" and d["kind"] == "Role")
    assert role["rules"] == [
        {
            "apiGroups": [""],
            "resources": ["secrets"],
            "resourceNames": ["intake-vault-return"],
            "verbs": ["get", "update", "patch"],
        }
    ]
    binding = next(
        d for d in docs if d["kind"] == "RoleBinding" and "return" in d["metadata"]["name"]
    )
    assert binding["subjects"] == [
        {"kind": "ServiceAccount", "name": "intake", "namespace": "intake"}
    ]


def test_writeback_secret_mode_validation(tmp_path):
    path = tmp_path / "s.toml"
    path.write_text('[scopes.x]\nentries = ["a"]\nwriteback = "secret"\n')
    with pytest.raises(scopes.ScopeError, match="needs a writable list"):
        scopes.load_config(path)


def test_pull_return_writes_private_file_and_skips_unchanged(tmp_path, monkeypatch):
    import base64

    cfg = _cfg(tmp_path)
    scope = cfg.scopes["intake"]
    payload = json.dumps({"data": {"vault.kdbx": base64.b64encode(b"KDBX").decode()}})
    monkeypatch.setattr(
        subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, payload, "")
    )
    dest = tmp_path / "ret.kdbx"
    assert k8s.pull_return(scope, cfg, dest) is True
    assert dest.read_bytes() == b"KDBX" and dest.stat().st_mode & 0o777 == 0o600
    assert k8s.pull_return(scope, cfg, dest) is False


def test_push_return_patches_only_the_named_secret(tmp_path, monkeypatch):
    sa = tmp_path / "sa"
    sa.mkdir()
    (sa / "token").write_text("TKN")
    (sa / "namespace").write_text("intake")
    (sa / "ca.crt").write_text("")
    monkeypatch.setattr(k8s, "_SA_DIR", sa)
    monkeypatch.setattr(k8s.ssl, "create_default_context", lambda **kw: None)
    seen = {}

    class Resp:
        def close(self):
            pass

    def fake_open(request, **kw):
        seen["url"], seen["method"] = request.full_url, request.method
        seen["auth"] = request.headers["Authorization"]
        seen["body"] = json.loads(request.data)
        return Resp()

    monkeypatch.setattr(k8s.urllib.request, "urlopen", fake_open)
    vault = tmp_path / "v.kdbx"
    vault.write_bytes(b"DATA")
    k8s.push_return(vault, "intake-vault-return")
    assert seen["url"].endswith("/api/v1/namespaces/intake/secrets/intake-vault-return")
    assert seen["method"] == "PATCH" and seen["auth"] == "Bearer TKN"
    assert list(seen["body"]["data"]) == ["vault.kdbx"]
    big = tmp_path / "big.kdbx"
    big.write_bytes(b"x" * (k8s.MAX_RETURN_BYTES + 1))
    with pytest.raises(k8s.K8sError, match="return Secret holds"):
        k8s.push_return(big, "s")
