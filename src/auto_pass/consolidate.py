"""Two-way, newest-wins sync between the master and every sub-vault.

The master holds every entry. ``common`` is the master's own top-level folders; every other
sub-vault is the master's ``<alias>/`` folder. ``vaults/`` (sub-vault passwords) and
``auto-pass/`` never leave the master. Entries are matched by their KeePass ID:

* the newer edit wins, and so does the newer move between folders;
* a deletion is carried over (to the recycle bin) unless the other copy changed after it,
  in which case the entry is restored;
* moving an entry in the master from one vault's folder to another's moves it between vaults;
* when a second entry with the same folder, title, user name and URL would arrive, only the
  newest is kept. Entries whose logins differ are all kept.

Everything runs on private copies, each change is applied with ``keepassxc-cli merge`` and
verified, and only then are changed files backed up and overwritten in place (which keeps
their owner and ACL). A plan is the same run without that last step.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import secrets
import shutil
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import kdbx
from .dbindex import load_database_index
from .keepassxc import KeepassCommandError
from .scopes import RESERVED_PREFIX, Master, ScopeError

log = logging.getLogger(__name__)

COMMON_ALIAS = "common"
MASTER_ALIAS = "master"
VAULTS_FOLDER = "vaults"  # sub-vault passwords never leave the master
STATE_ENV = "AUTO_PASS_SYNC_STATE"
DEFAULT_STATE = Path.home() / ".cache" / "auto-pass" / "sync-state.json"
BACKUP_MARK = ".sync-bak-"
KEEP_BACKUPS = 10
_MAX_PASSES = 4
_NO_ID = base64.b64encode(bytes(16)).decode()
_EPOCH = datetime(1, 1, 1, tzinfo=UTC)

Folder = tuple[str, ...]


@dataclass(frozen=True)
class Change:
    """One change to one vault. ``path`` is the entry's path inside that vault."""

    vault: str
    action: str  # add, update, move, restore or remove
    path: str


@dataclass
class Report:
    changes: list[Change] = field(default_factory=list)
    ignored: list[str] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)
    changed: list[str] = field(default_factory=list)  # vaults whose files differ
    backups: list[Path] = field(default_factory=list)


@dataclass
class Item:
    """An entry as one vault sees it, live or deleted."""

    element: ET.Element | None  # None for a permanently deleted entry
    folder: Folder = ()
    modified: datetime = _EPOCH
    moved: datetime = _EPOCH  # newest location change of the entry or a folder above it
    deleted: datetime | None = None

    @property
    def live(self) -> bool:
        return self.deleted is None

    @property
    def touched(self) -> datetime:
        return max(self.modified, self.moved)


@dataclass
class Op:
    """Put ``element`` at ``folder`` in a vault, or move that vault's entry to its bin."""

    uid: str
    action: str
    element: ET.Element
    source: ET.Element  # the export that ``element`` came from (attachments, icons)
    folder: Folder = ()
    bump: bool = False  # restore over a permanent deletion: needs a newer edit time


# --- reading exports ---------------------------------------------------------------------------


def _text(node: ET.Element, path: str) -> str:
    return (node.findtext(path) or "").strip()


def _uuid(node: ET.Element) -> str:
    return _text(node, "UUID")


def _time(node: ET.Element, name: str) -> datetime:
    parsed = kdbx.parse_time(_text(node, f"Times/{name}"))
    if parsed is None:
        raise ScopeError(f"unreadable {name} in a database export")
    return parsed


def _strings(entry: ET.Element) -> dict[str, str]:
    return {s.findtext("Key") or "": s.findtext("Value") or "" for s in entry.findall("String")}


def _top(root: ET.Element) -> ET.Element:
    top = root.find("./Root/Group")
    if top is None:
        raise ScopeError("export has no root group")
    return top


def snapshot(root: ET.Element) -> dict[str, Item]:
    """Every entry the database knows about, by ID."""
    bin_id = _text(root, "./Meta/RecycleBinUUID")
    items: dict[str, Item] = {}

    def walk(group: ET.Element, folder: Folder, moved: datetime, binned: datetime | None) -> None:
        for entry in group.findall("Entry"):
            at = _time(entry, "LocationChanged")
            items[_uuid(entry)] = Item(
                entry,
                folder,
                _time(entry, "LastModificationTime"),
                max(moved, at),
                None if binned is None else max(binned, at),
            )
        for child in group.findall("Group"):
            if bin_id != _NO_ID and _uuid(child) == bin_id:
                walk(child, (), _EPOCH, _EPOCH)
                continue
            at = _time(child, "LocationChanged")
            walk(
                child,
                (*folder, child.findtext("Name") or ""),
                max(moved, at),
                None if binned is None else max(binned, at),
            )

    walk(_top(root), (), _EPOCH, None)
    for gone in root.findall("./Root/DeletedObjects/DeletedObject"):
        when = kdbx.parse_time(gone.findtext("DeletionTime") or "")
        if when and _uuid(gone) not in items:
            items[_uuid(gone)] = Item(None, deleted=when)
    return items


# --- deciding ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Domain:
    """Which master folders belong to one sub-vault, and how paths translate."""

    alias: str
    aliases: frozenset[str]

    @property
    def common(self) -> bool:
        return self.alias == COMMON_ALIAS

    def holds(self, folder: Folder) -> bool:
        """Whether a master folder belongs to this sub-vault."""
        if not self.common:
            return folder[:1] == (self.alias,)
        private = {VAULTS_FOLDER, RESERVED_PREFIX.strip("/"), COMMON_ALIAS, *self.aliases}
        return not folder or folder[0] not in private

    def to_master(self, folder: Folder) -> Folder:
        return folder if self.common else (self.alias, *folder)

    def to_vault(self, folder: Folder) -> Folder:
        return folder if self.common else folder[1:]


def _mark(folder: Folder) -> str:
    return hashlib.sha256("\x00".join(folder).encode()).hexdigest()[:20]


def _path(folder: Folder, entry: ET.Element) -> str:
    return "/".join((*folder, _strings(entry).get("Title", "")))


def _login(item: Item, folder: Folder) -> tuple:
    values = _strings(item.element) if item.element is not None else {}
    return (
        folder,
        values.get("Title", ""),
        values.get("UserName", "").casefold(),
        values.get("URL", ""),
    )


class _Pair:
    """Decide what the master and one sub-vault each need from the other."""

    def __init__(
        self, domain: _Domain, master: ET.Element, vault: ET.Element, baseline: dict[str, str]
    ) -> None:
        self.domain, self.baseline = domain, baseline
        self.roots = {MASTER_ALIAS: master, domain.alias: vault}
        self.items = {name: snapshot(root) for name, root in self.roots.items()}
        self.ops: dict[str, list[Op]] = {MASTER_ALIAS: [], domain.alias: []}
        self.ignored: list[str] = []

    def _other(self, name: str) -> str:
        return self.domain.alias if name == MASTER_ALIAS else MASTER_ALIAS

    def _newest(self, uid: str, target: str) -> tuple[ET.Element, ET.Element]:
        """The newer copy of an entry and the export it came from; ties keep the target's."""
        best: tuple[ET.Element, ET.Element] | None = None
        best_time = _EPOCH
        for name in (target, self._other(target)):
            item = self.items[name].get(uid)
            if item and item.element is not None and (best is None or item.modified > best_time):
                best, best_time = (item.element, self.roots[name]), item.modified
        if best is None:
            raise ScopeError("no copy of an entry to sync")
        return best

    def _add_op(self, target: str, op: Op) -> None:
        if all(existing.uid != op.uid for existing in self.ops[target]):
            self.ops[target].append(op)

    def _put(self, target: str, uid: str, action: str, folder: Folder, bump: bool = False) -> None:
        element, source = self._newest(uid, target)
        self._add_op(target, Op(uid, action, element, source, folder, bump))

    def _remove(self, target: str, uid: str) -> None:
        item = self.items[target][uid]
        assert item.element is not None
        self._add_op(target, Op(uid, "remove", item.element, self.roots[target], item.folder))

    def _arrive(self, target: str, uid: str, folder: Folder, gone: Item | None) -> None:
        """Add or restore an entry in ``target``, keeping one copy of any duplicated login."""
        source = self._other(target)
        incoming = self.items[source][uid]
        want = _login(incoming, folder)
        for other_uid, other in self.items[target].items():
            seen = self.items[source].get(other_uid)
            if (
                other_uid != uid
                and other.live
                and not (seen and seen.live)
                and _login(other, other.folder) == want
            ):
                # The ID breaks a same-second tie, so both directions pick the same copy.
                if (other.modified, other_uid) > (incoming.modified, uid):
                    self._remove(source, uid)
                    return
                self._remove(target, other_uid)
        bump = gone is not None and gone.element is None
        self._put(target, uid, "restore" if gone else "add", folder, bump)

    def _both_live(self, uid: str, mine: Item, theirs: Item) -> None:
        alias, domain = self.domain.alias, self.domain
        folder = domain.to_master(theirs.folder)
        chosen = mine.folder
        if folder != mine.folder and domain.holds(folder):
            # The side that differs from the last synced folder is the one that moved.
            base = self.baseline.get(uid)
            vault_moved = base == _mark(mine.folder) or (
                base != _mark(folder) and theirs.moved > mine.moved
            )
            chosen = folder if vault_moved else mine.folder
        for target, have, want, newer in (
            (MASTER_ALIAS, mine.folder, chosen, theirs.modified > mine.modified),
            (alias, theirs.folder, domain.to_vault(chosen), mine.modified > theirs.modified),
        ):
            if have != want:
                self._put(target, uid, "move", want)
            elif newer:
                self._put(target, uid, "update", want)

    def decide(self) -> None:
        alias, domain = self.domain.alias, self.domain
        master, vault = self.items[MASTER_ALIAS], self.items[alias]
        for uid in sorted(set(master) | set(vault)):
            mine, theirs = master.get(uid), vault.get(uid)
            mine_live = mine is not None and mine.live
            here = mine_live and domain.holds(mine.folder)
            there = theirs is not None and theirs.live
            if there and not mine_live and not domain.holds(domain.to_master(theirs.folder)):
                self.ignored.append(f"{alias}: {_path(theirs.folder, theirs.element)}")
            elif here and there:
                self._both_live(uid, mine, theirs)
            elif here and theirs:  # deleted in the sub-vault
                if theirs.deleted >= mine.touched:
                    self._remove(MASTER_ALIAS, uid)
                else:
                    self._arrive(alias, uid, domain.to_vault(mine.folder), theirs)
            elif here:
                self._arrive(alias, uid, domain.to_vault(mine.folder), None)
            elif there and mine_live:  # the master moved it to another vault's folder
                if theirs.modified > mine.modified:
                    self._put(MASTER_ALIAS, uid, "update", mine.folder)
                self._remove(alias, uid)
            elif there and mine:  # deleted in the master
                if mine.deleted >= theirs.touched:
                    self._remove(alias, uid)
                else:
                    self._arrive(MASTER_ALIAS, uid, domain.to_master(theirs.folder), mine)
            elif there:
                self._arrive(MASTER_ALIAS, uid, domain.to_master(theirs.folder), None)


# --- applying ----------------------------------------------------------------------------------


def _stamp(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _derived_uuid(salt: str) -> str:
    return base64.b64encode(hashlib.sha256(salt.encode()).digest()[:16]).decode()


def _shell(group: ET.Element) -> ET.Element:
    """A copy of a folder without its contents."""
    copy = ET.Element("Group")
    for child in group:
        if child.tag not in {"Entry", "Group"}:
            copy.append(ET.fromstring(ET.tostring(child)))
    return copy


def _new_folder(like: ET.Element, name: str, uid: str) -> ET.Element:
    folder = _shell(like)
    for tag, value in (("Name", name), ("UUID", uid)):
        node = folder.find(tag)
        if node is None:
            node = ET.SubElement(folder, tag)
        node.text = value
    return folder


def _carry(entry: ET.Element, source: ET.Element, patch: ET.Element) -> None:
    """Copy the attachments and custom icons ``entry`` refers to from its database."""
    meta = patch.find("Meta")
    assert meta is not None
    blobs = {b.get("ID"): b for b in source.findall("./Meta/Binaries/Binary")}
    pool = meta.find("Binaries")
    if pool is None:
        pool = ET.SubElement(meta, "Binaries")
    for ref in entry.iter("Value"):
        old = ref.get("Ref")
        if old is None:
            continue
        blob = ET.fromstring(ET.tostring(blobs[old]))
        blob.set("ID", str(len(pool)))
        ref.set("Ref", str(len(pool)))
        pool.append(blob)
    wanted = {n.text for n in entry.iter("CustomIconUUID") if n.text}
    icons = meta.find("CustomIcons")
    if icons is None:
        icons = ET.SubElement(meta, "CustomIcons")
    have = {_uuid(i) for i in icons.findall("Icon")}
    for icon in source.findall("./Meta/CustomIcons/Icon"):
        if _uuid(icon) in wanted - have:
            icons.append(ET.fromstring(ET.tostring(icon)))


def _build_patch(target: ET.Element, ops: list[Op], alias: str) -> ET.Element:
    """A database holding only the entries in ``ops``, laid out the way ``target`` should be."""
    patch = ET.fromstring(ET.tostring(target))
    top = _top(patch)
    for node in list(top):
        if node.tag in {"Entry", "Group"}:
            top.remove(node)
    for path in ("./Meta/Binaries", "./Root/DeletedObjects"):
        node = patch.find(path)
        if node is not None:
            for item in list(node):
                node.remove(item)

    bin_id = _text(target, "./Meta/RecycleBinUUID")
    used = {_uuid(g) for g in target.findall("./Root//Group")}
    existing: dict[Folder, ET.Element] = {}
    made: dict[Folder, ET.Element] = {(): top}
    bins: list[ET.Element] = []

    def index_folders(group: ET.Element, folder: Folder) -> None:
        for child in group.findall("Group"):
            if _uuid(child) != bin_id:
                here = (*folder, child.findtext("Name") or "")
                existing.setdefault(here, child)
                index_folders(child, here)

    index_folders(_top(target), ())

    def folder_for(folder: Folder) -> ET.Element:
        if folder not in made:
            if folder in existing:
                node = _shell(existing[folder])
            else:
                salt = f"{alias}:{'/'.join(folder)}"
                while _derived_uuid(salt) in used:
                    salt += "+"
                node = _new_folder(_top(target), folder[-1], _derived_uuid(salt))
            folder_for(folder[:-1]).append(node)
            made[folder] = node
        return made[folder]

    def recycle_bin() -> ET.Element:
        if not bins:
            found = next((g for g in target.iter("Group") if _uuid(g) == bin_id), None)
            bins.append(
                _shell(found)
                if found is not None
                else _new_folder(_top(target), "Recycle Bin", bin_id)
            )
            top.append(bins[0])
        return bins[0]

    now = datetime.now(UTC).replace(microsecond=0)
    current = snapshot(target)
    for op in ops:
        entry = ET.fromstring(ET.tostring(op.element))
        _carry(entry, op.source, patch)
        located = entry.find("Times/LocationChanged")
        assert located is not None
        held = current.get(op.uid)
        there = held.element if held else None
        if op.action == "update":
            located.text = there.findtext("Times/LocationChanged")
        else:  # only a strictly newer location time makes merge move it
            after = now if there is None else _time(there, "LocationChanged") + timedelta(seconds=1)
            located.text = _stamp(max(now, after))
        if op.bump:
            entry.find("Times/LastModificationTime").text = _stamp(now)
        (recycle_bin() if op.action == "remove" else folder_for(op.folder)).append(entry)
    return patch


def _verify(before: ET.Element, after: ET.Element, ops: list[Op]) -> None:
    """Every operation happened and nothing else changed."""
    old, new = snapshot(before), snapshot(after)
    done = {op.uid for op in ops}
    for uid, item in old.items():
        if uid in done or not item.live:
            continue
        found = new.get(uid)
        if not (
            found
            and found.live
            and found.folder == item.folder
            and _strings(found.element) == _strings(item.element)
        ):
            raise ScopeError(f"merge disturbed {_path(item.folder, item.element)!r}")
    for op in ops:
        found = new.get(op.uid)
        if op.action == "remove":
            ok = found is not None and not found.live and found.element is not None
        else:
            ok = bool(
                found
                and found.live
                and found.folder == op.folder
                and _strings(found.element) == _strings(op.element)
                and len(found.element.findall("Binary")) == len(op.element.findall("Binary"))
            )
        if not ok:
            raise ScopeError(f"merge did not {op.action} {_path(op.folder, op.element)!r}")


@dataclass
class _Vault:
    alias: str
    original: Path
    work: Path
    password: str
    digest: str
    key_file: str = ""

    def export(self) -> ET.Element:
        return kdbx.export_xml(str(self.work), self.password, self.key_file)

    def _ensure_recycle_bin(self) -> ET.Element:
        """A database that never recycled anything has no bin for ``merge`` to move into."""
        root = self.export()
        if _text(root, "./Meta/RecycleBinEnabled").lower() == "false":
            raise ScopeError(f"the recycle bin is disabled in {self.alias!r}; enable it to sync")
        if _text(root, "./Meta/RecycleBinUUID") != _NO_ID:
            return root
        seed = "auto-pass-bin-seed"
        key = ["-k", self.key_file] if self.key_file else []
        for verb, entry in (("add", seed), ("rm", seed), ("rm", f"Recycle Bin/{seed}")):
            command = ["keepassxc-cli", verb, "-q", *key, str(self.work), entry]
            kdbx._run(command, self.password + "\n", what=verb)
        return self.export()

    def apply(self, ops: list[Op]) -> None:
        before = self._ensure_recycle_bin()
        patch_file = self.work.with_name(f"patch-{self.alias}.kdbx")
        patch_password = secrets.token_urlsafe(24)
        kdbx.import_xml(_build_patch(before, ops, self.alias), patch_file, patch_password)
        kdbx.merge_into(
            str(self.work), self.password, str(patch_file), patch_password, self.key_file
        )
        _verify(before, self.export(), ops)


# --- state and files ---------------------------------------------------------------------------


@dataclass
class SyncState:
    """What the last successful run saw. Holds digests and entry IDs, never names or values."""

    path: Path
    files: dict[str, str] = field(default_factory=dict)
    folders: dict[str, dict[str, str]] = field(default_factory=dict)
    scopes: str = ""

    @classmethod
    def load(cls, path: Path | None = None) -> SyncState:
        env = os.environ.get(STATE_ENV, "").strip()
        target = path or (Path(env).expanduser() if env else DEFAULT_STATE)
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        return cls(target, data.get("files", {}), data.get("folders", {}), data.get("scopes", ""))

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"files": self.files, "folders": self.folders, "scopes": self.scopes}
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)


def file_digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def vault_paths(master_path: str, index_path: Path | None = None) -> dict[str, Path]:
    """The master and every sub-vault file that exists."""
    paths = {MASTER_ALIAS: Path(master_path).expanduser()} if master_path else {}
    for alias, meta in load_database_index(index_path).items():
        text = str(meta.get("database_path", "")).strip()
        if text and Path(text).expanduser().is_file():
            if alias == MASTER_ALIAS:
                paths.setdefault(alias, Path(text).expanduser())
            else:
                paths[alias] = Path(text).expanduser()
    return paths


def unchanged(state: SyncState, paths: dict[str, Path]) -> bool:
    return state.files == {alias: file_digest(path) for alias, path in paths.items()}


def _password(master: ET.Element, meta: dict) -> str:
    source = meta.get("database_password_source")
    if not isinstance(source, dict):
        return ""
    entry = str(source.get("entry", "")).strip().strip("/")
    attr = str(source.get("attribute", "Password")).strip() or "Password"
    found = kdbx.entries_from_xml(master).get(entry)
    return found.fields.get(attr, "") if found else ""


def _backup(path: Path, stamp: str) -> Path:
    target = path.with_name(f"{path.name}{BACKUP_MARK}{stamp}")
    shutil.copy2(path, target)
    os.chmod(target, 0o600)
    for old in sorted(path.parent.glob(f"{path.name}{BACKUP_MARK}*"))[:-KEEP_BACKUPS]:
        old.unlink()
    return target


def _write_in_place(source: Path, target: Path) -> None:
    """Overwrite the contents only: replacing the file would drop its owner and ACL."""
    shutil.copyfile(source, target)


def _write_all(vaults: list[_Vault], backups: list[Path]) -> None:
    """Write every changed vault, or put back the ones already touched.

    Sub-vaults and the master written from different generations would be read
    on the next run as edits and deletions, so a partial write never stays.
    """
    written = 0
    try:
        for vault in vaults:
            written += 1  # the failing write may have left its target half written
            _write_in_place(vault.work, vault.original)
    except BaseException as exc:
        stuck = []
        for vault, backup in zip(vaults[:written], backups[:written], strict=True):
            try:
                shutil.copyfile(backup, vault.original)
            except OSError:
                log.warning("could not restore a vault after a failed write", exc_info=True)
                stuck.append(f"{vault.original} from {backup}")
        if not isinstance(exc, OSError):
            raise
        outcome = (
            f"could not restore {'; '.join(stuck)}: copy it back by hand before the next run"
            if stuck
            else "every vault was restored"
        )
        raise ScopeError(f"writing the vaults failed ({exc}); {outcome}") from exc


# --- running -----------------------------------------------------------------------------------


def _open_vaults(
    master: Master, index: dict, tmp: Path, report: Report
) -> tuple[_Vault, list[_Vault]]:
    def copy(alias: str, path: Path, password: str, key_file: str = "") -> _Vault:
        digest = file_digest(path)
        work = tmp / f"{alias}.kdbx"
        shutil.copyfile(path, work)
        os.chmod(work, 0o600)
        return _Vault(alias, path, work, password, digest, key_file)

    main = copy(MASTER_ALIAS, Path(master.db_path).expanduser(), master.password, master.key_file)
    tree = main.export()
    subs: list[_Vault] = []
    for alias in sorted(index, key=lambda a: (a != COMMON_ALIAS, a)):
        path = Path(str(index[alias].get("database_path", "")).strip()).expanduser()
        if alias == MASTER_ALIAS or path == main.original:
            continue
        if not path.is_file():
            report.skipped[alias] = "database file not found"
            continue
        password = _password(tree, index[alias])
        if not password:
            report.skipped[alias] = "password not resolvable from the master"
            continue
        vault = copy(alias, path, password)
        try:
            vault.export()
        except KeepassCommandError as exc:
            report.skipped[alias] = str(exc)
            continue
        subs.append(vault)
    return main, subs


def _folders(main: ET.Element, vault: ET.Element, domain: _Domain) -> dict[str, str]:
    mine, theirs = snapshot(main), snapshot(vault)
    return {
        uid: _mark(item.folder)
        for uid, item in mine.items()
        if item.live and domain.holds(item.folder) and uid in theirs and theirs[uid].live
    }


def _run(
    master: Master,
    index_path: Path | None,
    state_path: Path | None,
    *,
    write: bool,
    max_removals: int | None,
) -> Report:
    index = load_database_index(index_path)
    aliases = frozenset(index) - {MASTER_ALIAS}
    state = SyncState.load(state_path)
    report = Report()
    with kdbx._private_dir() as tmp:
        main, subs = _open_vaults(master, index, tmp, report)
        changed: set[str] = set()
        ignored: set[str] = set()
        for _ in range(_MAX_PASSES):
            moving = False
            for vault in subs:
                pair = _Pair(
                    _Domain(vault.alias, aliases),
                    main.export(),
                    vault.export(),
                    state.folders.get(vault.alias, {}),
                )
                pair.decide()
                ignored.update(pair.ignored)
                for target in (main, vault):
                    ops = pair.ops[target.alias]
                    if not ops:
                        continue
                    target.apply(ops)
                    moving = True
                    changed.add(target.alias)
                    report.changes += [
                        Change(target.alias, op.action, _path(op.folder, op.element)) for op in ops
                    ]
            if not moving:
                break
        else:
            raise ScopeError("the vaults did not settle; nothing written")
        report.changed, report.ignored = sorted(changed), sorted(ignored)
        if not write:
            return report

        removals = sum(1 for c in report.changes if c.action == "remove")
        if max_removals is not None and removals > max_removals:
            raise ScopeError(
                f"{removals} entries would be removed (limit {max_removals}); nothing written. "
                "Review with `auto-pass consolidate`, then run it with --apply"
            )
        everything = [main, *subs]
        if any(file_digest(v.original) != v.digest for v in everything):
            raise ScopeError("a vault changed while syncing; nothing written, re-run")
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        targets = [v for v in everything if v.alias in changed]
        report.backups = [_backup(v.original, stamp) for v in targets]
        _write_all(targets, report.backups)

        tree = main.export()
        for vault in subs:
            domain = _Domain(vault.alias, aliases)
            state.folders[vault.alias] = _folders(tree, vault.export(), domain)
        state.files = {v.alias: file_digest(v.original) for v in everything}
        state.save()
    return report


def plan(
    master: Master, index_path: Path | None = None, *, state_path: Path | None = None
) -> Report:
    """Report what ``apply`` would do. Changes nothing."""
    return _run(master, index_path, state_path, write=False, max_removals=None)


def apply(
    master: Master,
    index_path: Path | None = None,
    *,
    state_path: Path | None = None,
    max_removals: int | None = None,
) -> Report:
    """Sync the master and every resolvable sub-vault."""
    return _run(master, index_path, state_path, write=True, max_removals=max_removals)
