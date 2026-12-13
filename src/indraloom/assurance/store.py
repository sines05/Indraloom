"""Atomic assurance record storage, strict boundary checks, and reverse-edge staleness propagation."""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import tempfile

from ..config import identifier
from .records import (
    DAG_EDGE_TYPES,
    dumps_strict,
    loads_strict,
    normalize_rel_path,
    record_digest,
    validate_record,
)

APPROVED_SUBDIRS = frozenset(
    {"requirements", "invariants", "oracles", "models", "projections", "regressions"}
)


def _ensure_no_symlink(base: Path, target: Path) -> None:
    cur = base.resolve(strict=True)
    rel = target.relative_to(base.resolve())
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Symlink prohibited in assurance store: {cur}")


@contextmanager
def _dir_lock(directory: Path):
    lock_path = directory / ".store.lock"
    with lock_path.open("a+b") as lock_file:
        try:
            import fcntl

            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        except ImportError:
            pass
        try:
            yield
        finally:
            try:
                import fcntl

                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            except ImportError:
                pass


def safe_load_record(root: Path, path: Path, *, require_digest: bool = True) -> dict:
    """Safely read and validate a single JSON assurance record inside root."""
    root_res = root.resolve(strict=True)
    target = path if path.is_absolute() else (root_res / path)
    if target.is_symlink():
        raise ValueError(f"Refusing symlink record: {path}")
    resolved = target.resolve(strict=True)
    if not resolved.is_relative_to(root_res):
        raise ValueError(f"Record escapes project root: {path}")
    _ensure_no_symlink(root_res, resolved)
    raw = resolved.read_bytes()
    obj = loads_strict(raw)
    rec = validate_record(obj)
    expected = record_digest(rec)
    if require_digest:
        if "digest" not in rec or rec["digest"] != expected:
            raise ValueError(f"Missing or invalid digest on stored record {rec['id']}@{rec['revision']}")
    elif "digest" in rec and rec["digest"] != expected:
        raise ValueError(f"Corrupt digest on stored record {rec['id']}@{rec['revision']}")
    if not rec["producer"].get("name") or not rec["producer"].get("version"):
        raise ValueError(f"Unprovenanced record: {rec['id']}@{rec['revision']}")
    return rec


class AssuranceStore:
    """Separates approved assurance records from run-generated records outside subject digest."""

    def __init__(self, root: Path):
        self.root = root.resolve()

    def approved_dir(self, category: str) -> Path:
        if category not in APPROVED_SUBDIRS:
            raise ValueError(f"Unsupported approved category: {category!r}")
        return self.root / "assurance" / category

    def run_dir(self, run_id: str) -> Path:
        identifier(run_id)
        runs_root = self.root / ".indraloom" / "runs"
        if runs_root.exists() and runs_root.is_symlink():
            raise ValueError("Refusing symlink in runs directory")
        return runs_root / run_id / "assurance"

    def publish_approved(self, category: str, record: dict) -> Path:
        return self._publish(self.approved_dir(category), record)

    def publish_run_record(self, run_id: str, record: dict) -> Path:
        return self._publish(self.run_dir(run_id), record)

    def _publish(self, target_dir: Path, record: dict) -> Path:
        target_dir.mkdir(parents=True, exist_ok=True)
        _ensure_no_symlink(self.root, target_dir)
        norm = validate_record(record)
        dig = record_digest(norm)
        stored = {**norm, "digest": dig}
        text = dumps_strict(stored, indent=2)
        dest = target_dir / f"{norm['id']}--r{norm['revision']}.json"
        with _dir_lock(target_dir):
            if dest.is_symlink():
                raise ValueError(f"Refusing symlink destination: {dest}")
            fd, tmp_name = tempfile.mkstemp(prefix=".rec-", suffix=".tmp", dir=target_dir)
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(text)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp_path, dest)
            except BaseException:
                tmp_path.unlink(missing_ok=True)
                raise
        return dest

    def load_run_records(self, run_id: str) -> list[dict]:
        directory = self.run_dir(run_id)
        if not directory.is_dir():
            return []
        _ensure_no_symlink(self.root, directory)
        records = []
        for entry in sorted(directory.iterdir()):
            if entry.name.startswith("."):
                continue
            if entry.is_symlink() or not entry.is_file() or entry.suffix != ".json":
                raise ValueError(f"Invalid entry in assurance run store: {entry.name}")
            records.append(safe_load_record(self.root, entry, require_digest=True))
        return records

    def load_approved_records(self, category: str | None = None) -> list[dict]:
        cats = (category,) if category is not None else sorted(APPROVED_SUBDIRS)
        records = []
        for cat in cats:
            directory = self.approved_dir(cat)
            if not directory.exists():
                continue
            _ensure_no_symlink(self.root, directory)
            for entry in sorted(directory.iterdir()):
                if entry.name.startswith("."):
                    continue
                if entry.is_symlink() or not entry.is_file() or entry.suffix != ".json":
                    raise ValueError(f"Invalid entry in approved assurance store: {entry}")
                records.append(safe_load_record(self.root, entry, require_digest=True))
        return records


def build_reverse_index(records: list[dict]) -> dict[tuple[str, int], set[tuple[str, int]]]:
    """Build target -> dependent nodes index along DAG edges for staleness propagation."""
    by_id: dict[str, list[tuple[str, int]]] = {}
    keys: set[tuple[str, int]] = set()
    for raw in records:
        rec = validate_record(raw)
        key = (rec["id"], rec["revision"])
        keys.add(key)
        by_id.setdefault(rec["id"], []).append(key)

    rev_adj: dict[tuple[str, int], set[tuple[str, int]]] = {k: set() for k in keys}
    for raw in records:
        rec = validate_record(raw)
        src_key = (rec["id"], rec["revision"])
        for lnk in rec["links"]:
            if lnk["edge"] not in DAG_EDGE_TYPES:
                continue
            tid = lnk["target_id"]
            trev = lnk["target_revision"]
            if trev is not None:
                tgt_key = (tid, trev)
                if tgt_key in rev_adj:
                    rev_adj[tgt_key].add(src_key)
            elif tid in by_id:
                tgt_key = max(by_id[tid], key=lambda item: item[1])
                rev_adj[tgt_key].add(src_key)
    return rev_adj


def _file_sha256_safe(root: Path, rel_path: str) -> str | None:
    try:
        rel = normalize_rel_path(rel_path)
    except ValueError:
        return None
    root_res = root.resolve()
    target = root_res / rel
    if target.is_symlink() or not target.exists():
        return None
    resolved = target.resolve()
    if not resolved.is_relative_to(root_res) or not resolved.is_file():
        return None
    try:
        _ensure_no_symlink(root_res, resolved)
    except ValueError:
        return None
    return hashlib.sha256(resolved.read_bytes()).hexdigest()


def compute_freshness(
    root: Path,
    records: list[dict],
    *,
    expected_producers: dict[str, str] | None = None,
    expected_configs: dict[str, dict[str, str]] | None = None,
) -> dict:
    """Determine fresh/stale status per record and propagate staleness along reverse DAG edges."""
    root_res = root.resolve()
    norm_records = [validate_record(r) for r in records]
    by_key: dict[tuple[str, int], dict] = {}
    by_id: dict[str, list[dict]] = {}
    digests = {}
    for rec in norm_records:
        key = (rec["id"], rec["revision"])
        if key in by_key:
            raise ValueError(f"Duplicate record key in compute_freshness: {key[0]}@{key[1]}")
        by_key[key] = rec
        by_id.setdefault(rec["id"], []).append(rec)
        digests[key] = record_digest(rec)

    # Detect cycles on DAG edges before propagating freshness/staleness
    adj: dict[tuple[str, int], list[tuple[str, int]]] = {k: [] for k in by_key}
    for key, rec in by_key.items():
        for lnk in rec["links"]:
            if lnk["edge"] not in DAG_EDGE_TYPES:
                continue
            tid, trev = lnk["target_id"], lnk["target_revision"]
            if trev is not None:
                tgt = by_key.get((tid, trev))
            else:
                cands = by_id.get(tid, [])
                tgt = max(cands, key=lambda c: c["revision"]) if cands else None
            if tgt is not None:
                adj[key].append((tgt["id"], tgt["revision"]))

    cycle_nodes: set[tuple[str, int]] = set()
    color: dict[tuple[str, int], int] = {}
    stack: list[tuple[str, int]] = []

    def _dfs(node: tuple[str, int]) -> None:
        st = color.get(node, 0)
        if st == 1:
            if node in stack:
                cycle_nodes.update(stack[stack.index(node) :])
            cycle_nodes.add(node)
            return
        if st == 2:
            return
        color[node] = 1
        stack.append(node)
        for nxt in adj.get(node, ()):
            _dfs(nxt)
        stack.pop()
        color[node] = 2

    for k in by_key:
        if color.get(k, 0) == 0:
            _dfs(k)

    direct_reasons: dict[tuple[str, int], list[str]] = {k: [] for k in by_key}

    for key, rec in by_key.items():
        reasons = direct_reasons[key]
        if key in cycle_nodes:
            reasons.append("cyclic_dependency")
        # 1. Check pinned source_refs against current files on disk
        for ref in rec["source_refs"]:
            if ref["blob_sha256"] is not None:
                cur_sha = _file_sha256_safe(root_res, ref["path"])
                if cur_sha is None:
                    reasons.append(f"Missing referenced file: {ref['path']}")
                elif cur_sha != ref["blob_sha256"]:
                    reasons.append(f"Modified referenced file: {ref['path']}")

        # 2. Check explicit file pins inside body (oracle, model, projection, trace, cfg)
        body = rec["body"]
        for label in ("oracle", "model", "projection", "trace", "cfg"):
            p_field, s_field = f"{label}_path", f"{label}_sha256"
            if p_field in body and isinstance(body[p_field], str):
                cur_sha = _file_sha256_safe(root_res, body[p_field])
                if cur_sha is None:
                    reasons.append(f"Missing {label} file: {body[p_field]}")
                elif s_field in body and body[s_field] != cur_sha:
                    reasons.append(f"Modified {label} file: {body[p_field]}")

        # 3. Check producer version pin
        if expected_producers and rec["producer"]["name"] in expected_producers:
            want_ver = expected_producers[rec["producer"]["name"]]
            if rec["producer"]["version"] != want_ver:
                reasons.append(f"Producer version changed: {rec['producer']['version']} != {want_ver}")

        # 4. Check config / model / projection / assumptions digests
        cfg_map = (expected_configs or {}).get(rec["id"], {})
        for pin_field in ("config_digest", "model_digest", "projection_digest", "assumptions_digest"):
            if pin_field in cfg_map and body.get(pin_field) != cfg_map[pin_field]:
                reasons.append(f"Changed {pin_field}")

        # 5. Check direct upstream DAG link targets and digest pins
        for lnk in rec["links"]:
            if lnk["edge"] not in DAG_EDGE_TYPES:
                continue
            tid, trev = lnk["target_id"], lnk["target_revision"]
            if trev is not None:
                tgt = by_key.get((tid, trev))
            else:
                cands = by_id.get(tid, [])
                tgt = max(cands, key=lambda c: c["revision"]) if cands else None
            if tgt is None:
                reasons.append(f"Missing upstream target: {tid}")
            else:
                tkey = (tgt["id"], tgt["revision"])
                if lnk["target_digest"] is not None and digests[tkey] != lnk["target_digest"]:
                    reasons.append(f"Upstream digest mismatch on {tid}@{tgt['revision']}")

    # Propagate staleness downstream across reverse DAG edges
    rev_index = build_reverse_index(norm_records)
    stale: dict[tuple[str, int], list[str]] = {k: list(v) for k, v in direct_reasons.items() if v}
    queue = list(stale.keys())
    while queue:
        cur = queue.pop(0)
        for dep in sorted(rev_index.get(cur, ())):
            msg = f"Upstream stale: {cur[0]}@{cur[1]}"
            if dep not in stale:
                stale[dep] = [msg]
                queue.append(dep)
            elif msg not in stale[dep]:
                stale[dep].append(msg)

    statuses = {}
    for key in sorted(by_key):
        label = f"{key[0]}@{key[1]}"
        is_stale = key in stale
        statuses[label] = {
            "id": key[0],
            "revision": key[1],
            "status": "stale" if is_stale else "fresh",
            "reasons": stale.get(key, []),
            "digest": digests[key],
        }
    return {
        "fresh_count": sum(1 for v in statuses.values() if v["status"] == "fresh"),
        "stale_count": sum(1 for v in statuses.values() if v["status"] == "stale"),
        "records": statuses,
    }
