"""Worktree-local discovery registry. Only explicit runs may add obligations."""

from __future__ import annotations

from pathlib import Path

from .assurance.records import loads_strict, normalize_rel_path
from .config import identifier
from .storage import atomic_write_json, locked_dir, worktree_storage_root

_SCHEMA = "indraloom.capability_registry/v1"


def _path(root: Path) -> Path:
    return worktree_storage_root(root) / "capabilities" / "registry.json"


def _read(path: Path) -> dict:
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError("Refusing symlink capability registry")
    if not path.exists():
        return {}
    record = loads_strict(path.read_bytes())
    if (
        not isinstance(record, dict)
        or record.get("schema") != _SCHEMA
        or not isinstance(record.get("entries"), dict)
    ):
        raise ValueError("Invalid capability registry")
    return record["entries"]


def _write(path: Path, entries: dict) -> None:
    import json

    record = {"schema": _SCHEMA, "entries": entries}
    if len(json.dumps(record, indent=2)) + 1 > 2_097_152:
        raise ValueError("Capability registry exceeds 2 MiB")
    atomic_write_json(path, record)


def list_capabilities(root: Path) -> dict:
    return {"capabilities": list(_read(_path(root)).values())}


def register(root: Path, manifest: str) -> dict:
    from .discovery import describe

    manifest = normalize_rel_path(manifest)
    info = describe(root, manifest)
    cid = info["id"]
    path = _path(root)
    with locked_dir(path.parent):
        entries = _read(path)
        old = entries.get(cid, {})
        if old and old["manifest"] != manifest:
            raise ValueError(f"{cid}: manifest path already bound")
        entry = {**old, "id": cid, "manifest": manifest, "digest": info["digest"]}
        entries[cid] = entry
        _write(path, entries)
    return entry


def _describe(root: Path, entry: dict) -> dict:
    from .discovery import describe

    info = describe(root, entry["manifest"])
    if info["id"] != entry["id"] or info["digest"] != entry["digest"]:
        raise ValueError(f"{entry['id']}: analyzer changed; register again")
    return info


def _entry(root: Path, cid: str) -> dict:
    entry = _read(_path(root)).get(identifier(cid))
    if not entry:
        raise ValueError(f"Unknown capability: {cid}")
    return entry


def validate(root: Path, capability_id: str) -> dict:
    return _describe(root, _entry(root, capability_id))


def run_capability(root: Path, capability_id: str) -> dict:
    from .config import _load_policy
    from .discovery import discover

    entry = _entry(root, capability_id)
    info = _describe(root, entry)
    _enforced(_load_policy(root))
    result = discover(root, entry["manifest"], entry["digest"], expected_input_digest=info["input_digest"])
    path = _path(root)
    with locked_dir(path.parent):
        entries = _read(path)
        if entries.get(capability_id) != entry or _describe(root, entry) != info:
            raise ValueError("Capability or inputs changed during discovery; retry")
        proposals = {p["id"]: p for p in entry.get("proposals", [])}
        for proposal in result["proposals"]:
            oid = proposal["id"]
            if proposals.setdefault(oid, proposal) != proposal:
                raise ValueError(f"{oid}: cannot replace a discovered obligation")
        entry.update(
            run_digest=info["digest"], input_digest=info["input_digest"], proposals=list(proposals.values())
        )
        entries[capability_id] = entry
        merge_discovery(root, _load_policy(root), entries)
        _write(path, entries)
    return entry


def _enforced(config: dict) -> dict:
    assurance = config.get("assurance", {})
    if assurance.get("mode") != "enforce":
        raise ValueError("Discovered obligations require assurance v2 enforce mode")
    return assurance


def apply_registered_discovery(root: Path, config: dict) -> None:
    merge_discovery(root, config, _read(_path(root)))


def merge_discovery(root: Path, config: dict, entries: dict) -> None:
    """Overlay obligations without writing the project manifest or executing analyzers."""
    from .assurance.evidence_types import canonical_obligation_id
    from .assurance.obligations import get_obligation_contract
    from .core import digest

    active = [entry for entry in entries.values() if entry.get("proposals")]
    if not active:
        return
    assurance = _enforced(config)
    obligations = assurance["obligations"]
    used = {canonical_obligation_id(o["id"]) for o in obligations}
    provenance = {}
    for entry in active:
        info = _describe(root, entry)
        stale = entry["run_digest"] != info["digest"] or entry["input_digest"] != info["input_digest"]
        for proposal in entry["proposals"]:
            oid, inv, check = (identifier(proposal[k]) for k in ("id", "invariant_id", "check"))
            if oid in used or get_obligation_contract(oid) or inv in assurance["invariants"]:
                raise ValueError(f"{oid}: conflicting obligation or invariant {inv}")
            used.add(oid)
            assurance["invariants"].append(inv)
            binding = config["checks"].get(check, {})
            declaration = binding.get("declaration", {})
            issue = None
            if stale:
                issue = f"stale_discovery: run capability {entry['id']}"
            elif binding.get("kind") != "custom" or declaration.get("claim") != proposal["claim"]:
                issue = f"unbound_discovery: configure custom check {check} with matching claim"
            obligations.append(
                {
                    "id": oid,
                    "invariant_id": inv,
                    "checks": [check],
                    "scope": "full",
                    "critical": True,
                    "method": binding.get("method", "custom:unbound") if not issue else "custom:unbound",
                    "source_refs": [{"path": entry["manifest"]}],
                }
            )
            provenance[oid] = {
                **proposal,
                "capability": entry["id"],
                "manifest": entry["manifest"],
                "digest": entry["run_digest"],
                "input_digest": entry["input_digest"],
                "script_sha256": info["script_sha256"],
                "issue": issue,
            }
    assurance["discovery"] = provenance
    assurance["manifest_digest"] = digest({"base": assurance["manifest_digest"], "discovery": provenance})
