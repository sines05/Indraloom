"""Strict, fail-closed verification check result cache.

A cached check result is reused ONLY when every provenance factor matches:
- subject digest (project/index inputs)
- policy digest (full config)
- check configuration (exact dict including seed, cases, bounds, argv, file, etc.)
- checker / adapter module source digest & indraloom version
- lockfile digest (dependency pin state)
- Python runtime for the snapshot-only anchor check; external runners are never reused
- scope & profile
- status is deterministic ('pass' or 'fail'; 'inconclusive' is never cached)

Any missing factor, changed verifier, release profile, or INDRALOOM_NO_CACHE=1
forces fresh execution.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
from pathlib import Path
import sys
from typing import Any

from . import __version__


def _sha256_json(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def adapter_fingerprint(adapter_fn: Any) -> str | None:
    # The anchor check is pure: its only non-stdlib import is the vendored parser.
    from .vendor.vstack import anchors

    try:
        paths = [Path(inspect.getfile(adapter_fn)), Path(anchors.__file__)]
        return _sha256_json([hashlib.sha256(path.read_bytes()).hexdigest() for path in paths])
    except (OSError, TypeError):
        return None


def compute_check_cache_key(
    *,
    subject: str,
    policy: str,
    scope: str,
    profile: str,
    check_cfg: dict[str, Any],
    lockfile_digest: str | None,
    adapter_fn: Any,
    extra_spec_digest: str | None = None,
    mapping_digest: str | None = None,
    model_digest: str | None = None,
    oracle_digest: str | None = None,
    fixtures_digest: str | None = None,
    seed: int | str | None = None,
    env_digest: str | None = None,
) -> str | None:
    """Compute a strict cache key, or return None if any required factor is missing/uncacheable."""
    if profile == "release":
        return None
    if not subject or not policy or not scope or not isinstance(check_cfg, dict):
        return None
    # A seed or lockfile alone cannot pin arbitrary executables, drivers,
    # installed packages, external state or browser/formal toolchains.
    if check_cfg.get("kind") != "vstack-anchors" or check_cfg.get("cache") is False:
        return None
    tc = (sys.implementation.name, sys.version)
    af = adapter_fingerprint(adapter_fn)
    if af is None:
        return None
    payload = {
        "schema": "indraloom.check_cache_key/v1",
        "version": __version__,
        "subject": subject,
        "policy": policy,
        "scope": scope,
        "profile": profile,
        "check_cfg": check_cfg,
        "lockfile_digest": lockfile_digest or "none",
        "toolchain": tc,
        "adapter": af,
        "spec_digest": extra_spec_digest or "",
        "mapping_digest": mapping_digest or "",
        "model_digest": model_digest or "",
        "oracle_digest": oracle_digest or "",
        "fixtures_digest": fixtures_digest or "",
        "seed": "" if seed is None else str(seed),
        "env_digest": env_digest or "",
    }
    return _sha256_json(payload)


def _cache_dir() -> Path:
    from .storage import external_roots

    d = external_roots()["cache"] / "check_results_v1"
    d.mkdir(parents=True, exist_ok=True)
    return d


def cache_enabled(*, use_cache: bool | None = None, profile: str = "project") -> bool:
    if profile == "release":
        return False
    if os.environ.get("INDRALOOM_NO_CACHE", "").strip() in ("1", "true", "yes"):
        return False
    if use_cache is not None:
        return bool(use_cache)
    return os.environ.get("INDRALOOM_USE_CACHE", "").strip() in ("1", "true", "yes")


def lookup_cached_result(cache_key: str, *, plan_digest: str) -> dict[str, Any] | None:
    """Return cached check evidence re-bound to `plan_digest` if intact, else None."""
    path = _cache_dir() / f"{cache_key}.json"
    if not path.is_file() or path.is_symlink():
        return None
    try:
        rec = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(rec, dict) or rec.get("cache_key") != cache_key:
        return None
    ev = rec.get("evidence")
    if not isinstance(ev, dict) or ev.get("status") not in ("pass", "fail"):
        return None
    if _sha256_json(ev) != rec.get("evidence_digest"):
        return None
    out = dict(ev)
    out["plan"] = plan_digest
    details = dict(out.get("details") or {})
    details["cache_hit"] = True
    details["cache_key"] = cache_key
    out["details"] = details
    return out


def store_cached_result(cache_key: str, evidence: dict[str, Any]) -> None:
    """Persist a deterministic pass/fail check evidence entry atomically."""
    if not isinstance(evidence, dict) or evidence.get("status") not in ("pass", "fail"):
        return
    ev_clean = dict(evidence)
    details = dict(ev_clean.get("details") or {})
    details.pop("cache_hit", None)
    details.pop("cache_key", None)
    ev_clean["details"] = details
    rec = {
        "schema": "indraloom.check_cache_entry/v1",
        "cache_key": cache_key,
        "evidence_digest": _sha256_json(ev_clean),
        "evidence": ev_clean,
    }
    import tempfile

    target = _cache_dir() / f"{cache_key}.json"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{cache_key[:12]}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
            tmp_path = Path(fh.name)
        tmp_path.replace(target)
    except OSError:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
