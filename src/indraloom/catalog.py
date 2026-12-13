"""Load capability packs and rank guides by lexical relevance."""

import json
import re
from importlib import resources
from pathlib import Path


_TEXT = ("id", "title", "summary")
_LISTS = ("inputs", "outputs", "steps", "checks", "tags")
_ID = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*")
_EXECUTION_KINDS = frozenset(
    {"deterministic", "generative", "analytical", "interactive", "hybrid", "human-approved"}
)
_GUIDANCE_LEVELS = ("native", "assisted", "guided")


def _nonblank_list(items: object, source: str, field: str) -> None:
    if (
        not isinstance(items, list)
        or not items
        or not all(isinstance(item, str) and item.strip() for item in items)
    ):
        raise ValueError(f"{source}: expected nonempty list of nonblank strings for {field}")


def _validate(entry: dict, source: str) -> None:
    if not isinstance(entry, dict):
        raise ValueError(f"{source}: expected an object")
    for field in _TEXT:
        value = entry.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{source}: expected nonblank string for {field}")
    if not _ID.fullmatch(entry["id"]):
        raise ValueError(f"{source}: invalid capability id {entry['id']!r}")
    for field in _LISTS:
        _nonblank_list(entry.get(field), source, field)
    if "domain" in entry:
        if not isinstance(entry["domain"], str) or not entry["domain"].strip():
            raise ValueError(f"{source}: expected nonblank string for domain")
    if "execution_kind" in entry:
        if entry["execution_kind"] not in _EXECUTION_KINDS:
            raise ValueError(f"{source}: invalid execution_kind {entry['execution_kind']!r}")
    if "applies_to" in entry:
        applies = entry["applies_to"]
        if not isinstance(applies, dict) or set(applies) - {"files", "tools"}:
            raise ValueError(f"{source}: applies_to may only contain files and tools")
        for sub in ("files", "tools"):
            if sub in applies:
                _nonblank_list(applies[sub], source, f"applies_to.{sub}")
    for opt_list in ("adapters", "pitfalls"):
        if opt_list in entry:
            _nonblank_list(entry[opt_list], source, opt_list)


def catalog(root: Path) -> list[dict]:
    """Load fresh entries in ID order. No guide may shadow another."""
    builtin = resources.files(__package__).joinpath("packs")
    local = root / ".indraloom" / "packs"
    entries = {}
    origins = {}
    for directory in (builtin, local):
        if directory == local and not local.exists():
            continue
        for path in sorted(directory.iterdir(), key=lambda p: p.name):
            if not path.name.endswith(".json") or not path.is_file():
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except ValueError as exc:
                raise ValueError(f"{path}: {exc}") from exc
            if not isinstance(data, list):
                raise ValueError(f"{path}: expected a JSON array")
            for i, entry in enumerate(data):
                source = f"{path}[{i}]"
                _validate(entry, source)
                key = entry["id"]
                if key in entries:
                    raise ValueError(f"{source}: duplicate id {key!r}, first defined at {origins[key]}")
                entries[key] = entry
                origins[key] = source
    return [entries[key] for key in sorted(entries)]


def render_guidance(entry: dict, level: str = "assisted") -> dict:
    """Project a capability guide to native, assisted, or guided verbosity."""
    if level not in _GUIDANCE_LEVELS:
        raise ValueError(f"Expected guidance level in {_GUIDANCE_LEVELS}")
    if level == "native":
        out = {
            "id": entry["id"],
            "title": entry["title"],
            "level": "native",
            "objective": entry["summary"],
            "outputs": entry["outputs"],
        }
        if "execution_kind" in entry:
            out["execution_kind"] = entry["execution_kind"]
        if "adapters" in entry:
            out["adapters"] = entry["adapters"]
        return out
    if level == "assisted":
        out = {
            "id": entry["id"],
            "title": entry["title"],
            "level": "assisted",
            "objective": entry["summary"],
            "inputs": entry["inputs"],
            "outputs": entry["outputs"],
            "steps": entry["steps"],
            "checks": entry["checks"],
        }
        if "pitfalls" in entry:
            out["pitfalls"] = entry["pitfalls"]
        if "adapters" in entry:
            out["adapters"] = entry["adapters"]
        return out
    return {**entry, "level": "guided"}


def _words(text: str) -> set[str]:
    return set(re.findall(r"[^\W_]+", text.casefold()))


def search(root: Path, query: str, limit: int = 5) -> list[dict]:
    """Prefer exact IDs, then weighted word matches, then ascending ID."""
    if limit <= 0:
        return []
    phrase = query.strip().casefold()
    terms = _words(phrase) - set("a an and for how i in is of on or the to with".split())
    ranked = []
    for entry in catalog(root):
        exact = phrase == entry["id"]
        primary = " ".join([entry["id"], entry["title"], *entry["tags"]])
        score = 5 * len(terms & _words(primary)) + len(terms & _words(entry["summary"]))
        if exact or score or not phrase:
            ranked.append((not exact, -score, entry["id"], entry))
    ranked.sort()
    return [entry for *_, entry in ranked[:limit]]
