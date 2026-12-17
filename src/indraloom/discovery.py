"""Load capability manifests and run explicitly invoked, trusted analyzers.

An isolated workspace and a minimal child environment limit accidental effects.
They are not an OS sandbox: an analyzer runs with the user's permissions and
can still access the host filesystem, network and tools on the host's PATH.
Only the manifest, entry script and declared inputs are hashed, not imports,
other files in the snapshot or interpreter installations.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
from tempfile import TemporaryDirectory

from .config import identifier
from .contracts import canon_digest
from .process import LOG_LIMIT, execute
from .storage import copy_clean_inputs_to_snapshot, isolated_subprocess_env

MANIFEST_SCHEMA = "indraloom.capability/v1"
REQUEST_SCHEMA = "indraloom.discovery_request/v1"
RESPONSE_SCHEMA = "indraloom.discovery/v1"
_TIMEOUT_SECONDS = 30


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return result


def _load_object(raw, schema: str, fields: set[str]) -> dict:
    try:
        value = json.loads(raw, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"{schema}: invalid JSON: {exc}") from exc
    if not isinstance(value, dict) or set(value) != fields or value.get("schema") != schema:
        raise ValueError(f"Expected {schema} JSON with exactly these fields: {', '.join(sorted(fields))}")
    return value


def _text(value, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValueError(f"{field}: expected a nonblank string without NUL")
    try:
        value.encode("utf-8")
    except UnicodeError as exc:
        raise ValueError(f"{field}: expected valid UTF-8 text") from exc
    return value


def _relative(value, field: str) -> Path:
    text = _text(value, field)
    if any(part in {"", ".", ".."} for part in text.split("/")) or any(c in text for c in "\\:"):
        raise ValueError(f"{field}: expected a canonical project-relative path, got {text!r}")
    return Path(text)


def _file(root: Path, rel: Path, field: str) -> Path:
    here = root
    for part in rel.parts:
        here /= part
        if here.is_symlink():
            raise ValueError(f"{field}: symlinks are not allowed: {rel.as_posix()!r}")
    if not here.is_file():
        raise ValueError(f"{field}: expected an existing regular file: {rel.as_posix()!r}")
    return here


def _sha256(path: Path) -> str:
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def _interpreter(command: str) -> bool:
    return command in {"bash", "node", "sh"} or bool(re.fullmatch(r"python(?:3(?:\.[0-9]+)?)?", command))


def describe(root: Path, manifest: str) -> dict:
    """Validate a manifest without launching tools and return its pins and normalized fields."""
    root = root.resolve()
    manifest_rel = _relative(manifest, "manifest")
    manifest_file = _file(root, manifest_rel, "manifest")
    with manifest_file.open("rb") as fh:
        raw = fh.read(LOG_LIMIT + 1)
    if len(raw) > LOG_LIMIT:
        raise ValueError("Capability manifest is too large")
    value = _load_object(raw.decode("utf-8"), MANIFEST_SCHEMA, {"schema", "id", "argv", "inputs"})
    identifier(value["id"])

    argv = value["argv"]
    if not isinstance(argv, list) or not argv:
        raise ValueError("argv: expected a nonempty list of strings")
    argv = [_text(arg, "argv") for arg in argv]
    via_interpreter = _interpreter(argv[0])
    script_index = 1 if via_interpreter else 0
    if len(argv) <= script_index or argv[script_index].startswith("-"):
        raise ValueError("argv: expected a manifest-relative analyzer script, not interpreter flags")
    script_rel = _relative(argv[script_index].removeprefix("./"), "argv script")
    argv[script_index] = script_rel.as_posix()
    script_rel = manifest_rel.parent / script_rel
    script = _file(root, script_rel, "argv script")
    if not via_interpreter and not os.access(script, os.X_OK):
        raise ValueError("argv: the analyzer must be executable when no interpreter is specified")

    if not isinstance(value["inputs"], list) or not value["inputs"]:
        raise ValueError("inputs: expected a nonempty list of project-relative files")
    input_hashes = {}
    for item in value["inputs"]:
        rel = _relative(item, "inputs")
        name = rel.as_posix()
        if name in input_hashes:
            raise ValueError(f"inputs: duplicate path: {name!r}")
        input_hashes[name] = _sha256(_file(root, rel, "inputs"))

    script_hash = _sha256(script)
    return {
        "schema": MANIFEST_SCHEMA,
        "id": value["id"],
        "argv": argv,
        "inputs": list(input_hashes),
        "script": script_rel.as_posix(),
        "script_sha256": script_hash,
        "digest": canon_digest(
            "indraloom.capability_pin/v1",
            {
                "manifest": manifest,
                "manifest_sha256": hashlib.sha256(raw).hexdigest(),
                "script_sha256": script_hash,
            },
        ),
        "input_digest": canon_digest("indraloom.discovery_inputs/v1", input_hashes),
    }


def _response(raw: str) -> dict:
    value = _load_object(raw, RESPONSE_SCHEMA, {"schema", "proposals"})
    if not isinstance(value["proposals"], list):
        raise ValueError("proposals: expected a list")
    seen = set()
    for proposal in value["proposals"]:
        if not isinstance(proposal, dict) or set(proposal) != {"id", "invariant_id", "claim", "check"}:
            raise ValueError(
                "Each proposal must contain exactly id, invariant_id, claim, and check; not verdicts"
            )
        name = identifier(proposal["id"])
        identifier(proposal["invariant_id"])
        identifier(proposal["check"])
        _text(proposal["claim"], "proposal claim")
        if name in seen:
            raise ValueError(f"Duplicate discovery proposal ID: {name!r}")
        seen.add(name)
    return value


def discover(
    root: Path, manifest: str, expected_digest: str, *, expected_input_digest: str | None = None
) -> dict:
    """Invoke the pinned analyzer in a disposable project snapshot and validate its proposals."""
    with TemporaryDirectory(prefix="indraloom-discovery-") as tmp:
        base = Path(tmp).resolve()
        snapshot = base / "workspace"
        snapshot.mkdir()
        copy_clean_inputs_to_snapshot(root, snapshot)
        capability = describe(snapshot, manifest)
        if capability["digest"] != expected_digest:
            raise ValueError(
                "Capability manifest or analyzer changed; register the capability before running"
            )
        if expected_input_digest is not None and capability["input_digest"] != expected_input_digest:
            raise ValueError("Capability inputs changed while taking the discovery snapshot; retry the run")

        env = isolated_subprocess_env(base / "env")
        env.pop("ELAN_HOME", None)
        env.pop("INDRALOOM_TLC_JAR", None)
        env["PATH"] = os.environ.get("PATH", os.defpath)
        if os.name == "nt" and "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        argv = capability["argv"]
        entry = str(snapshot / capability["script"])
        if _interpreter(argv[0]):
            interpreter = shutil.which(argv[0], path=env["PATH"])
            if not interpreter or not Path(interpreter).is_absolute():
                raise ValueError(f"Interpreter {argv[0]!r} was not found on an absolute PATH entry")
            command = [interpreter, entry, *argv[2:]]
        else:
            command = [entry, *argv[1:]]
        request = {"schema": REQUEST_SCHEMA, "id": capability["id"], "inputs": capability["inputs"]}
        result = execute(
            command,
            snapshot,
            base,
            timeout=_TIMEOUT_SECONDS,
            env=env,
            exact_env=True,
            stdin=json.dumps(request),
        )
        if result["timed_out"]:
            raise ValueError("Capability analyzer timed out")
        if result["truncated"]:
            raise ValueError("Capability analyzer output exceeded the process output limit")
        if result["error"] or result["code"] != 0:
            raise ValueError("Capability analyzer failed to execute or returned a nonzero exit code")
        stdout = result["stdout"]
        if hashlib.sha256(stdout.encode("utf-8")).hexdigest() != result["log_digests"]["stdout_sha256"]:
            raise ValueError("Capability analyzer output must be valid UTF-8")
        return _response(stdout)
