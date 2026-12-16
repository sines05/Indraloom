"""Run ten local CLI verifications. See docs/stack-smoke.md for prerequisites."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


TYPESCRIPT = """import { readFileSync } from 'node:fs';
const request = JSON.parse(readFileSync(0, 'utf8'));
if (request.version !== 1) throw new Error('Unexpected plugin version');
const actual: number = 40 + OFFSET;
console.log(JSON.stringify({
    id: request.check.id, status: actual === 42 ? 'pass' : 'fail',
    count: 1, summary: `Computed ${actual}`, details: {actual}
}));
"""


def verify(root: Path, env: dict, name: str, argv: list[str], actual: int) -> None:
    kind = "plugin" if name == "typescript" else "command"
    policy = f"""version = 1
[[checks]]
id = "{name}"
kind = "{kind}"
argv = {json.dumps(argv)}
"""
    if kind == "command":
        policy += 'require = "^42$"\n'
    (root / "indraloom.toml").write_text(policy, encoding="utf-8")
    run = subprocess.run(
        [sys.executable, "-m", "indraloom", "--json", "verify"],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
    )
    expected = "pass" if actual == 42 else "fail"
    report = json.loads(run.stdout)
    if run.returncode != int(expected == "fail") or report["decision"]["status"] != expected:
        raise RuntimeError(f"{root.name}: {run.returncode}: {run.stdout} {run.stderr}")
    (evidence,) = report["evidence"]
    if evidence["id"] != name or evidence["status"] != expected:
        raise RuntimeError(evidence)
    details = evidence["details"]
    if kind == "command":
        digest = hashlib.sha256(f"{actual}\n".encode()).hexdigest()
        if details["code"] != 0 or details["log_digests"]["stdout_sha256"] != digest:
            raise RuntimeError(evidence)
    elif details["actual"] != actual:
        raise RuntimeError(evidence)
    print(f"{name} ({kind}): {actual} -> {expected}, exit {run.returncode}", flush=True)


def main() -> None:
    rustc = "rustc"
    if shutil.which("rustup"):
        rustc = subprocess.check_output(["rustup", "which", "rustc"], text=True).strip()
    cases = {
        "java": (
            "Main.java",
            "class Main { public static void main(String[] a) { System.out.println(40 + OFFSET); } }",
            ["java", "Main.java"],
        ),
        "go": (
            "main.go",
            'package main\nimport "fmt"\nfunc main(){fmt.Println(40 + OFFSET)}',
            ["go", "run", "main.go"],
        ),
        "rust": ("main.rs", 'fn main() { println!("{}", 40 + OFFSET); }', ["./main"]),
        "python": ("main.py", "print(40 + OFFSET)", [sys.executable, "main.py"]),
        "typescript": ("main.mts", TYPESCRIPT, ["node", "--experimental-strip-types", "main.mts"]),
    }
    with TemporaryDirectory(prefix="indraloom-stacks-") as temp:
        env = {
            "HOME": temp,
            "TMPDIR": temp,
            "PATH": os.environ["PATH"],
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "GOTOOLCHAIN": "local",
        }
        for name, (filename, source, argv) in cases.items():
            for offset in (2, 1):
                root = Path(temp) / f"{name}-{offset}"
                root.mkdir()
                (root / filename).write_text(source.replace("OFFSET", str(offset)), encoding="utf-8")
                if name == "rust":
                    subprocess.run([rustc, filename, "-o", "main"], check=True, cwd=root, env=env)
                verify(root, env, name, argv, 40 + offset)


if __name__ == "__main__":
    main()
