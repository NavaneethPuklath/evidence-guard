"""Write and verify an evidence package: raw inputs, results, report and a SHA-256 manifest."""

import hashlib
import json
import shutil
from pathlib import Path

from . import __version__
from .sources import FILES

MANIFEST = "manifest.json"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_report(results, as_of):
    failed = [r for r in results if r.status == "FAIL"]
    lines = [
        "# Control evidence report",
        "",
        f"As of {as_of.date()}. {len(results)} controls tested, {len(failed)} failed, "
        f"{sum(len(r.exceptions) for r in results)} exceptions.",
        "",
        "| Control | Title | Severity | Frameworks | Tested | Exceptions | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(f"| {r.id} | {_cell(r.title)} | {r.severity} | {', '.join(r.frameworks)} | {r.tested} | {len(r.exceptions)} | {r.status} |")
    for r in failed:
        lines += ["", f"## {r.id} {r.title}", "", "| Subject | Reason | Evidence file |", "|---|---|---|"]
        lines += [f"| {_cell(e['subject'])} | {_cell(e['reason'])} | {e['source']} |" for e in r.exceptions]
    return "\n".join(lines) + "\n"


def write(source_dir, out_dir, results, as_of):
    """Create the package and return the manifest's own hash."""
    source_dir, out_dir = Path(source_dir), Path(out_dir)
    if out_dir.exists() and any(out_dir.iterdir()):
        raise FileExistsError(f"{out_dir} is not empty; evidence is never overwritten")
    raw = out_dir / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    for name in FILES:
        shutil.copyfile(source_dir / name, raw / name)
    (out_dir / "results.json").write_text(json.dumps([r.to_dict() for r in results], indent=2) + "\n", encoding="utf-8")
    (out_dir / "report.md").write_text(render_report(results, as_of), encoding="utf-8")
    files = {p.relative_to(out_dir).as_posix(): sha256(p) for p in sorted(out_dir.rglob("*")) if p.is_file()}
    manifest = {"tool": f"evidenceguard {__version__}", "as_of": as_of.isoformat(), "files": files}
    (out_dir / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return sha256(out_dir / MANIFEST)


def verify(out_dir, manifest_hash=None):
    """Return a list of problems; empty means the package is intact."""
    out_dir = Path(out_dir)
    problems = []
    if manifest_hash and sha256(out_dir / MANIFEST) != manifest_hash.lower():
        problems.append("manifest.json does not match the recorded hash")
    expected = json.loads((out_dir / MANIFEST).read_text(encoding="utf-8"))["files"]
    actual = {p.relative_to(out_dir).as_posix() for p in out_dir.rglob("*") if p.is_file()} - {MANIFEST}
    problems += [f"missing: {n}" for n in sorted(set(expected) - actual)]
    problems += [f"not in manifest: {n}" for n in sorted(actual - set(expected))]
    problems += [f"changed: {n}" for n in sorted(actual & set(expected)) if sha256(out_dir / n) != expected[n]]
    return problems
