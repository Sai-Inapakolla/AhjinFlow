"""
AhjinFlow S9-A Gate B — Stage D Isolated Runner & Evidence CLI (`instance_id >= 5`, HOLD — NO GO).

Executes Gate B isolated validation (Read-Only followed by Authorized Dry-Run) with ZERO live
Stage D recovery actions and outputs reproducible artifacts to `evidence/s9_stage_d_runner/`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from platform_core.fsm.stage_d_runner import run_stage_d_gate_b_validation


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_gate_b_evidence(instance_id: int = 5) -> Dict[str, Any]:
    out_dir = BASE_DIR / "evidence" / "s9_stage_d_runner"
    out_dir.mkdir(parents=True, exist_ok=True)
    rep_path = out_dir / "gate_b_runner_report.json"
    superseded_dir = out_dir / "superseded"
    superseded_entries: List[Dict[str, str]] = []

    report = run_stage_d_gate_b_validation(instance_id=instance_id)

    if rep_path.exists():
        prior_hash = _sha256_file(rep_path)
        superseded_dir.mkdir(parents=True, exist_ok=True)
        archived_path = superseded_dir / f"gate_b_runner_report_superseded_{prior_hash[:12]}.json"
        if not archived_path.exists():
            shutil.copy2(rep_path, archived_path)

    if superseded_dir.exists():
        for archived in sorted(superseded_dir.glob("*.json")):
            rel = f"superseded/{archived.name}"
            superseded_entries.append(
                {
                    "path": rel,
                    "sha256": _sha256_file(archived),
                    "status": "SUPERSEDED",
                }
            )

    if superseded_entries:
        report["superseded_reports"] = superseded_entries

    rep_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    manifest_lines = [f"{_sha256_file(rep_path)}  gate_b_runner_report.json"]
    for item in superseded_entries:
        manifest_lines.append(f"{item['sha256']}  {item['path']}")
    (out_dir / "SHA256SUMS.txt").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")
    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="AhjinFlow S9-A Stage D Gate B Runner (Read-Only + Dry-Run Only)")
    parser.add_argument("--instance-id", type=int, default=5, help="Isolated Stage D instance_id (require >= 5)")
    args = parser.parse_args(list(argv) if argv is not None else None)
    rep = generate_gate_b_evidence(instance_id=args.instance_id)
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
