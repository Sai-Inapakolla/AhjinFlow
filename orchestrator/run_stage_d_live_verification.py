"""
AhjinFlow S9-A Phase 6 — Stage D Bounded Live Verification Entry Point (`HOLD — NO GO` by default).

Default mode (`--plan-only` / omitted `--authorize-live`) builds and validates the bounded
D1–D3 execution plan with ZERO live fault injections and ZERO live recovery actions.
Live execution refuses to run unless `--authorize-live`, `--operator-id`, exact
`--authorization-phrase AUTHORIZE_STAGE_D_BOUNDED_LIVE_INSTANCE_<id>`, AND
`AHJIN_STAGE_D_LIVE_AUTHORIZED=1` are explicitly provided.
Combining `--plan-only` and `--authorize-live` is rejected fail-closed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from platform_core.fsm.stage_d_live_runner import (
    ALLOWED_LIVE_SCENARIOS,
    DEFAULT_LIVE_TOTAL_TIMEOUT_SEC,
    DEFAULT_LIVE_WALL_DEADLINE_SEC,
    DEFAULT_SLOW_PATH_APPROVAL_TIMEOUT_SEC,
    IMMUTABLE_MAX_RESTARTS,
    IMMUTABLE_MAX_THROTTLES,
    StageDLiveRunnerConfig,
    StageDPreflightError,
    build_stage_d_live_execution_plan,
    run_stage_d_live_verification,
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="AhjinFlow S9-A Stage D Bounded Live Verification CLI (HOLD — NO GO by default)"
    )
    parser.add_argument("--instance-id", type=int, default=5, help="Isolated Stage D instance_id (require >= 5)")
    parser.add_argument(
        "--scenarios",
        default=",".join(ALLOWED_LIVE_SCENARIOS),
        help="Comma-separated bounded scenarios from D1,D1_REACTIVE,D2,D3",
    )
    parser.add_argument("--total-timeout-sec", type=float, default=DEFAULT_LIVE_TOTAL_TIMEOUT_SEC)
    parser.add_argument("--wall-deadline-sec", type=float, default=DEFAULT_LIVE_WALL_DEADLINE_SEC)
    parser.add_argument("--max-restarts", type=int, default=IMMUTABLE_MAX_RESTARTS)
    parser.add_argument("--max-throttles", type=int, default=IMMUTABLE_MAX_THROTTLES)
    parser.add_argument("--kill-switch-file", default=None, help="Explicit external emergency kill-switch sentinel path")
    parser.add_argument("--operator-pubkey-hex", default=None, help="Ed25519 human approver public key hex (required for D1_REACTIVE live)")
    parser.add_argument("--approval-request-file", default=None, help="Explicit slow-path approval request file path")
    parser.add_argument("--approval-response-file", default=None, help="Explicit slow-path approval response file path")
    parser.add_argument("--approval-timeout-sec", type=float, default=DEFAULT_SLOW_PATH_APPROVAL_TIMEOUT_SEC)
    parser.add_argument("--output-dir", default=None, help="Evidence output directory (default: evidence/s9_stage_d_live)")
    parser.add_argument("--plan-only", action="store_true", help="Emit validated bounded execution plan only (0 live actions)")
    parser.add_argument("--authorize-live", action="store_true", help="Explicitly authorize bounded live execution")
    parser.add_argument("--operator-id", default="", help="Human authorizer ID (required for live execution)")
    parser.add_argument(
        "--authorization-phrase",
        default="",
        help="Must match AUTHORIZE_STAGE_D_BOUNDED_LIVE_INSTANCE_<instance_id>",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.plan_only and args.authorize_live:
        raise StageDPreflightError(
            "Conflicting flags rejected fail-closed: --plan-only and --authorize-live cannot both be set"
        )

    scenarios = tuple(s.strip() for s in args.scenarios.split(",") if s.strip())
    config = StageDLiveRunnerConfig(
        instance_id=args.instance_id,
        scenarios=scenarios,
        total_timeout_sec=args.total_timeout_sec,
        wall_deadline_sec=args.wall_deadline_sec,
        max_restarts=args.max_restarts,
        max_throttles=args.max_throttles,
        authorize_live=bool(args.authorize_live),
        operator_id=args.operator_id,
        authorization_phrase=args.authorization_phrase,
        kill_switch_file=args.kill_switch_file,
        approval_request_file=args.approval_request_file,
        approval_response_file=args.approval_response_file,
        approval_timeout_sec=args.approval_timeout_sec,
        operator_pubkey_hex=args.operator_pubkey_hex,
    )

    if args.plan_only:
        plan = build_stage_d_live_execution_plan(config)
        print(json.dumps(plan, indent=2))
        return 0

    out_dir = Path(args.output_dir) if args.output_dir else (BASE_DIR / "evidence" / "s9_stage_d_live")
    try:
        report = run_stage_d_live_verification(config)
    except StageDPreflightError as exc:
        failed_rep = getattr(exc, "failed_report", None)
        if failed_rep is not None:
            out_dir.mkdir(parents=True, exist_ok=True)
            fail_path = out_dir / "failed_live_verification_report.json"
            fail_path.write_text(json.dumps(failed_rep, indent=2) + "\n", encoding="utf-8")
            (out_dir / "FAILED_SHA256SUMS.txt").write_text(
                f"{_sha256_file(fail_path)}  failed_live_verification_report.json\n", encoding="utf-8"
            )
        raise

    out_dir.mkdir(parents=True, exist_ok=True)
    rep_path = out_dir / "live_verification_report.json"
    rep_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out_dir / "SHA256SUMS.txt").write_text(f"{_sha256_file(rep_path)}  live_verification_report.json\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
