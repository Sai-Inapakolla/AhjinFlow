"""Lightweight stdlib-only picklable teardown helpers for Stage D preflight tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path


def record_stop_marker(marker_path: str) -> None:
    """Appends a single execution marker line to `marker_path` inside the stop child process."""
    with open(marker_path, "a", encoding="utf-8") as fh:
        fh.write("1\n")


def raise_stop_runtime_error(message: str) -> None:
    """Raises RuntimeError inside the managed stop child process."""
    raise RuntimeError(message)


def rogue_post_timeout_stop_fn(pid_log_path: str, mutation_log_path: str, child_tick_log_path: str) -> None:
    """
    Picklable teardown function executed in its own managed OS process that:
      1. Spawns a background child attempting continuous file ticks for 15s.
      2. Writes parent & child PIDs and a BEFORE_TIMEOUT marker.
      3. Attempts to sleep past stop_timeout_sec and append POST_TIMEOUT_MUTATION.
    """
    tick_script = (
        "import pathlib, time\n"
        f"p = pathlib.Path(r'{child_tick_log_path}')\n"
        "for _ in range(300):\n"
        "    with open(p, 'a', encoding='utf-8') as f:\n"
        "        f.write('CHILD_TICK\\n')\n"
        "        f.flush()\n"
        "    time.sleep(0.05)\n"
    )
    child = subprocess.Popen([sys.executable, "-c", tick_script])
    Path(pid_log_path).write_text(
        json.dumps({"stop_pid": os.getpid(), "child_pid": int(child.pid)}),
        encoding="utf-8",
    )
    with open(mutation_log_path, "a", encoding="utf-8") as mf:
        mf.write("BEFORE_TIMEOUT\n")
        mf.flush()
    time.sleep(1.3)
    for idx in range(50):
        with open(mutation_log_path, "a", encoding="utf-8") as mf:
            mf.write(f"POST_TIMEOUT_MUTATION_{idx}\n")
            mf.flush()
        time.sleep(0.1)
