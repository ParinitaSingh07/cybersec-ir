"""Regression tests for the ransomware scratch-directory safeguard.

The ransomware scenario creates real files only inside a scratch directory, so
the only destructive operation the script performs is removing a previous run's
files. That removal is allowed only when the caller passes an explicit
confirmation flag.
"""

from __future__ import annotations

import re
import shutil
import sys
import tempfile
from pathlib import Path

# Make the project root importable for the helper under test.
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.simulate_attack import _ensure_clean_scratchdir  # noqa: E402


def test_ensure_clean_scratchdir_creates_a_missing_directory() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp) / "missing"
        assert not workdir.exists()
        _ensure_clean_scratchdir(workdir, confirm_destroy=False)
        assert workdir.is_dir()


def test_ensure_clean_scratchdir_refuses_to_remove_existing_files() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp) / "existing"
        workdir.mkdir()
        sentinel = workdir / "sentinel.txt"
        sentinel.write_text("preserve me")
        assert sentinel.exists()

        try:
            _ensure_clean_scratchdir(workdir, confirm_destroy=False)
        except SystemExit as exc:
            message = exc.code if isinstance(exc.code, str) else ""
            assert "Refusing to remove existing scratch directory" in message
            assert str(workdir.resolve()) in message
        else:
            raise AssertionError("expected SystemExit when confirm_destroy is False")

        # The sentinel file was not removed.
        assert sentinel.exists()


def test_ensure_clean_scratchdir_removes_existing_files_when_confirmed() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp) / "existing"
        workdir.mkdir()
        sentinel = workdir / "sentinel.txt"
        sentinel.write_text("replace me")
        assert sentinel.exists()

        _ensure_clean_scratchdir(workdir, confirm_destroy=True)

        assert workdir.is_dir()
        assert not sentinel.exists()
