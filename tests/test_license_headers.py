# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Every non-empty Python file starts with the SPDX copyright header (after an optional shebang)."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADER = ["# Copyright 2026 Saeed Yari", "# SPDX-License-Identifier: Apache-2.0"]


def test_python_files_have_spdx_header():
    missing = []
    for d in ("src", "scripts", "tests"):
        for path in sorted((ROOT / d).rglob("*.py")):
            lines = path.read_text().splitlines()
            if not lines:
                continue
            if lines[0].startswith("#!"):
                lines = lines[1:]
            if lines[:2] != HEADER:
                missing.append(str(path.relative_to(ROOT)))
    assert not missing, f"missing SPDX header: {missing}"
