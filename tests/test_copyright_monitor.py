# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""scripts/check_copyright_clones.py exit codes and noise filtering, against a mocked GitHub code search."""

import importlib.util
import io
import json
import urllib.error
import urllib.parse
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_copyright_clones", ROOT / "scripts/check_copyright_clones.py")
monitor = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(monitor)


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setattr(monitor, "PAUSE", 0)


def hit(repo, text):
    return {"repository": {"full_name": repo}, "text_matches": [{"fragment": f"x = {text}\n"}]}


def fake_github(monkeypatch, attributed):
    """someone/clone holds every identifier, someone/coincidence one, someone/prose only the words split apart."""
    def urlopen(req, timeout):
        query = urllib.parse.parse_qs(urllib.parse.urlparse(req.full_url).query)["q"][0]
        if query.startswith("repo:"):
            assert query == 'repo:someone/clone "Saeed Yari"'  # attribution is checked for likely copies only
            items = [{"path": "NOTICE"}] if attributed else []
        else:
            fp = query.split('"')[1]
            assert query == f'"{fp}" extension:py'
            items = [hit("someone/clone", fp), hit("someone/prose", fp.replace("_", " ").replace("-", " ").lower()),
                     hit("itssaeedyari/mcp-server-pci-dss-compliance-assistant", fp)]
            if fp == monitor.FINGERPRINTS[0]:
                items.append(hit("someone/coincidence", fp))
        return io.BytesIO(json.dumps({"items": items}).encode())

    monkeypatch.setattr(monitor.urllib.request, "urlopen", urlopen)


def test_missing_token_exits_1(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN")
    assert monitor.main() == 1


def test_attributed_copy_exits_0(monkeypatch, capsys):
    fake_github(monkeypatch, attributed=True)
    assert monitor.main() == 0
    assert "https://github.com/someone/clone -> COMPLIANT" in capsys.readouterr().out


def test_unattributed_copy_exits_2_and_ignores_noise(monkeypatch, capsys):
    fake_github(monkeypatch, attributed=False)
    assert monitor.main() == 2
    out, err = capsys.readouterr()
    assert "https://github.com/someone/clone -> POTENTIAL VIOLATION" in out
    assert "Not flagged (one shared identifier only): someone/coincidence" in out
    assert "someone/prose" not in out and "itssaeedyari/" not in out
    assert "own repository" not in err


def test_failed_search_exits_1_not_clean(monkeypatch, capsys):
    # A token that cannot search must turn the monthly run red, not report "no copies found".
    def urlopen(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", None, None)

    monkeypatch.setattr(monitor.urllib.request, "urlopen", urlopen)
    assert monitor.main() == 1
    assert "rate limited" in capsys.readouterr().err
