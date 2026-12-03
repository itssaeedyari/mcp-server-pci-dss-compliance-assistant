# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""audit_directory: routing, ignore rules, aggregation, masking, and path/symlink guardrails. Most tests read the
full report (detail=true); the default, lean result has its own tests at the end."""

import json
import os
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from pci_dss_mcp import server
from pci_dss_mcp.security import UNTRUSTED_TAG, luhn_valid

P = "PCI-DSS-4.0.1:"  # the canonical prefix of every requirement ID in a result
REAL_PAN = next("453201511283036" + d for d in "0123456789" if luhn_valid("453201511283036" + d))
OUTSIDE_SECRET = "OutsideRootSecret-123456"

FILES = {
    "app/payments.py": f'card = "{REAL_PAN}"\ncur.execute(f"SELECT * FROM t WHERE id = {{uid}}")\n',
    ".env.production": 'DB_PASSWORD="Pr0d-Db-P@ss!"\n',
    "Dockerfile": "FROM python:3.12-slim\nEXPOSE 22\nCMD python app.py\n",
    "deploy/docker-compose.yml": "services:\n  api:\n    image: api\n    privileged: true\n    user: '1000'\n",
    "deploy/k8s.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: pay}\nspec:\n  containers:\n"
                       "    - name: app\n      image: pay\n      securityContext: {privileged: true, runAsNonRoot: true}\n",
    "deploy/nginx.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n}\n",
    "infra/main.tf": 'resource "aws_security_group" "db" {\n  ingress {\n    from_port = 5432\n    to_port = 5432\n'
                     '    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n',
    "web/checkout.html": '<script src="https://cdn.example.com/pay.js"></script>\n',
    "web/Cart.tsx": "export const Cart = () => <div>cart</div>;\n",
    "README.md": f"card {REAL_PAN}\n",                     # unsupported type: not scanned
    "node_modules/lib/index.js": f'k = "{REAL_PAN}"\n',     # ignored directory
    ".git/config": 'password = "GitConfigPass123"\n',         # ignored directory
    "data/raw/notes.json": '{"password": "RawDataPass123"}\n',  # ignored path (copyrighted sources)
}


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    for rel, text in FILES.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    (root / "app/blob.py").write_bytes(b"x = 1\x00\x01\x02")                  # binary
    (root / "app/huge.py").write_text("x = 1\n" * 100_000)                  # > 500 KB
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secrets.py").write_text(f'password = "{OUTSIDE_SECRET}"\ncard = "{REAL_PAN}"\n')
    (root / "app/linked.py").symlink_to(outside / "secrets.py")              # file symlink escaping the root
    (root / "linked_dir").symlink_to(outside, target_is_directory=True)     # directory symlink escaping the root
    return root


def audit(path, **options) -> dict:
    return json.loads(server.audit_directory(str(path), detail=True, **options))


def requirement_ids(report: dict) -> set[str]:
    assert all(g["pci_requirement_id"].startswith(P) for g in report["gap_analysis"])
    return {g["pci_requirement_id"].removeprefix(P) for g in report["gap_analysis"]}


def all_files(report: dict) -> set[str]:
    return {o["file"] for g in report["gap_analysis"] for o in g["occurrences"]}


def test_routes_files_to_the_right_scanners(repo):
    report = audit(repo)
    assert {"3.5.1", "6.2.4", "8.6.2", "2.2.4", "2.2.1", "4.2.1", "1.3.1", "6.4.3"} <= requirement_ids(report)
    wrapped = {f"<{UNTRUSTED_TAG}>{p}</{UNTRUSTED_TAG}>" for p in
               ("app/payments.py", ".env.production", "Dockerfile", "deploy/docker-compose.yml", "deploy/k8s.yaml",
                "deploy/nginx.conf", "infra/main.tf", "web/checkout.html")}
    assert wrapped <= all_files(report)
    assert report["files"]["scanned"] == 9 and not report["errors"]


def test_groups_are_actionable_and_ordered(repo):
    report = audit(repo)
    groups = report["gap_analysis"]
    assert all({"severity", "pci_requirement_id", "issue_description", "remediation_step", "occurrences"} <= g.keys()
               for g in groups)
    severities = [g["severity"] for g in groups]
    assert severities == sorted(severities, key=["critical", "high", "medium", "low"].index)
    sqli = next(g for g in groups if g["pci_requirement_id"] == P + "6.2.4")
    assert sqli["occurrences"][0]["line"] == 2
    assert sum(report["summary"]["by_requirement"].values()) == report["summary"]["total"]
    assert set(report["summary"]["by_requirement"]) == {g["pci_requirement_id"] for g in groups}


def test_ignore_rules_and_skips(repo):
    report = audit(repo)
    out = json.dumps(report)
    for hidden in ("node_modules", ".git/config", "data/raw", "README.md", "GitConfigPass123", "RawDataPass123"):
        assert hidden not in out
    skipped = report["files"]["skipped"]
    assert skipped["binary"] == 1 and skipped["too_large"] == 1 and skipped["symlink_outside_root"] == 1
    # The web component has no CSP of its own, so no "missing CSP" noise is reported for it.
    assert "Cart.tsx" not in out


def test_symlinks_never_escape_the_root(repo):
    report = audit(repo)
    assert OUTSIDE_SECRET not in json.dumps(report)
    assert not any("linked" in f for f in all_files(report))


def test_output_is_masked(repo):
    out = server.audit_directory(str(repo), detail=True)
    assert REAL_PAN not in out and "Pr0d-Db-P@ss!" not in out
    assert f"{REAL_PAN[:6]}******{REAL_PAN[-4:]}" in out


def test_max_files_cap(repo):
    report = audit(repo, max_files=2)
    assert report["files"]["scanned"] == 2 and report["files"]["truncated"] is True
    with pytest.raises(ToolError, match="max_files"):
        server.audit_directory(str(repo), max_files=0)


@pytest.mark.parametrize("path", ["/", "/etc", "/usr", "/var", "~", "/proc/self"])
def test_refuses_system_and_home_roots(path):
    with pytest.raises(ToolError, match="Refusing to scan|does not exist"):
        server.audit_directory(path)


def test_rejects_missing_paths_files_and_symlinked_roots(repo, tmp_path):
    with pytest.raises(ToolError, match="does not exist"):
        server.audit_directory(str(tmp_path / "missing"))
    with pytest.raises(ToolError, match="not a directory"):
        server.audit_directory(str(repo / "Dockerfile"))
    link = tmp_path / "etc_link"
    link.symlink_to("/etc", target_is_directory=True)
    with pytest.raises(ToolError, match="Refusing to scan"):  # resolved before the root check
        server.audit_directory(str(link))
    # ".." segments are resolved, so this is simply the repo itself.
    assert audit(repo / "app" / "..")["files"]["scanned"] == 9


def test_server_never_writes_during_a_scan(repo):
    before = {p: p.stat().st_mtime_ns for p in repo.rglob("*") if not p.is_symlink()}
    server.audit_directory(str(repo))
    assert {p: p.stat().st_mtime_ns for p in repo.rglob("*") if not p.is_symlink()} == before
    assert sorted(os.listdir(repo)) == sorted({Path(r).parts[0] for r in FILES} | {"linked_dir"})


def test_groups_carry_asvs_ids_for_the_companion_server(repo):
    report = audit(repo)
    sqli = next(g for g in report["gap_analysis"]
                if g["pci_requirement_id"] == P + "6.2.4" and "SQL" in g["issue_description"])
    assert sqli["asvs_requirement_ids"] == ["ASVS-5.0.0:V1.2.4"]
    assert report["summary"]["by_asvs_requirement"]["ASVS-5.0.0:V1.2.4"] >= 1


def test_default_result_is_lean_and_grouped_by_requirement(repo):
    out = server.audit_directory(str(repo))
    lean = json.loads(out)
    assert out == json.dumps(lean, separators=(",", ":"), ensure_ascii=False)  # no whitespace
    assert lean.keys() == {"files", "findings"} and lean["files"] == 9
    ids = [f["id"] for f in lean["findings"]]
    assert len(ids) == len(set(ids)) and set(ids) == set(audit(repo)["summary"]["by_requirement"])
    assert all(f.keys() <= {"id", "asvs", "count", "at"} and 1 <= len(f["at"]) <= f["count"] for f in lean["findings"])
    attacks = next(f for f in lean["findings"] if f["id"] == P + "6.2.4")  # every rule mapped to 6.2.4, merged
    assert "ASVS-5.0.0:V1.2.4" in attacks["asvs"] and len(attacks["asvs"]) == len(set(attacks["asvs"]))
    assert {"file": f"<{UNTRUSTED_TAG}>app/payments.py</{UNTRUSTED_TAG}>", "line": 2} in attacks["at"]
    assert "asvs" not in next(f for f in lean["findings"] if f["id"] == P + "1.3.1")  # no ASVS counterpart
    # nothing is quoted from the files: no evidence, so nothing to mask
    assert "evidence" not in out and REAL_PAN[:6] not in out and "Pr0d" not in out


def test_lean_result_says_when_the_file_limit_cut_the_scan(repo):
    assert json.loads(server.audit_directory(str(repo), max_files=2))["truncated"] is True
    assert sum(f["count"] for f in json.loads(server.audit_directory(str(repo)))["findings"]) == \
        audit(repo)["summary"]["total"]
