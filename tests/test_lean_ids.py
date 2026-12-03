# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""The 2.0 contract: canonical IDs in every result, IDs in a query answered without ranking, and lean, one-line search
and scan results. Runs against the full local dataset or the mock fixture."""

import asyncio
import inspect
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from pci_dss_mcp import data_loader, server
from pci_dss_mcp.scanners import lean
from pci_dss_mcp.search_engine import fingerprint

DS = data_loader.get_dataset()
FULL = len(DS.records) > 3
full_only = pytest.mark.skipif(not FULL, reason="needs the full local dataset")
P = "PCI-DSS-4.0.1:"
PCI_ID = re.compile(r"^PCI-DSS-4\.0\.1:(A\d+|\d+)(\.\d+)*(\.[a-z])?$")  # the last part: a testing procedure, 6.4.3.a
ASVS_ID = re.compile(r"^ASVS-5\.0\.0:V\d+(\.\d+)+$")
SHORT_ID = re.compile(r"^(?:(?:A\d+|\d+)(?:\.\d+)+(?:\.[a-z])?|V\d+(?:\.\d+)+)$")  # '6.4.3', '6.4.3.a', 'V1.2.4'
CODE = ('import hashlib\npassword = "S3cr3t-Pa55word!"\nh = hashlib.md5(data).hexdigest()\n'
        'cur.execute("SELECT * FROM users WHERE id = " + user_id)\n')
DOCKERFILE = "FROM node:20\nEXPOSE 22\nUSER root\n"
PAGE = '<script src="https://cdn.example.com/pay.js"></script>'


def compact(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def search(query: str, **options) -> list[dict]:
    return json.loads(server.search_pci_controls(query, **options))["matches"]


# ---------------------------------------------------------------- IDs in a query

@pytest.mark.parametrize("query", ["6.4.3", "PCI-DSS-4.0.1:6.4.3", "pci-dss-4.0.1:6.4.3", "Req. 6.4.3", "6.4.3.a",
                                   "does requirement 6.4.3 cover our checkout page?"])
def test_an_id_in_the_query_is_answered_without_ranking(query, monkeypatch):
    data_loader.Dataset.search.cache_clear()
    monkeypatch.setattr(DS.engine, "rank", None)  # ranking would fail: the ID alone decides
    assert [(m["id"], m["score"]) for m in search(query)] == [(P + "6.4.3", 1.0)]


def test_ids_are_answered_in_query_order_once_each():
    asked = "compare requirements 6.4.3, 3.4.1 and PCI-DSS-4.0.1:6.4.3 with control 4.2.1"
    assert [m["id"] for m in search(asked)] == [P + "6.4.3", P + "3.4.1", P + "4.2.1"]
    assert [m["id"] for m in search(asked, limit=2)] == [P + "6.4.3", P + "3.4.1"]
    assert [m["id"] for m in search(asked, requirement_number=3)] == [P + "3.4.1"]  # filters apply to IDs too


def test_every_control_is_answered_by_its_own_id_in_both_forms():
    for r in DS.records:
        for asked in (data_loader.short_id(r["id"]), r["id"].lower()):
            assert [m["id"] for m in search(asked)] == [r["id"]], asked


@full_only
def test_five_level_and_appendix_ids_are_kept_whole():
    assert [m["id"] for m in search("9.5.1.2.1")] == [P + "9.5.1.2.1"]  # not its parent, 9.5.1.2
    assert [m["id"] for m in search("is a1.1.1 for us?")] == [P + "A1.1.1"]  # not 1.1.1
    assert [m["id"] for m in search("pci-dss-4.0.1:a3.2.5.1")] == [P + "A3.2.5.1"]


@full_only
def test_a_section_id_ranks_the_controls_under_it():
    for query in ("6.4", "PCI-DSS-4.0.1:6.4", "Requirement 6.4"):
        assert {m["id"] for m in search(query)} == {P + "6.4.1", P + "6.4.2", P + "6.4.3"}


def test_other_numbers_in_a_query_are_not_read_as_ids():
    for text in ("PCI DSS v4.0.1 changes in 2025", "the top 10 risks", "ASVS-5.0.0:V6.2.1 or version 3.2.1",
                 "TLS 1.2 on port 443"):
        assert not [i for i in data_loader.ids_in_text(text) if i in DS.by_id], text


def test_a_bare_number_in_a_sentence_comes_first_and_the_ranking_follows(monkeypatch):
    # 3.2.1 and 1.1.1 are controls, but here they may be versions; alone, or marked, they are IDs
    for text in ("PCI DSS 3.2.1 MFA changes", "upgrade from 3.2.1 to 4.0.1", "OpenSSL 1.1.1", "what does 6.4.3 require?"):
        assert data_loader.ids_in_query(text) == [], text
    named, other, weak = DS.records[:3]
    monkeypatch.setattr(DS.engine, "rank", lambda q: ([(other, 0.9), (named, 0.8), (weak, 0.2)], "lexical"))
    data_loader.Dataset.search.cache_clear()
    query = f"SomeProduct {data_loader.short_id(named['id'])} hardening"
    assert [(m["id"], m["score"]) for m in search(query)] == [(named["id"], 1.0), (other["id"], 0.9)]
    data_loader.Dataset.search.cache_clear()
    for text in ("3.2.1", "Req 3.2.1", "is control 3.2.1 new?", "pci-dss-4.0.1:3.2.1 or OpenSSL 1.1.1"):
        assert data_loader.ids_in_query(text) == [P + "3.2.1"], text
    assert data_loader.ids_in_query("requirements 8.3.6, 8.3.9 and 8.6.3.a") == [P + "8.3.6", P + "8.3.9", P + "8.6.3"]
    assert data_loader.ids_in_query("8.3.6 and a1.1.1") == [P + "8.3.6", P + "A1.1.1"]


@pytest.mark.parametrize("call", [server.get_requirement_details, server.search_pci_controls,
                                  server.get_testing_and_evidence_guide, server.get_related_controls])
def test_an_id_of_another_pci_dss_version_is_refused(call):
    for text in ("PCI-DSS-3.2.1:8.3.6", "what does pci-dss-3.2.1:8.3.6 say?"):
        with pytest.raises(ToolError, match=r"names PCI DSS v3\.2\.1\. This server holds PCI DSS v4\.0\.1 only"):
            call(text)


# ---------------------------------------------------------------- canonical IDs in every result

def check_ids(value, path: str, found: list) -> None:
    """Every ID field is canonical, and no string or key anywhere is a short ID on its own."""
    if isinstance(value, dict):
        for key, v in value.items():
            assert not SHORT_ID.match(key), f"{path}: key {key}"
            if key in ("id", "parent_id", "pci_requirement_id", "appendix") and v is not None:
                assert PCI_ID.match(v), f"{path}.{key}: {v}"
                found.append(v)
            if key in ("related_requirements", "related_requirement_ids"):
                assert all(PCI_ID.match(i) for i in v), f"{path}.{key}: {v}"
            if key in ("asvs", "asvs_requirement_ids"):
                assert v and all(ASVS_ID.match(i) for i in v), f"{path}.{key}: {v}"
            if key in ("by_requirement", "by_asvs_requirement"):
                assert all((PCI_ID if key == "by_requirement" else ASVS_ID).match(i) for i in v), f"{path}.{key}: {v}"
            check_ids(v, f"{path}.{key}", found)
    elif isinstance(value, list):
        for v in value:
            check_ids(v, path + "[]", found)
    elif isinstance(value, str):
        assert not SHORT_ID.match(value), f"{path}: {value}"


def resource(uri: str) -> dict:
    return json.loads(next(iter(asyncio.run(server.mcp.read_resource(uri)))).content)


def test_every_id_in_every_result_is_canonical(tmp_path):
    (tmp_path / "app.py").write_text(CODE)
    (tmp_path / "Dockerfile").write_text(DOCKERFILE)
    (tmp_path / "checkout.html").write_text(PAGE)
    results = {
        "control": server.get_requirement_details("6.4.3"), "section": server.get_requirement_details("6.4"),
        "requirement": server.get_requirement_details("6"), "guide": server.get_testing_and_evidence_guide("6.4.3"),
        "related": server.get_related_controls("6.4.3"), "periodic": server.list_periodic_tasks("continuous"),
        "post_march_2025": server.get_post_march_2025_requirements(),
        "search": json.loads(server.search_pci_controls("payment page scripts")),
        "overview": resource("pci://requirements/overview"), "resource": resource("pci://requirement/6.4.3"),
    }
    for detail in (False, True):
        results |= {f"code detail={detail}": json.loads(server.scan_code_snippet_for_pci(CODE, "python", detail)),
                    f"infra detail={detail}": json.loads(
                        server.audit_infrastructure_config(DOCKERFILE, "dockerfile", detail)),
                    f"page detail={detail}": json.loads(server.audit_payment_page_html(PAGE, detail)),
                    f"directory detail={detail}": json.loads(server.audit_directory(str(tmp_path), detail=detail))}
    for name, result in results.items():
        found = []
        check_ids(result, name, found)
        assert found, f"{name} has no ID to check"
    for saq in ("SAQ-A", "SAQ-A-EP", "SAQ-D"):
        boxes = re.findall(r"^- \[ \] \*\*(.+?)\*\*", server.generate_saq_checklist(saq), re.MULTILINE)
        assert all(PCI_ID.match(b) for b in boxes) and (boxes or saq == "SAQ-A"), saq  # the fixture has no SAQ-A control


def test_a_dataset_file_with_short_ids_loads_and_keeps_its_embeddings():
    raw = json.loads(DS.source.read_text(encoding="utf-8"))
    assert not any(r["id"].startswith(P) for r in raw) and all(r["id"].startswith(P) for r in DS.records)
    # the fingerprint that ties cached embeddings to a dataset does not see the prefix
    assert fingerprint(DS.records) == fingerprint(sorted(raw, key=lambda r: data_loader.id_key(r["id"])))


def test_every_tool_description_ends_with_the_id_rule():
    tools = asyncio.run(server.mcp.list_tools())
    assert len(tools) == 11 and all(t.description.endswith(" " + server.ID_NOTE) for t in tools)
    assert server.ID_NOTE == ("Returns exact canonical IDs from the local verified registry. NEVER modify, abbreviate, "
                              "reformat, or infer IDs not present in the 'id' field. Always cite the exact 'id' string "
                              "verbatim.")


# ---------------------------------------------------------------- lean search

def test_limit_is_three_by_default_and_never_over_fifty_and_total_counts_every_match():
    query = "8.3" if FULL else "payment page scripts"  # a section with 12 controls / anything the fixture matches
    assert inspect.signature(server.search_pci_controls).parameters["limit"].default == 3
    assert len(search(query, limit=0)) == len(search(query, limit=-4)) == 1
    assert len(search(query)) == (3 if FULL else len(search(query, limit=3))) <= 3
    result = json.loads(server.search_pci_controls(query))
    assert result["total"] == len(search(query, limit=50)) >= len(result["matches"])  # all of them, when asked
    assert json.loads(server.search_pci_controls(query, requirement_number=1))["total"] == 0  # after the filters
    if FULL:
        assert result["total"] == 12 > len(result["matches"])
        everything, total = DS.search("cardholder data", limit=99, min_score=0.0)
        assert len(everything) == 50 < total  # never more than 50


def test_weak_matches_are_dropped_by_the_engine_not_by_a_tool_parameter():
    assert "min_score" not in inspect.signature(server.search_pci_controls).parameters
    query = "encryption of cardholder data on public networks"
    scores = [m["score"] for m in DS.search(query, limit=5)[0]]
    assert scores == sorted(scores, reverse=True) and all(data_loader.MIN_SCORE <= s <= 1 for s in scores)
    assert len(DS.search(query, limit=5, min_score=0.0)[0]) >= len(scores) > 0
    assert DS.search(query, min_score=1.01) == ((), 0)
    assert search("banana smoothie recipe") == []


def test_an_empty_query_matches_nothing():
    for query in ("", "   ", "\n"):
        assert server.search_pci_controls(query) == '{"matches":[],"total":0}'
        assert server.search_pci_controls(query, effective_status="post_march_2025", limit=5) == '{"matches":[],"total":0}'


def test_three_matches_fit_the_token_budget():
    for query in ("6.4.3 3.4.1 4.2.1", "payment page scripts", "strong cryptography over public networks"):
        out = server.search_pci_controls(query)
        assert out == compact(json.loads(out)) and len(out) < 450, query
    # whatever the three matches are: the three longest entries of the whole dataset still fit
    longest = sorted(len(compact(DS.search(r["id"])[0][0])) for r in DS.records)[-3:]
    assert all(len(DS.search(r["id"])[0][0]["title"]) <= data_loader.TITLE_CHARS for r in DS.records)
    # two commas, and a score such as 0.785 is two characters longer than the 1.0 of an ID lookup
    assert len('{"matches":[],"total":3}') + sum(longest) + 2 + 3 * 2 < 450


def test_repeated_searches_are_answered_from_memory():
    data_loader.Dataset.search.cache_clear()
    assert search("payment page scripts") == search("payment page scripts")
    info = data_loader.Dataset.search.cache_info()
    assert (info.hits, info.misses, info.maxsize) == (1, 1, 512)


# ---------------------------------------------------------------- lean scans

def test_scans_return_only_line_and_ids_by_default():
    assert server.scan_code_snippet_for_pci(CODE, "python") == (
        '{"findings":[{"line":2,"id":"PCI-DSS-4.0.1:8.6.2","asvs":["ASVS-5.0.0:V13.3.1"]},'
        '{"line":3,"id":"PCI-DSS-4.0.1:3.5.1","asvs":["ASVS-5.0.0:V11.4.1"]},'
        '{"line":4,"id":"PCI-DSS-4.0.1:6.2.4","asvs":["ASVS-5.0.0:V1.2.4"]}]}')
    # no ASVS counterpart, or no line: the key is left out
    assert server.audit_infrastructure_config(DOCKERFILE, "dockerfile") == (
        '{"findings":[{"line":2,"id":"PCI-DSS-4.0.1:2.2.4"},{"line":3,"id":"PCI-DSS-4.0.1:2.2.1"}]}')
    page = json.loads(server.audit_payment_page_html(PAGE))
    assert page.keys() == {"findings"} and {"id": P + "6.4.3", "asvs": ["ASVS-5.0.0:V3.4.3"]} in page["findings"]
    assert server.scan_code_snippet_for_pci("x = 1") == '{"findings":[]}'


def test_lean_findings_that_differ_only_in_text_are_merged():
    f = {"severity": "high", "pci_requirement_id": P + "4.2.1", "issue_description": "one", "line": 3}
    other = dict(f, line=4, asvs_requirement_ids=["ASVS-5.0.0:V12.1.1"])
    assert lean({"findings": [f, dict(f, issue_description="two"), other]}) == {
        "findings": [{"line": 3, "id": P + "4.2.1"}, {"line": 4, "id": P + "4.2.1", "asvs": ["ASVS-5.0.0:V12.1.1"]}]}


def test_detail_returns_the_full_report_on_one_line():
    short = server.scan_code_snippet_for_pci(CODE, "python")
    full = server.scan_code_snippet_for_pci(CODE, "python", detail=True)
    report = json.loads(full)
    assert full == compact(report) and len(full) > 3 * len(short)
    assert report.keys() == {"scanner", "language", "lines_scanned", "summary", "findings", "note"}
    assert all({"severity", "pci_requirement_id", "issue_description", "remediation_step", "line", "evidence"}
               <= f.keys() for f in report["findings"])
    # the same findings in the same order
    assert [(f["line"], f["pci_requirement_id"]) for f in report["findings"]] == [
        (f["line"], f["id"]) for f in json.loads(short)["findings"]]
    for tool, args in ((server.audit_infrastructure_config, (DOCKERFILE, "dockerfile")),
                       (server.audit_payment_page_html, (PAGE,))):
        assert json.loads(tool(*args, detail=True))["summary"]["total"] >= len(json.loads(tool(*args))["findings"]) > 0


# ---------------------------------------------------------------- benchmark

def test_benchmark_script_meets_its_targets():
    script = Path(__file__).resolve().parent.parent / "benchmark_mcp.py"
    done = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr  # 1: the search missed a target
    results = json.loads(done.stdout)
    assert results.keys() == {"search_pci_controls", "scan_code_snippet_for_pci"}
    assert all(r["sla_passed"] and r["id_integrity_passed"] and r["total_runs"] >= 20 for r in results.values())
