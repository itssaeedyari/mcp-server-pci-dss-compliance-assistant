# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Lookup tools, resources and prompts. Runs against the full local dataset or the mock fixture."""

import asyncio
import json
import os
import socket

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from pci_dss_mcp import data_loader, server
from pci_dss_mcp.search_engine import SearchEngine

DS = data_loader.get_dataset()
FULL = len(DS.records) > 3
full_only = pytest.mark.skipif(not FULL, reason="needs the full local dataset")
P = "PCI-DSS-4.0.1:"  # the canonical prefix of every ID in a result


def search(query: str, **filters) -> list[dict]:
    return json.loads(server.search_pci_controls(query, **filters))["matches"]


def test_all_tools_registered_read_only():
    tools = asyncio.run(server.mcp.list_tools())
    assert {t.name for t in tools} == {
        "get_requirement_details", "search_pci_controls", "get_testing_and_evidence_guide", "generate_saq_checklist",
        "get_related_controls", "list_periodic_tasks", "get_post_march_2025_requirements",
        "scan_code_snippet_for_pci", "audit_infrastructure_config", "audit_payment_page_html", "audit_directory"}
    assert all(t.annotations.read_only_hint for t in tools)


def test_requirement_details_for_control_and_section():
    rec = server.get_requirement_details("Req. 6.4.3")
    assert rec["id"] == P + "6.4.3" and rec["parent_id"] == P + "6.4"
    assert rec["testing_procedures"][0]["id"] == P + "6.4.3.a"
    # estimates are kept apart from the standard's text, with a note saying so
    assert "frequency" not in rec and rec["derived"]["frequency"] and "not part of" in rec["derived"]["note"]
    section = server.get_requirement_details("6.4")
    assert section["type"] == "section" and P + "6.4.3" in [c["id"] for c in section["controls"]]
    assert server.get_requirement_details("pci-dss-4.0.1:6.4.3") == rec  # the canonical form, in any case
    assert server.get_requirement_details("6")["type"] == "requirement"
    # brief: what the control says and when it applies, taken from the full record, and nothing else
    brief = server.get_requirement_details("6.4.3", brief=True)
    assert {"id", "defined_approach_requirement", "effective_date_status"} <= set(brief) <= set(server.BRIEF_FIELDS)
    assert brief == {k: rec[k] for k in brief} and len(json.dumps(brief)) < len(json.dumps(rec))
    assert server.get_requirement_details("6.4", brief=True) == section  # a section is a summary list already


def test_ids_of_any_depth_are_kept_whole():
    # 9.5.1.2.1 has five levels; cutting it to 9.5.1.2 would answer with the wrong requirement
    assert data_loader.normalize_id("Req 9.5.1.2.1.a") == P + "9.5.1.2.1"
    assert data_loader.normalize_id("see 6.4.3.") == P + "6.4.3"
    assert data_loader.normalize_id("a1.1.1.a") == P + "A1.1.1"  # not 1.1.1
    ids = ["A1.1.1", P + "12.10.1", "9.5.1.2.1", P + "1.2.10", "1.2.9", "A2.1.1"]  # short or canonical: same order
    assert sorted(ids, key=data_loader.id_key) == ["1.2.9", P + "1.2.10", "9.5.1.2.1", P + "12.10.1", "A1.1.1",
                                                   "A2.1.1"]


def test_unknown_requirement_is_a_clear_error():
    with pytest.raises(ToolError, match="No PCI DSS requirement 'PCI-DSS-4.0.1:99.1'"):
        server.get_requirement_details("99.1")
    with pytest.raises(ToolError, match="^'payment' is not a PCI DSS requirement ID"):
        server.get_requirement_details("payment")
    with pytest.raises(ToolError, match="not a PCI DSS requirement ID"):  # an ASVS ID is not requirement 5.0.0
        server.get_requirement_details("ASVS-5.0.0:V6.2.1")


def test_search_ranks_and_filters():
    top = search("payment page scripts")[0]
    assert top.keys() == {"id", "title", "score"} and top["id"] == P + "6.4.3" and 0.45 <= top["score"] <= 1
    assert DS.by_id[top["id"]]["defined_approach_requirement"].startswith(top["title"].rstrip("…"))
    assert 20 < len(top["title"]) <= 80
    post = search("payment page scripts", effective_status="post_march_2025")
    assert post and all(DS.by_id[m["id"]]["effective_date_status"] == "post_march_2025" for m in post)
    assert P + "6.4.3" not in [m["id"] for m in search("payment page scripts", requirement_number=3)]
    assert search("6.4.3") == [dict(top, score=1.0)] and search("6.4.3", requirement_number=3) == []
    with pytest.raises(ToolError, match="Unknown frequency"):
        server.search_pci_controls("tls", frequency="hourly")


def test_testing_and_evidence_guide_groups_by_verb():
    guide = server.get_testing_and_evidence_guide("6.4.3")
    assert set(guide["procedures_by_verb"]) <= {"Examine", "Interview", "Observe", "Test"}
    assert sum(len(v) for v in guide["procedures_by_verb"].values()) == guide["procedure_count"] > 0
    assert guide["derived"]["evidence_types"] and guide["derived"]["frequency"] and "frequency" not in guide


def test_saq_checklist_markdown():
    md = server.generate_saq_checklist("saq a-ep")
    assert md.startswith("# SAQ-A-EP checklist") and "rule-based estimates" in md
    assert "- [ ] **PCI-DSS-4.0.1:6.4.3**" in md
    with pytest.raises(ToolError, match="Supported: SAQ-A, SAQ-A-EP, SAQ-D"):
        server.generate_saq_checklist("SAQ-B")


def test_related_controls_shape():
    rel = server.get_related_controls("6.4.3")
    assert rel["control"]["id"] == P + "6.4.3"
    assert isinstance(rel["references"], list) and isinstance(rel["referenced_by"], list)


def test_periodic_tasks_normalizes_frequency():
    tasks = server.list_periodic_tasks("continuous")
    assert tasks["frequency"] == "Continuous" and "Estimated" in tasks["note"]
    assert all(t["derived"]["frequency"] == "Continuous" for t in tasks["tasks"])


def test_post_march_2025_requirements():
    res = server.get_post_march_2025_requirements()
    assert {P + "4.2.1", P + "6.4.3"} <= {c["id"] for c in res["controls"]}


@full_only
def test_full_dataset_counts_and_schedules():
    assert len(DS.records) == 280
    assert server.get_requirement_details("9.5.1.2.1")["parent_id"] == P + "9.5.1.2"
    appendix = server.get_requirement_details("A1")
    assert appendix["type"] == "appendix" and appendix["control_count"] == 7
    assert server.get_requirement_details("A2.1.1")["requirement_number"] is None
    desv = server.get_requirement_details("A3.2.5.1")
    assert desv["parent_id"] == P + "A3.2.5" and desv["derived"]["saq_applicability"] == []  # DESV is in no SAQ
    assert "A3.1.1" not in server.generate_saq_checklist("SAQ-D")
    assert search("A1.1.1")[0]["id"] == P + "A1.1.1"
    assert server.get_post_march_2025_requirements()["count"] == 51
    assert P + "11.3.1" in [t["id"] for t in server.list_periodic_tasks("quarterly")["tasks"]]
    assert P + "1.2.7" in [t["id"] for t in server.list_periodic_tasks("semi-annual")["tasks"]]
    assert {P + "11.4.2", P + "11.4.3"} <= {t["id"] for t in server.list_periodic_tasks("annually")["tasks"]}
    assert server.get_post_march_2025_requirements(requirement_number=12)["count"] == 11


def test_resources():
    overview = json.loads(next(iter(asyncio.run(server.mcp.read_resource("pci://requirements/overview")))).content)
    assert len(overview["requirements"]) == 12 and overview["total_controls"] == len(DS.records)
    assert [a["appendix"] for a in overview["appendices"]] == [P + "A1", P + "A2", P + "A3"]
    assert overview["requirements"][5]["requirement_number"] == 6  # a number, not an ID
    for uri in ("pci://requirement/6.4.3", "pci://requirement/PCI-DSS-4.0.1:6.4.3"):
        rec = json.loads(next(iter(asyncio.run(server.mcp.read_resource(uri)))).content)
        assert rec["id"] == P + "6.4.3" and "derived" in rec


def test_prompts_reference_tools():
    code = asyncio.run(server.mcp.get_prompt("pci_code_review_prompt", {"code_or_diff": "x = 1"}))
    assert "scan_code_snippet_for_pci" in code.messages[0].content.text
    arch = asyncio.run(server.mcp.get_prompt("pci_architecture_audit_prompt", {"architecture_description": "web"}))
    assert "Requirement 1" in arch.messages[0].content.text


def test_missing_dataset_error_explains_how_to_build(monkeypatch):
    monkeypatch.setenv(data_loader.ENV_VAR, os.path.join("does", "not", "exist.json"))
    with pytest.raises(data_loader.DatasetError, match="scripts/extract_pci.py"):
        data_loader.load_dataset()


# ---------------------------------------------------------------- hybrid search

hybrid_only = pytest.mark.skipif(not DS.engine.status.startswith("hybrid"),
                                 reason="needs embeddings from scripts/build_embeddings.py")


def test_search_handles_acronyms():
    assert P + "6.4.3" in [m["id"] for m in search("SRI CSP")]


@full_only
def test_natural_language_query_ranks_script_controls_first():
    top3 = [m["id"] for m in search("How do I protect cardholder data in browser scripts?")]
    assert {P + "6.4.3", P + "11.6.1"} <= set(top3)


def test_missing_embeddings_fall_back_to_bm25(tmp_path):
    engine = SearchEngine(DS.records, tmp_path / "dataset.json")
    ranked, mode = engine.rank("payment page scripts")
    assert engine.status.startswith("lexical") and mode == "lexical" and ranked[0][0]["id"] == P + "6.4.3"
    assert ranked[0][1] == 1.0 and all(0 < score <= 1 for _, score in ranked)  # BM25 over its top score


@hybrid_only
def test_hybrid_search_runs_offline(monkeypatch):
    def no_network(*args, **kwargs):
        raise OSError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    engine = SearchEngine(DS.records, DS.source)  # fresh engine: loads the model from the local cache
    ranked, mode = engine.rank("keep encryption keys safe")
    assert mode == "hybrid" and ranked


@hybrid_only
def test_stale_embeddings_are_ignored():
    changed = [dict(r) for r in DS.records]
    changed[0]["defined_approach_requirement"] += " (edited)"
    assert SearchEngine(changed, DS.source).status.startswith("lexical (embeddings are stale")
