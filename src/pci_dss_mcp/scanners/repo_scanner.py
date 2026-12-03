# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Read-only audit of a local project folder: routes files to the code, infrastructure and payment page scanners
and aggregates the findings into a PCI DSS gap analysis grouped by severity and requirement."""

import os
import re
from collections import Counter
from pathlib import Path

from ..data_loader import id_key
from ..security import MAX_INPUT_CHARS, wrap_untrusted
from . import NOTE, SEVERITY_ORDER, code_scanner, infra_scanner, payment_page

MAX_FILE_BYTES = MAX_INPUT_CHARS  # 500 KB, the same cap as the single-file tools
MAX_FILES_LIMIT = 1000
OCCURRENCES_PER_GROUP = 10  # keeps the report small enough for an LLM context
IGNORED_DIRS = frozenset({".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
                          ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".terraform", ".idea"})
IGNORED_PATHS = frozenset({"data/raw"})  # copyrighted PCI SSC source documents
# Exact paths that are never a project; whole trees that are never files on disk.
BLOCKED_EXACT = frozenset({"/", "/etc", "/usr", "/var", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/root", "/home",
                           "/opt", "/srv", "/mnt", "/media"})
BLOCKED_TREES = ("/proc", "/sys", "/dev", "/run")
CODE_EXT = {".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript",
            ".go": "go", ".java": "java", ".kt": "java", ".php": "php", ".rb": "ruby", ".cs": "csharp",
            ".json": "generic", ".yaml": "generic", ".yml": "generic", ".properties": "generic", ".ini": "generic"}
FRONTEND_EXT = {".html": "generic", ".htm": "generic", ".jsx": "javascript", ".tsx": "typescript",
                ".vue": "javascript"}
COMPOSE_NAME = re.compile(r"^(docker-)?compose([.\-_][\w.\-]*)?\.ya?ml$")
K8S_SNIFF = (re.compile(r"(?m)^apiVersion:\s*\S"), re.compile(r"(?m)^kind:\s*\S"))
NGINX_SNIFF = re.compile(r"\bserver\s*\{[^}]*\blisten\b", re.DOTALL)


def _resolve_root(directory_path: str) -> Path:
    try:
        root = Path(directory_path).expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as e:
        raise ValueError("directory_path does not exist or cannot be resolved.") from e
    if not root.is_dir():
        raise ValueError("directory_path is not a directory.")
    posix = root.as_posix().rstrip("/") or "/"
    windows_system = os.name == "nt" and root.parts[1:2] and root.parts[1].lower() in ("windows", "program files")
    if (root == Path(root.anchor) or posix in BLOCKED_EXACT or root == Path.home()
            or any(posix == t or posix.startswith(t + "/") for t in BLOCKED_TREES) or windows_system):
        raise ValueError(f"Refusing to scan '{root}': it is a system or home root, not a project folder.")
    return root


def _route(name: str, text: str) -> list[tuple[str, str]]:
    """(scanner, argument) pairs for a file: config type, language, or payment page."""
    low, suffix = name.lower(), Path(name.lower()).suffix
    if low.startswith("dockerfile") or low.endswith(".dockerfile"):
        return [("infra", "dockerfile")]
    if COMPOSE_NAME.match(low):
        return [("infra", "docker-compose")]
    if suffix == ".tf":
        return [("infra", "terraform")]
    if low == "nginx.conf" or suffix == ".nginx" or (suffix == ".conf" and NGINX_SNIFF.search(text)):
        return [("infra", "nginx")]
    if suffix in (".yaml", ".yml") and all(p.search(text) for p in K8S_SNIFF):
        return [("infra", "kubernetes")]
    if suffix in FRONTEND_EXT:
        return [("payment_page", ""), ("code", FRONTEND_EXT[suffix])]
    if suffix in CODE_EXT or low.startswith(".env"):
        return [("code", CODE_EXT.get(suffix, "generic"))]
    return []


def _is_candidate(name: str) -> bool:
    low, suffix = name.lower(), Path(name.lower()).suffix
    return bool(low.startswith(("dockerfile", ".env")) or low == "nginx.conf" or low.endswith(".dockerfile")
                or suffix in CODE_EXT or suffix in FRONTEND_EXT or suffix in (".tf", ".nginx", ".conf"))


def _read(path: Path) -> tuple[str | None, str | None]:
    """(text, skip reason). O_NOFOLLOW: a file swapped for a symlink after the walk is still not followed."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None, "unreadable"
    with os.fdopen(fd, "rb") as f:
        if os.fstat(f.fileno()).st_size > MAX_FILE_BYTES:
            return None, "too_large"
        data = f.read(MAX_FILE_BYTES + 1)
    if b"\x00" in data[:8192]:
        return None, "binary"
    text = data.decode("utf-8", errors="replace")
    return (text, None) if text.strip() else (None, "empty")


def _scan(kind: str, arg: str, text: str) -> list[dict]:
    if kind == "infra":
        return infra_scanner.audit(text, arg)["findings"]
    if kind == "payment_page":
        # A component or template rarely carries the page's CSP (that is usually a response header), so only
        # analyze a CSP when the file declares one.
        return payment_page.audit(text, require_csp=False)["findings"]
    return code_scanner.scan(text, arg)["findings"]


def audit(directory_path: str, max_files: int = 100) -> dict:
    if not 1 <= max_files <= MAX_FILES_LIMIT:
        raise ValueError(f"max_files must be between 1 and {MAX_FILES_LIMIT}.")
    root = _resolve_root(directory_path)
    scanned, skipped, errors, findings, truncated = [], Counter(), [], [], False
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        rel_dir = here.relative_to(root).as_posix()
        # Prune in place: ignored names, ignored paths, and symlinked directories (never entered).
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS and not (here / d).is_symlink()
                             and (f"{rel_dir}/{d}" if rel_dir != "." else d) not in IGNORED_PATHS)
        for name in sorted(filenames):
            path = here / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                skipped["symlink_outside_root" if not path.resolve().is_relative_to(root) else "symlink"] += 1
                continue
            if not _is_candidate(name):
                skipped["unsupported_type"] += 1
                continue
            if len(scanned) >= max_files:
                truncated = True
                skipped["max_files_reached"] += 1
                continue
            text, reason = _read(path)
            if reason:
                skipped[reason] += 1
                continue
            routes = _route(name, text)
            if not routes:
                skipped["unsupported_type"] += 1
                continue
            scanned.append(rel)
            for kind, arg in routes:
                try:
                    findings += [dict(f, file=rel) for f in _scan(kind, arg, text)]
                except ValueError as e:
                    errors.append({"file": wrap_untrusted(rel), "error": str(e)})
    return _report(root, scanned, skipped, errors, findings, truncated)


def _report(root, scanned, skipped, errors, findings, truncated) -> dict:
    groups: dict[tuple, dict] = {}
    for f in findings:
        key = (f["severity"], f["pci_requirement_id"], f["issue_description"])
        g = groups.setdefault(key, {"severity": f["severity"], "pci_requirement_id": f["pci_requirement_id"],
                                    **{k: f[k] for k in ("related_requirement_ids", "asvs_requirement_ids") if k in f},
                                    "issue_description": f["issue_description"],
                                    "remediation_step": f["remediation_step"], "occurrence_count": 0,
                                    "occurrences": []})
        g["occurrence_count"] += 1
        if len(g["occurrences"]) < OCCURRENCES_PER_GROUP:
            g["occurrences"].append({"file": wrap_untrusted(f["file"]),
                                     **{k: f[k] for k in ("line", "location", "evidence") if k in f}})
    ordered = sorted(groups.values(), key=lambda g: (SEVERITY_ORDER[g["severity"]], id_key(g["pci_requirement_id"]),
                                                     g["issue_description"]))
    by_requirement = Counter(f["pci_requirement_id"] for f in findings)
    by_asvs = Counter(a for f in findings for a in f.get("asvs_requirement_ids", []))
    return {
        "scanner": "repository",
        "root": str(root),
        "files": {"scanned": len(scanned), "skipped": dict(sorted(skipped.items())), "truncated": truncated,
                  "with_findings": len({f["file"] for f in findings})},
        "summary": {"total": len(findings),
                    "by_severity": {s: sum(f["severity"] == s for f in findings) for s in SEVERITY_ORDER},
                    "by_requirement": dict(sorted(by_requirement.items(), key=lambda kv: id_key(kv[0]))),
                    "by_asvs_requirement": dict(sorted(  # 'ASVS-5.0.0:V1.2.4' -> [1, 2, 4]
                        by_asvs.items(), key=lambda kv: [int(p) for p in kv[0].rpartition("V")[2].split(".")]))},
        "gap_analysis": ordered,
        "errors": errors,
        "note": NOTE + f" Up to {OCCURRENCES_PER_GROUP} occurrences are listed per finding group.",
    }


def lean(report: dict) -> dict:
    """What audit_directory returns by default: one entry per requirement, in the report's order, with how often it
    was found and up to OCCURRENCES_PER_GROUP places. Nothing is quoted from the files but their paths."""
    groups = {}
    for g in report["gap_analysis"]:
        item = groups.setdefault(g["pci_requirement_id"], {"id": g["pci_requirement_id"], "asvs": [], "count": 0,
                                                           "at": []})
        item["asvs"] += [a for a in g.get("asvs_requirement_ids", []) if a not in item["asvs"]]
        item["count"] += g["occurrence_count"]
        for o in g["occurrences"]:
            place = {k: o[k] for k in ("file", "line") if k in o}
            if place not in item["at"] and len(item["at"]) < OCCURRENCES_PER_GROUP:
                item["at"].append(place)
    files = report["files"]
    return {"files": files["scanned"], **({"truncated": True} if files["truncated"] else {}),
            "findings": [{k: v for k, v in g.items() if v != []} for g in groups.values()]}
