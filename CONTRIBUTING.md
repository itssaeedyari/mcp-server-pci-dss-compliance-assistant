# Contributing

Thanks for helping improve this project. Please read the copyright rule first: it is the one thing a pull request must never get wrong.

## The copyright rule

PCI DSS documents are copyrighted by PCI Security Standards Council, LLC. This repository must never contain them or text taken from them.

- Never commit files from `data/raw/` (the PDFs and workbook) or `data/processed/` (the extracted dataset, embeddings, model and report). `.gitignore` blocks them, and `scripts/preflight_check.py` checks that it still does.
- Do not paste requirement text, testing procedures or guidance into code, comments, tests, issues or pull requests. Requirement IDs (`6.4.3`) and short descriptions in your own words are fine.
- Tests use synthetic data only. `tests/fixtures/mock_pci_sample.json` holds three made-up controls whose text starts with `MOCK`; keep it that way.

## Setup

```bash
uv sync --all-extras
uv run python scripts/preflight_check.py
```

To work with the real dataset, build it locally from your own copy of the standard as described in the [README](README.md#quickstart). You do not need it to contribute: the tests fall back to the mock fixture.

## Checks

Run these before opening a pull request. CI runs the same ones on Python 3.11 and 3.13.

```bash
uv run ruff check .
uv run pytest                                                         # your local dataset, or the fixture
PCI_DSS_DATA_PATH=tests/fixtures/mock_pci_sample.json uv run pytest   # exactly what CI runs
uv run python scripts/preflight_check.py
```

## Adding a scanner rule

Scanners live in `src/pci_dss_mcp/scanners/`:

| File | Checks |
|---|---|
| `code_scanner.py` | Source code: PANs, sensitive authentication data, weak crypto, secrets, SQL built from strings |
| `infra_scanner.py` | Dockerfile, docker-compose, Kubernetes, nginx, Terraform |
| `payment_page.py` | Script integrity (SRI) and Content-Security-Policy on payment pages |
| `repo_scanner.py` | Walks a folder and routes files to the scanners above |

1. **Create findings with `finding()`.** `issue_description` and `remediation_step` must be fixed text written by you. Never put values from the scanned input in them: file names, URLs, config values and code belong in `evidence` or `location`, which are wrapped in `<scanned_artifact>` tags so a model treats them as data, not instructions.
2. **Map to the most specific requirement.** Use the ID whose requirement actually covers the issue, and explain the choice in the pull request. Add `related=[...]` for secondary IDs. If an OWASP ASVS 5.0.0 requirement covers the same issue, add `asvs=[...]` with its ID (e.g. `asvs=["V1.2.4"]`) so the companion [OWASP ASVS security assistant](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant) can link the finding; use an ID that its PCI DSS mapping lists for this requirement or a related one.
3. **Pick a severity:** `critical` for exposed cardholder data or keys, `high` for directly exploitable weaknesses, `medium` for hardening gaps, `low` for informational issues.
4. **Test both directions.** Add a test that triggers the rule and one that shows a correct configuration does not. Build card numbers with `luhn_valid` (see `tests/test_scanners.py`) and use obviously fake secrets. Never use real card numbers or credentials.
5. **Keep the server read-only.** No file writes, network calls or subprocesses in `src/`. `tests/test_scanners.py::test_server_package_is_read_only` enforces this.

## Updating the demo GIF

If your change alters anything the README tour shows (scanner findings, tool counts, setup commands), re-render it and commit the new `docs/demo.gif`:

```bash
uv run python scripts/make_demo_gif.py
```

It needs your local dataset and embeddings and the DejaVu Sans Mono font. The tour shows only IDs, severities, counts and this project's own finding text.

## Changing search

If you change `doc_text()` in `src/pci_dss_mcp/search_engine.py`, bump `TEXT_VERSION` so cached embeddings are rebuilt, then rerun `scripts/build_embeddings.py` locally.

## Checking for unattributed copies (maintainers)

`.github/workflows/copyright-monitor.yml` runs `scripts/check_copyright_clones.py` at 06:00 UTC on the 1st of every month. It searches public Python code on GitHub for identifiers that exist only in this project, treats a repository holding at least two different ones as a copy, and flags copies that do not credit the copyright holder, as Apache-2.0 section 4 requires. A failed run means a possible unattributed copy (exit 2) or a failed search (exit 1), and the run log lists the repositories. The workflow authenticates with the `COPYRIGHT_MONITOR_TOKEN` repository secret, a fine-grained personal access token with read-only access to public repositories and no other permissions. It expires, so when runs start failing with HTTP 401, issue a new one and update the secret. To run it now, use **Run workflow** on the Actions tab, or run it locally:

```bash
GITHUB_TOKEN=$(gh auth token) uv run python scripts/check_copyright_clones.py
```

A flag is strong evidence, not proof: check the repository by hand before acting. If you add an identifier to `FINGERPRINTS`, first search GitHub for it and make sure nothing else uses it; a common-looking name brings in thousands of unrelated repositories.

## Publishing (maintainers)

Publishing a GitHub release for a tag `vX.Y.Z` on `main` runs [`.github/workflows/release.yml`](.github/workflows/release.yml). It checks that the tag matches the version, runs lint and tests, builds the package, installs the built wheel in a clean environment to check it, and then publishes:

- the package to **PyPI**, with Trusted Publishing (GitHub's OIDC token; no API token is stored anywhere);
- a multi-arch (amd64, arm64) Docker image to **ghcr.io**, tagged `X.Y.Z`, `X.Y` and `latest`;
- the server to the **MCP Registry** (`io.github.itssaeedyari/mcp-server-pci-dss-compliance-assistant`), after PyPI, because the registry checks the `mcp-name` line in the package README.

Running the workflow by hand (**Actions → Release → Run workflow**) is a dry run: it builds, tests and publishes to **TestPyPI** only.

**One-time setup**

1. On [pypi.org](https://pypi.org/manage/account/publishing/) add a *pending publisher*: project `mcp-server-pci-dss-compliance-assistant`, owner `itssaeedyari`, repository `mcp-server-pci-dss-compliance-assistant`, workflow `release.yml`, environment `pypi`. Do the same on [test.pypi.org](https://test.pypi.org/manage/account/publishing/) with environment `testpypi`.
2. In the repository's **Settings → Environments**, create `pypi` and `testpypi`. Limit `pypi` to tags matching `v*` and, if you like, require your approval before it runs.
3. After the first release, open the `mcp-server-pci-dss-compliance-assistant` package under your GitHub profile's **Packages**, make it public, and link it to this repository.
4. The MCP Registry needs no setup: the workflow's GitHub login proves you own the `io.github.itssaeedyari/` namespace.

**Each release**

1. Bump the version in `pyproject.toml` and in both `version` fields of `server.json`, then run `uv lock`. `tests/test_release_metadata.py` fails if they disagree.
2. Optionally do the dry run, then try the package from TestPyPI: `uvx --index https://test.pypi.org/simple/ --index-strategy unsafe-best-match mcp-server-pci-dss-compliance-assistant@X.Y.Z`.
3. Publish the GitHub release for tag `vX.Y.Z` on `main`. PyPI never accepts the same version twice, so a fix after publishing needs a new patch version.
4. Update the wiki pages that show versions or setup steps (Installation, Connecting-Clients, Tools-Reference).

## Pull requests

- Keep each pull request focused on one change, with tests.
- Do not commit generated files, local configs or secrets.
- By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
