# Contributing

Thanks for helping improve this project. Please read the copyright rule first: it is the one thing a pull request must never get wrong.

## The copyright rule

PCI DSS documents are copyrighted by PCI Security Standards Council, LLC. This repository must never contain them or text taken from them.

- Never commit files from `data/raw/` (the PDFs and workbook) or `data/processed/` (the extracted dataset, embeddings, model and report). `.gitignore` blocks them, and `scripts/preflight_check.py` checks that it still does.
- Do not paste requirement text, testing procedures or guidance into code, comments, tests, issues or pull requests. Requirement IDs (`6.4.3`) and short descriptions in your own words are fine.
- Tests use synthetic data only. `tests/fixtures/mock_pci_sample.json` holds three made-up controls whose text starts with `MOCK`; keep it that way.

## How to contribute

This project follows gitflow. `main` holds released versions and `develop` is where new work comes together. Both branches are protected: nobody, maintainers included, can push or force-push to them. Every change goes in through a pull request, and CI (`test (3.11)` and `test (3.13)`) must pass before it can be merged.

1. **Open an issue.** Search the existing issues first, then use the [bug report or feature request form](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/issues/new/choose). Typo fixes and other one-line changes can skip to step 3.
2. **Agree on the approach in the issue.** Comment with how you plan to solve it and wait for a maintainer to confirm and assign the issue to you. This saves you from writing code that cannot be accepted, such as a rule mapped to the wrong requirement.
3. **Fork the repository and branch from `develop`.**

   ```bash
   git clone https://github.com/<your-username>/mcp-server-pci-dss-compliance-assistant.git
   cd mcp-server-pci-dss-compliance-assistant
   git remote add upstream https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant.git
   git fetch upstream
   git switch -c feature/42-short-name upstream/develop
   ```

   Name the branch `feature/<issue>-<short-name>` for features and documentation, or `fix/<issue>-<short-name>` for bug fixes. Maintainers can branch in this repository instead of a fork.
4. **Make the change and run the [checks](#checks).** Keep it to one change, with tests. Do not commit generated files, local configs or secrets.
5. **Open a pull request into `develop`**, never into `main`. Fill in the template and write `Closes #42` in the description so the pull request is linked to its issue and the issue closes when it is merged.
6. **Respond to the review.** A maintainer reviews every pull request. Answer comments by pushing new commits to the same branch, and do not force-push once the review has started, so the reviewer can see what changed. If your branch conflicts with `develop`, run `git fetch upstream && git merge upstream/develop` and push.
7. **A maintainer merges it.** Once CI passes and the review is approved, a maintainer squash-merges the pull request into `develop`. Your change ships to `main` with the next release.

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).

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

## Releases and hotfixes (maintainers)

- **Release:** bump the version in `pyproject.toml` and `server.json` (see [Publishing](#publishing-maintainers)) through a normal pull request into `develop`. Then open a pull request from `develop` into `main` and merge it with **Create a merge commit**, never squash: a squash gives `main` a commit that `develop` does not have, and the next release pull request conflicts. After the merge, tag and publish the release on `main`:

  ```bash
  gh release create v1.1.0 --target main --generate-notes
  ```

  If `develop` must keep moving while a release is being tested, branch `release/<version>` from `develop`, put only release fixes on it, and open pull requests from it into both `main` and `develop`.
- **Hotfix:** for an urgent fix to a released version, branch `hotfix/<issue>-<short-name>` from `main` and open a pull request into `main`. Merge it with a merge commit and publish a patch release as above. Then open a second pull request from the same branch into `develop` so the next release does not lose the fix.

## Publishing (maintainers)

Publishing a GitHub release for a tag `vX.Y.Z` on `main` runs [`.github/workflows/release.yml`](.github/workflows/release.yml). It checks that the tag matches the version, runs lint and tests, builds the package, installs the built wheel in a clean environment to check it, and then publishes:

- the package to **PyPI**, with Trusted Publishing (GitHub's OIDC token; no API token is stored anywhere);
- a multi-arch (amd64, arm64) Docker image to **ghcr.io**, tagged `X.Y.Z`, `X.Y` and `latest`;
- the server to the **MCP Registry** (`io.github.itssaeedyari/mcp-server-pci-dss-compliance-assistant`), after PyPI, because the registry checks the `mcp-name` line in the package README.

Running the workflow by hand (**Actions → Release → Run workflow**) is a dry run: it builds, tests and publishes to **TestPyPI** only.

**One-time setup**

1. On [pypi.org](https://pypi.org/manage/account/publishing/) add a *pending publisher*: project `mcp-server-pci-dss-compliance-assistant`, owner `itssaeedyari`, repository `mcp-server-pci-dss-compliance-assistant`, workflow `release.yml`, environment `pypi`. Do the same on [test.pypi.org](https://test.pypi.org/manage/account/publishing/) with environment `testpypi`.
2. In the repository's **Settings → Environments**, create `pypi` and `testpypi`. Limit `pypi` to tags matching `v*` and, if you like, require your approval before it runs.
3. After the first release, check that the `mcp-server-pci-dss-compliance-assistant` package under your GitHub profile's **Packages** is public and linked to this repository. Packages published from a public repository's workflow normally are.
4. The MCP Registry needs no setup: the workflow's GitHub login proves you own the `io.github.itssaeedyari/` namespace.

**Release checklist**

Before the release:

- [ ] Everything for the release is merged into `develop`, and CI is green.
- [ ] If tools or scanner rules changed, the wiki's [Tools Reference](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Tools-Reference) and [Scanner Rules](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Scanner-Rules) pages are updated.
- [ ] If the builder or the pinned `pdfplumber` / `pymupdf` versions changed, the dataset was rebuilt from the PDF and `uv run pytest` passes with the PDF in `data/raw/`. CI has no PDF, so it skips the test that builds from it.
- [ ] If the README tour output changed, `docs/demo.gif` is re-rendered (see [Updating the demo GIF](#updating-the-demo-gif)).
- [ ] A pull request into `develop` bumps the version in `pyproject.toml` and in both `version` fields of `server.json`, with `uv lock` run afterwards. `tests/test_release_metadata.py` fails if they disagree. In the same pull request, [`CHANGELOG.md`](CHANGELOG.md) moves the Unreleased entries under a heading for the new version and date, and gets a link for it.
- [ ] Optional dry run: **Actions → Release → Run workflow** publishes to TestPyPI only. Then try the package: `uvx --index https://test.pypi.org/simple/ --index-strategy unsafe-best-match mcp-server-pci-dss-compliance-assistant@X.Y.Z`.

The release:

- [ ] Open a pull request from `develop` into `main` and merge it with **Create a merge commit**, never squash.
- [ ] Publish the release: `gh release create vX.Y.Z --target main --generate-notes`.
- [ ] Run `gh run watch` until every job of the Release workflow is green: PyPI, the ghcr.io image and the MCP Registry. PyPI never accepts the same version twice, so a fix after publishing needs a new patch version.

After the release:

- [ ] Open a pull request from `main` into `develop` and merge it with **Create a merge commit**, so `develop` is not behind `main`.
- [ ] Update the wiki: the Docker version pin on the [Installation](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant/wiki/Installation) page, and any page whose setup steps changed.

Glama, mcp.so, awesome-mcp-servers and the MCP Registry mirrors need nothing: they pick up the release by themselves. Update a listing only if its description becomes wrong.
