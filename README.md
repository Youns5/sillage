<h1 align="center">▌sillage</h1>
<p align="center"><em>the trail your files leave behind - read it before someone else does.</em></p>
<p align="center">
  <a href="https://github.com/Youns5/sillage/actions/workflows/ci.yml"><img alt="ci" src="https://github.com/Youns5/sillage/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="python" src="https://img.shields.io/badge/python-3.9%2B-informational">
  <img alt="dependencies" src="https://img.shields.io/badge/runtime%20dependencies-0-success">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-blue">
  <a href="README.fr.md">🇫🇷 Français</a>
</p>

---

**Sillage** is a *defensive* OSINT tool. It opens your documents and photos the way a patient stranger would,
and tells you what they could deduce from them - **before** you publish, attach or upload them.

Most metadata tools print fields. Sillage prints **conclusions**:

> `cmoreau` (account name found in a template path) + `Camille Moreau` (author) ⇒ *the company logins follow
> "first initial + last name"* ⇒ **every colleague with a public name now has a guessable account.**

It also **pivots across files**: the same camera serial in two "anonymous" photos, the same person in five
documents - one shared identifier links them all.

```
{excerpt}
  ...
```
<sub>Real output from `sillage demo`. All people, hosts and tokens in the samples are fictional.</sub>

## Install & run

```bash
git clone https://github.com/Youns5/sillage && cd sillage
python -m pip install -e .          # no runtime dependencies

sillage demo                        # generate fictional files and analyse them
sillage scan ./press-kit            # files or folders, recursive
sillage scan report.pdf -f json     # text | json | md
sillage scrub contract.docx         # -> contract.clean.docx, re-scanned, remaining leaks listed
```

## Web version

`web/` is a static site (landing page + analyzer) that runs **entirely in the browser**: no upload, no build step.
Open `web/index.html` directly, or `make web` and visit <http://localhost:8000>. It deploys to GitHub Pages
through `.github/workflows/pages.yml` (Settings → Pages → Source: *GitHub Actions*).

## Repository layout

```
src/sillage/      Python package (extractors, inference, scrub, CLI)
tests/            unittest suite (no dependencies)
web/              landing page, analyzer, css/, js/, icons
docs/             THREAT_MODEL.md, ARCHITECTURE.md
.github/          CI, Pages deploy, Dependabot, issue/PR templates
action.yml        GitHub Action          .pre-commit-hooks.yaml   pre-commit hook
```

## What it reads

| Format | Layers inspected |
|---|---|
| **DOCX / XLSX / PPTX** (+ macro, template variants) | core & app properties, custom properties, tracked-change and comment authors, external relationships (templates, links), body text for paths / shares / IPs / secrets |
| **PDF** | Info dictionary, XMP packet, timezone from dates, **incremental-update detection** (earlier versions may survive in the file) |
| **JPEG** | hand-written EXIF/TIFF reader: GPS, device, owner, serials, offsets, UserComment, XPAuthor; XMP |

Free-text detectors: Windows/macOS/Linux home paths (→ account names), UNC shares, RFC 1918 addresses,
internal host suffixes, e-mail addresses, credentials in URLs, secret query parameters, AWS / GitHub tokens,
PEM headers. **Secrets are masked at the source and never printed.**

## Use it as a guard

```yaml
# .github/workflows/leaks.yml
- uses: actions/checkout@v4
- uses: Youns5/sillage@v0.1.0
  with: { path: docs/, fail-on: high }
```

```yaml
# .pre-commit-config.yaml
- repo: https://github.com/Youns5/sillage
  rev: v0.1.0
  hooks: [{ id: sillage }]
```

Exit codes: `0` ok · `1` a finding reached `--fail-on` · `2` error or unreadable input.

## Scoring

Each file gets an *exposure* score from 0 to 100 (`clean` → `faint trace` → `readable` → `loud` → `open book`).
Weights are 30 / 12 / 4 for high / medium / low, with **diminishing returns per kind** - ten authors are not
ten times worse than one. The score is a triage aid, not a verdict.

## Why it is built this way

- **Zero dependencies.** A tool that audits trust should be auditable in an afternoon.
- **Parsers written for hostile input.** Regex extraction instead of an entity-expanding XML parser, archive
  member/size limits against zip bombs, bounded EXIF and PDF-string readers, and a test that feeds every
  truncation of a JPEG to the parser (it must report, never raise).
- **Honest scrubbing.** `scrub` blanks identity fields, resets ZIP entry timestamps, strips EXIF/XMP, then
  **re-analyses its own output** and lists what remains. PDFs are deliberately refused.
- **No network, no execution, no telemetry.**

Details and limits: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## Ethics

Sillage looks at files **you own or are authorised to assess**. It deliberately does not search the web,
resolve identities or query third-party services. Contributions that turn it into a tool for targeting
individuals will be declined (see [CONTRIBUTING](CONTRIBUTING.md)).

## Roadmap

- [ ] SARIF output for GitHub code scanning
- [ ] PNG (`tEXt`, `eXIf`), ODF, MP4 atoms
- [ ] `--baseline` file to accept known findings in CI
- [ ] Cross-run diff: "what did this release leak that the last one did not?"

## Development

```bash
python -m unittest discover -s tests -v
```

MIT licensed.
