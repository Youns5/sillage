# Contributing

Setup: `python -m pip install -e .` then `python -m unittest discover -s tests`.

Ground rules
- **Zero runtime dependencies.** A tool that audits trust should be easy to audit.
- **Defensive scope only.** New extractors should answer "what does this file reveal about its owner?",
  never "how do I find a stranger". Features aimed at targeting individuals will be declined.
- Every extractor ships with a fictional fixture in `samples.py` and a test that feeds it truncated input
  (it must return a report, never raise).
- Secrets: mask at the source (`patterns.mask`), never in the renderer.

Good first issues: XLSX/PPTX fixtures, PNG `tEXt`/`eXIf` chunks, ODF (`meta.xml`), MP4 `udta` atoms, SARIF output.
