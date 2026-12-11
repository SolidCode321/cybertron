# CyberTron technical report

`CyberTron-Technical-Report.pdf` is the complete technical report: foundations from zero,
architecture, agent, console, machine learning, dashboard, deployment, testing, limitations,
and appendices (glossary, API reference, environment variables, repository map, function index).

## Rebuild

```bash
docs/report/build.sh
```

Requirements: Google Chrome or Chromium (set `CHROME_PATH` if it is not in a standard place),
Node 18+, Python 3 and [uv](https://docs.astral.sh/uv/). On first use the script installs
`puppeteer-core` into `$CYBERTRON_REPORT_CACHE` (default `~/.cache/cybertron-report`); PyMuPDF is
fetched on the fly by `uv run --with pymupdf`.

What the build does:

1. `tools/build_index.py` regenerates Appendix E (`src/generated/function-index.html`): it runs
   `tools/function_index.py`, which lists every function, method and class of `console/app`,
   `agent/cybertron_agent`, `ml/cybertron_ml` (Python `ast`) and the dashboard's modules
   (regular expression), and joins it with the hand-written explanations in
   `tools/function_notes.py`. **The build fails if a function has no explanation or an
   explanation refers to a function that no longer exists**, so the appendix cannot drift
   silently from the code: when you add, rename or remove a function, update the notes.
2. `tools/render.mjs` (headless Chrome) inlines the `<!-- include: ... -->` fragments of
   `src/report.html`, numbers the headings, builds the clickable table of contents, checks that
   every internal link and image resolves, and prints to PDF (A4, `src/report.css`).
3. `tools/pdftools.py pages` reads the page of every heading from the PDF's link destinations;
   a second Chrome pass prints those page numbers into the table of contents (a third pass runs
   if they moved).
4. `tools/pdftools.py finalize` stamps the running header (current part) and the page footer,
   adds PDF bookmarks and metadata, and writes `CyberTron-Technical-Report.pdf`.

## Sources

| Path | Content |
|---|---|
| `src/report.html` | master document (includes the parts) |
| `src/parts/00-front.html` ... `10-appendices.html` | the text, with inline SVG diagrams |
| `src/report.css` | print stylesheet (dashboard palette, Inter) |
| `src/fonts/` | Inter variable font (copied from `@fontsource-variable/inter`) |
| `src/generated/function-index.html` | generated, do not edit by hand |
| `assets/` | charts copied from `ml/reports/` and `benchmark/results/`, dashboard screenshots |
| `tools/` | build scripts (see above) and `screenshots.mjs` |

## Screenshots

The `assets/ui-*.png` screenshots show the real dashboard build connected to a **mock API**
with invented data (no personal data). To retake them:

```bash
(cd frontend && npx vite build --outDir /tmp/fe-dist)
node docs/report/tools/screenshots.mjs /tmp/fe-dist /tmp/shots   # needs puppeteer-core
```

then copy the PNGs you need into `assets/` as `ui-<name>.png` (the dialogs in the report are
cropped to the dialog box).

## Numbers that do not come from the repository

The per-device baseline evaluation on the live AWS console (section 8.6) was run by the
project lead with `python -m app.baseline_eval --agent <id> --split 0.7`; its output is not
committed. The same holds for the live re-evaluation of baseline v2 in section 8.11 (2.10% / 0.23%), which repeats
the figures of `docs/experiments/CyberTron-Experiments.pdf`. All other measurements are read from `ml/reports/`,
`benchmark/results/` and `docs/security/`.
