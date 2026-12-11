#!/usr/bin/env bash
# Rebuild docs/report/CyberTron-Technical-Report.pdf from docs/report/src/.
#
#   docs/report/build.sh            # full build (two Chrome passes for TOC page numbers)
#
# Needs: Google Chrome or Chromium (CHROME_PATH to override), Node >= 18, Python 3 and uv.
# puppeteer-core is installed once into $CYBERTRON_REPORT_CACHE (default ~/.cache/cybertron-report);
# PyMuPDF is pulled in on the fly with `uv run --with pymupdf`.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CACHE="${CYBERTRON_REPORT_CACHE:-$HOME/.cache/cybertron-report}"
OUT="$HERE/CyberTron-Technical-Report.pdf"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/cybertron-report.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

log() { printf '[report] %s\n' "$*"; }

if [[ ! -d "$CACHE/node_modules/puppeteer-core" ]]; then
  log "installing puppeteer-core into $CACHE"
  mkdir -p "$CACHE"
  (cd "$CACHE" && npm init -y >/dev/null && npm install --silent --cache "$CACHE/npm-cache" puppeteer-core@23.11.1)
fi
export NODE_PATH="$CACHE/node_modules"
# ESM ignores NODE_PATH, so run the renderer from a copy placed next to node_modules.
cp "$HERE/tools/render.mjs" "$CACHE/render.mjs"
sed -i.bak "s#const HERE = .*#const HERE = '$HERE/tools';#" "$CACHE/render.mjs" && rm -f "$CACHE/render.mjs.bak"
PY=(uv run -q --no-project --with pymupdf python)

log "generating the function index (Appendix E)"
python3 "$HERE/tools/build_index.py" > "$HERE/src/generated/function-index.html"

log "pass 1: layout"
node "$CACHE/render.mjs" "$WORK/pass1.pdf" "$WORK/headings.json"
"${PY[@]}" "$HERE/tools/pdftools.py" pages "$WORK/pass1.pdf" "$WORK/headings.json" > "$WORK/pages.json"

log "pass 2: table of contents with page numbers"
node "$CACHE/render.mjs" "$WORK/pass2.pdf" "$WORK/headings.json" "$WORK/pages.json"
"${PY[@]}" "$HERE/tools/pdftools.py" pages "$WORK/pass2.pdf" "$WORK/headings.json" > "$WORK/pages2.json"
if ! cmp -s <(python3 -c 'import json,sys;print(sorted(json.load(open(sys.argv[1])).items()))' "$WORK/pages.json") \
            <(python3 -c 'import json,sys;print(sorted(json.load(open(sys.argv[1])).items()))' "$WORK/pages2.json"); then
  log "page numbers moved between passes; running pass 3"
  node "$CACHE/render.mjs" "$WORK/pass2.pdf" "$WORK/headings.json" "$WORK/pages2.json"
fi

log "header, footer, bookmarks"
"${PY[@]}" "$HERE/tools/pdftools.py" finalize "$WORK/pass2.pdf" "$WORK/headings.json" "$OUT"
log "done: $OUT"
