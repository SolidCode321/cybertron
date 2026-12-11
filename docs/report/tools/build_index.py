"""Build Appendix E (function index) as an HTML fragment.

    python3 build_index.py > ../src/generated/function-index.html

Runs function_index.py (the ast/regex skeleton), joins it with the hand-written notes in
function_notes.py and fails loudly if any function has no note or any note is stale.
"""
import html
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from function_notes import NOTES  # noqa: E402

skeleton = json.loads(subprocess.run([sys.executable, str(HERE / "function_index.py")],
                                     capture_output=True, text=True, check=True).stdout)
keys = {f"{e['module']}::{e['name']}" for e in skeleton}
missing = sorted(keys - NOTES.keys())
stale = sorted(NOTES.keys() - keys)
if missing or stale:
    print("missing notes:", *missing, "stale notes:", *stale, sep="\n  ", file=sys.stderr)
    sys.exit(1)

by_mod = defaultdict(list)
for e in skeleton:
    by_mod[e["module"]].append(e)

out = [f'<p class="small muted">{len(skeleton)} entries in {len(by_mod)} files, generated from the '
       'source code by <code>docs/report/tools/function_index.py</code> (Python <code>ast</code> '
       'for .py files, a regular expression for JavaScript). Methods are written '
       '<code>Class.method</code>; private helpers start with an underscore.</p>']
for mod in by_mod:
    out.append(f'<h3 class="fi-mod" id="fi-{mod.replace("/", "-").replace(".", "-")}"><code>{html.escape(mod)}</code></h3>')
    out.append('<table class="fi"><colgroup><col class="c1"><col class="c2"></colgroup><tbody>')
    for e in by_mod[mod]:
        name = html.escape(e["name"])
        sig = html.escape(e["signature"])
        kind = "" if e["kind"] in ("function", "method") else f' <span class="fi-kind">{html.escape(e["kind"])}</span>'
        note = html.escape(NOTES[f"{mod}::{e['name']}"])
        out.append(f'<tr><td><code class="fi-name">{name}</code><code class="fi-sig">{sig}</code>{kind}</td><td>{note}</td></tr>')
    out.append("</tbody></table>")
print("\n".join(out))
