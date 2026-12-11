"""PDF post-processing for the CyberTron report (needs PyMuPDF).

    python pdftools.py pages    <pass.pdf>  <headings.json>  > pages.json
    python pdftools.py finalize <pass.pdf>  <headings.json>  <out.pdf>

pages:    reads the table-of-contents links Chrome wrote (named destinations = heading ids)
          and prints {heading id: 1-based page number}.
finalize: stamps a running header (report title + current part) and a footer with page
          numbers on every page except the cover, adds the PDF outline (bookmarks) and
          metadata, and saves a compressed PDF. Links are preserved.
"""

from __future__ import annotations

import json
import sys

import pymupdf

TITLE = "CyberTron - Technical Report"
VERSION = "v1.1 - 2026-12-11"
GREY = (0.39, 0.45, 0.55)
LINE = (0.89, 0.91, 0.94)


def dest_pages(doc: pymupdf.Document) -> dict[str, int]:
    out: dict[str, int] = {}
    for page in doc:
        for link in page.get_links():
            name = link.get("nameddest")
            if name and link.get("page", -1) >= 0 and name not in out:
                out[name] = link["page"] + 1
    return out


def cmd_pages(pdf: str, headings_json: str) -> None:
    doc = pymupdf.open(pdf)
    headings = json.load(open(headings_json))
    pages = dest_pages(doc)
    missing = [h["id"] for h in headings if h["level"] <= 2 and h["id"] not in pages]
    if missing:
        print("no page found for: " + ", ".join(missing), file=sys.stderr)
        sys.exit(1)
    json.dump(pages, sys.stdout, indent=1)


def cmd_finalize(pdf: str, headings_json: str, out: str) -> None:
    doc = pymupdf.open(pdf)
    headings = json.load(open(headings_json))
    pages = dest_pages(doc)
    n = doc.page_count

    # Part that is "current" on each page (last part heading starting on or before it).
    starts = sorted(
        (pages[h["id"]], (f"{h['num']} - {h['text']}" if h["num"] else h["text"]))
        for h in headings
        if h["level"] == 1 and h["id"] in pages
    )
    for i, page in enumerate(doc):
        pno = i + 1
        if pno == 1:
            continue
        current = ""
        for start, label in starts:
            if start <= pno:
                current = label
        w, h = page.rect.width, page.rect.height
        left, right = 48.2, w - 48.2
        page.draw_line((left, 40), (right, 40), color=LINE, width=0.6)
        page.insert_text((left, 34), TITLE, fontname="helv", fontsize=7.2, color=GREY)
        if current:
            label = current if len(current) < 70 else current[:67] + "..."
            tw = pymupdf.get_text_length(label, fontname="helv", fontsize=7.2)
            page.insert_text((right - tw, 34), label, fontname="helv", fontsize=7.2, color=GREY)
        page.draw_line((left, h - 38), (right, h - 38), color=LINE, width=0.6)
        page.insert_text((left, h - 27), VERSION, fontname="helv", fontsize=7.2, color=GREY)
        foot = f"Page {pno} of {n}"
        tw = pymupdf.get_text_length(foot, fontname="helv", fontsize=7.2)
        page.insert_text((right - tw, h - 27), foot, fontname="helv", fontsize=7.2, color=GREY)

    toc = []
    for hd in headings:
        if hd["id"] in pages and hd["level"] <= 3:
            label = f"{hd['num']}  {hd['text']}" if hd["num"] and hd["level"] > 1 else (
                f"{hd['num']}: {hd['text']}" if hd["num"] else hd["text"])
            toc.append([hd["level"], label, pages[hd["id"]]])
    # PyMuPDF requires the first entry at level 1 and no level jumps.
    fixed, prev = [], 0
    for lvl, label, pg in toc:
        lvl = min(lvl, prev + 1)
        fixed.append([lvl, label, pg])
        prev = lvl
    doc.set_toc(fixed)
    doc.set_metadata({
        "title": "CyberTron - Complete Technical Report",
        "subject": "Adaptive home cyberattack detection and response: how every part works",
        "keywords": "CyberTron, intrusion detection, network flows, machine learning, FastAPI, nfstream",
        "creator": "docs/report/build.sh (headless Chrome + PyMuPDF)",
        "producer": "PyMuPDF",
        "author": "CyberTron project (ECE Paris, group G4.4)",
    })
    doc.save(out, garbage=3, deflate=True)
    print(f"wrote {out}: {n} pages, {len(fixed)} bookmarks")


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "pages":
        cmd_pages(sys.argv[2], sys.argv[3])
    elif len(sys.argv) >= 5 and sys.argv[1] == "finalize":
        cmd_finalize(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
