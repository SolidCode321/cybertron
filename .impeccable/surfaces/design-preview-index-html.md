---
version: 1
slug: "design-preview-index-html"
primary_target: "design-preview/index.html"
related_targets: []
---

# Surface brief: CyberTron dashboard (design preview)

Scope: full dashboard preview, single file `design-preview/index.html`: Home, Warnings (list + detail), Devices (+ add-device sheet), Activity, Your rules, Account menu. Sample data, clearly labelled. Mode: Operate. Audience and product truth: PRODUCT.md.
Binding: dealt-with flow (step closes warning; "Always warn me" keeps it open; "This is fine" confirm on Important; undo; status never says safe during an attack). No "Block". No emoji. Phone and laptop first-class.
Open decisions: none.

## Direction contract

THESIS: The category standard, played straight at Vercel-dashboard craft: monochrome, precise, quiet, with one honest status leading every screen. It refuses the scary hacker console and the cluttered stat-card SaaS page; motion is the only flourish.

OWN-WORLD: Monochrome neutrals (white / #fafafa / 1px #ebebeb hairlines in light; true black #000 with #0a0a0a surfaces and #1f1f1f hairlines on OLED dark). Geist for everything, Geist Mono for addresses, numbers and commands. Inverted primary buttons (black on light, white on dark). Colour only for state: red Important, amber Worth a look, green safe, blue focus and links. 8px radii, no shadows in dark, hairline cards.

STORY: The visitor sees at once whether home is fine, opens the one warning that matters, reads what happened in plain words, does the recommended step, and sees the status relax. They can add a device, browse activity, and manage the rules their choices created.

FIRST VIEWPORT: Desktop: 240px left sidebar (wordmark, nav with live warning count, theme + account at the bottom); main column max 1200px: greeting line, full-width status panel (state dot with breathing halo, one-line headline at 32px, sub-line, inverted primary button "Review warning"), four stat tiles with count-up figures, then a two-column row: 24-hour activity chart and Your devices. Phone: top bar + bottom tab bar, status panel first.

FORM: Canon chosen by the user (the usual, executed at full craft); seed: 2de2ba272d215dae; quality bar Vercel dashboard (layout, dark) + Apple iOS (motion). Signature interaction: spring-physics view transitions between pages and a shared-element morph from a warning row into its detail title; status dot breathing; toasts with Undo sliding in on a spring.

FINISH: "unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance"
