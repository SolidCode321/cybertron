# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users
Non-technical home users: families and parents who installed CyberTron on the computers at home (Linux PCs, Raspberry Pis). They open the dashboard equally on a phone, often right after a warning when they are worried and need to know "is this bad, what do I do", and on a laptop for a calmer occasional look that everything is fine. They do not know networking terms.

## Product Purpose
CyberTron is an adaptive home cyberattack detection system. Small agents on home devices send connection summaries (flow metadata, never content) to a hosted console, which checks every connection in three layers: rules (including behaviour detectors for scans, password guessing, regular check-ins, network sweeps, data uploads), an AI model trained on real attacks, and a per-device "what's normal" baseline that catches new behaviour. The dashboard turns those findings into plain-language warnings with one clear next step. Success: a family understands within seconds whether their home is fine, what happened, and what to do, and never gets false reassurance.

## Positioning
Hybrid rules + AI + per-device learned normal, with user choices promoted into rules (the adaptive loop: "Always warn me" / "This is fine"). Cloud console with multi-tenant agents; detection-only in Phase 1. Academic project (ECE Paris MSc, proposal P2027-4, group G4.4).

## Operating Context
Pages: Home (one big status + devices), Warnings (list + detail with recommended step and rule choices), Devices (enrol with a one-line install command, status, learning progress, remove), Activity (recent connections, flagged filter, technical details on demand), Your rules (warn / fine rules, built-in rules), Account (invite, sign out, delete). Live console at a hosted URL; agents check in every minute or so.

## Capabilities and Constraints
- Detection only: CyberTron never blocks. Never use the word "Block". Deny rule = "Always warn me"; allow rule = "This is fine — stop warning me".
- "This is fine" can only cover one computer address or website, never a port or service (too broad).
- A warning is closed ("dealt with") only by confirming its recommended step or marking it fine; "Always warn me" keeps it open. The status never says "safe" while a serious warning is open or its activity is still arriving. (Binding, confirmed by user.)
- Warnings aggregate repeats ("Seen 214 times · last 4 minutes ago").
- Devices: Linux only (Ubuntu, Debian, Raspberry Pi OS); a device can be learning its normal (progress %) or not checking in.
- English only for now; all strings live in one copy file so French can be added later.
- No emoji anywhere; icons are line SVG.

## Brand Commitments
Name: CyberTron. Voice: calm, plain, second person, honest about uncertainty ("it can be harmless"). Standing visual preference (user, 2026-12-18): the category-standard clean dashboard executed at full craft, with Vercel-dashboard minimalism and a true-black (OLED) dark mode, and Apple-style fluid, clean animations throughout. Quality bar: Vercel dashboard (layout, type, dark mode) and Apple iOS (motion).

## Evidence on Hand
Real wording in frontend/src/copy.js and alerts.js. Measured results (docs/experiments, ml/reports/REPORT.md): classifier 0% false alarms on live traffic; per-device baseline 0.23% false-positive rate live; CIC-IDS2017 metrics. No real customer testimonials, no user counts: do not invent any. Preview screens use clearly labelled sample data.

## Product Principles
1. Never false reassurance: honesty about an ongoing attack beats a calm green tick.
2. One next step: every warning ends in a concrete action a non-technical person can do.
3. Plain words first, technical detail on request.
4. The family's home is the subject, not the hacker.
5. The user stays in control: every choice is explained before and undoable after.

## Accessibility & Inclusion
WCAG AA contrast in light and dark, keyboard and screen-reader complete flows, reduced-motion respected, readable for older and low-vision family members.
