# Aether Launch Pack — LinkedIn post, release notes, comparison framing

Everything below is framed on **measured claims only** (see
`docs/AETHER_CONTEXT.md` §14). Do not add claims you cannot reproduce.

---

## 1. LinkedIn post (ready to adapt)

> **Open-sourcing Aether — a read-only Linux threat-hunting & incident-response engine**
>
> After months of building, I'm releasing **Aether**: an agentless Linux IR
> scanner with one hard rule — *touch nothing, trust nothing, execute nothing*.
>
> What makes it different is not a feature list, it's **verifiable discipline**:
>
> - **Forensically clean by construction** — every file read uses `O_NOATIME |
>   O_NOFOLLOW` primitives; sample content is never executed; zero outbound
>   traffic; fully air-gapped
> - **Accuracy is CI-gated, not claimed** — a 122-case contract corpus enforces
>   a zero-false-positive invariant on every benign fixture, plus ≥95%
>   precision/recall gates on every commit
> - **Measured on a real host**: 28 → 2 warnings after false-positive hardening
>   (−93% noise), with the offending patterns locked into a permanent
>   regression profile
> - **Velociraptor-tier rootkit checks** — three-way kallsyms DKOM
>   reconciliation, two-pass hidden-PID sweeps via raw syscalls, eBPF hook
>   detection
> - **One command to community recall** — `aether rules starter-pack` builds a
>   vetted pack from 4,300+ YARA-Forge rules, FP-curated against a clean
>   reference host
> - 69k lines of pure Go, one ~11 MB static binary, zero dependencies,
>   air-gapped HTML/NDJSON reporting with strict CSP
>
> It's not a THOR replacement — it's an **agentless Linux triage engine with
> publishable engineering rigor**. Code, architecture docs, and the full
> accuracy methodology are open: [repo link]
>
> Feedback, issues, and star-worthy bugs are all welcome. 🛡️

*(Attach: Flight Deck GIF + HTML dossier screenshot — capture with
`aether scan --demo` and `aether scan --quick --plain --html-out`)*

---

## 2. GitHub Release notes template

```
## Aether vX.Y.Z

### Highlights
- FP-accuracy hardening: −93% false warnings measured on a real host,
  locked into a permanent regression profile
- Detection breadth: D-Bus, polkit, GRUB, hosts-tamper, firewall, SSH-extras
  persistence vectors; archive member scanning; domain IOCs; TLSH fuzzy
  matching; bzip2/UTF-16LE/XOR de-obfuscation
- Aurora Command Deck 2.0 UI: verdict instrument panel, severity heat strip,
  live tail mode, dossier transitions, interactive topology (zoom/pan/
  drill-down), finding deep links, ATT&CK coverage metric

### Accuracy
- 122-case contract corpus, CI-gated: precision ≥95%, recall ≥95%,
  zero-FP invariant on benign fixtures

### Verification
- go test ./... 100% green (26 packages), race-clean
- 4,300+ rule starter pack via `aether rules starter-pack`

Full changelog: compare view link.
```

---

## 3. Comparison framing (honest matrix)

| Capability | Aether | Lynis | rkhunter | Loki |
|---|---|---|---|---|
| Static ELF behavioral analysis (W⊕X, entropy, import combos) | ✅ | ❌ | ❌ | ⚠️ partial |
| Live process forensics (memfd, RWX injection, masquerading) | ✅ | ❌ | ⚠️ basic | ❌ |
| Rootkit: kallsyms DKOM 3-way reconciliation | ✅ | ❌ | ⚠️ | ❌ |
| Package grounding (4 distro formats) | ✅ | ⚠️ | ❌ | ❌ |
| CI-gated accuracy corpus (precision/recall/FPR) | ✅ | ❌ | ❌ | ❌ |
| Forensic read-only invariant (O_NOATIME everywhere) | ✅ | ⚠️ | ⚠️ | ⚠️ |
| Signature volume | ⚠️ 25 built-in + 4,300 starter pack | ❌ (rules-based) | ⚠️ | ✅ thousands |
| Multi-OS | ❌ Linux-only | ✅ | ✅ | ✅ |

*Use this matrix as-is: every Aether ✅ is implemented and tested; every ❌/⚠️ is an
honest gap. Do not weaken the gaps column — credibility is the product.*
