# Aether — Complete Tool Context for AI Assistants

> **Purpose of this file**: hand this document to any AI assistant (Claude, GPT, etc.)
> and it will have a complete, verified mental model of the Aether tool — architecture,
> detection logic, scoring, UI system, conventions, and current honest gaps.
> Every number below is measured, not estimated. Last verified: 2026-11-22.

---

## 1. Identity

**Aether** is a read-only, 100%-static **Linux incident-response and threat-hunting
scanner** written in pure Go (~69,000 lines). It statically assesses a live host or a
dead forensic mount for compromise: reverse shells, ransomware lockers, webshells,
rootkits (hidden LKMs, hidden PIDs, eBPF hooks), UID-0 backdoors, fileless execution,
persistence mechanisms, C2 infrastructure, and trojaned package binaries.

**Hard invariants** (never violated anywhere in the codebase):
- Sample content is **never executed** — all analysis is static (parse/regex/AST/YARA)
- All file reads use `safeopen` primitives with `O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK|O_NOATIME`
  (forensic read-only: no symlink traversal, no FIFO hangs, no atime mutation)
- **Zero outbound network connections**, zero telemetry, fully air-gapped
- Kernel pseudofs (`/proc`, `/sys`) read via bounded buffers; persistent files via safeopen
- HTML reports are 100% self-contained (inline CSS/JS/SVG, `crypto/rand` CSP nonces,
  DOM-safe construction — `innerHTML` is banned and CI-tested against)

**Key facts table**:

| Fact | Value |
|---|---|
| Language | Pure Go 1.26, `CGO_ENABLED=0` default (optional Rust YARA-X CGO build) |
| Binary | ~11 MB static, zero runtime dependencies |
| Test suite | 26 packages, 100% green, race-clean (`go test ./...`) |
| Accuracy corpus | 122 contract cases, CI-gated: precision ≥95%, recall ≥95%, zero-FP invariant on every benign case |
| Measured FP performance | Stock Kali `/etc` scan: 28 warnings → **2** (−93%), remaining 2 are genuine dual-use signals |
| Distro grounding | dpkg (Debian/Ubuntu), apk (Alpine), pacman (Arch), rpm (Fedora/RHEL ≥4.15) |
| License | Apache 2.0 |
| Repo | github.com/MR-N1CK/aether |

---

## 2. Architecture (pipeline)

```
Target (live host or --root mount, or --proc-root/--sys-root pseudofs)
  → safeopen read-only opens (hardlink dedup by dev+ino, per-file watchdog)
  → hasher: MD5+SHA1+SHA256 single streaming pass
  → IOC engine: hash IOCs → path IOCs → domain IOCs → TLSH fuzzy baseline
       → known-benign suppression (fail-closed qualifiers)
  → Heuristics: 17 regex families + assignment-prefix retry, de-obfuscation BFS
       (depth 5: gzip/zlib/bzip2, base64 variants, hex, rev, rot13, shell dequote,
        UTF-16LE PowerShell, bounded XOR brute-force)
  → Archive member scanning (zip/jar/war/tar/tgz; bomb-capped 16MB/512 entries/8MB)
  → YARA-X engine (dual: Rust CGO or pure-Go fallback interpreter, verdict parity)
  → ELF behavioral analyzer: syscall-import combos, W⊕X segments, section entropy,
       UPX, RPATH hijack, corrupted headers, Go pclntab markers, C2 endpoint
       extraction → cross-matched against IP IOC feed
  → File-capability detector (security.capability xattr via Fgetxattr on the open fd)
  → 7 live triage modules: process, persistence, users, network, kernel, container
  → Finding consolidation (per-file score = max rule + bounded corroboration bonus)
  → Evidence-strength verdict matrix (context profiles demote/gate evidence)
  → Cross-domain correlation (≥2 distinct domains elevates to MALICIOUS)
  → Scan verdict: COMPROMISED / SUSPICIOUS / CLEAN (class-aware posture)
  → Surfaces: Bubbletea TUI "Flight Deck" · plain ANSI · self-contained HTML · NDJSON
```

---

## 3. Directory map (what lives where)

| Path | Contents |
|---|---|
| `cmd/aether/main.go` | CLI (cobra): `scan/quick/full/setup/ack/update/version/rules/intel/doctor/demo` |
| `internal/scanner/` | Core: `heuristics.go` (17 regex families + gates), `decode.go` (de-obfuscation BFS), `archives.go` (member scanning), `elf_analysis.go` + `elf_go.go` (ELF behavioral), `entropy.go`, `filecap.go` (xattr caps), `inspect.go` (per-file pipeline orchestration), `scanner.go`/`walker.go` (walk engine), `oversize.go`, `fpfilter.go`, `baseline.go` |
| `internal/modules/` | Live triage: `process/` (hidden-PID two-pass Fstatat sweep, memfd, RWX injection, masquerading), `persistence/` (cron/systemd/ssh/profiles/loader/pam/hooks + `extended.go` breadth vectors), `users/`, `network/`, `kernel/` (hidden-LKM two-pass, kallsyms DKOM reconciliation, taint, eBPF, modprobe), `container/` |
| `internal/yara/` | Dual engine: `embedded_rules.go` (25 rules), Rust CGO (`yarax_engine.go`) + pure-Go fallback (`fallback_engine.go`/`fallback_parse.go`, 100% verdict parity tested) |
| `internal/ioc/` | IOC engine: hashes, path patterns, IPs/CIDRs, domains (`domains.go`), TLSH fuzzy baseline (`fuzzy.go`), benign/allowlist; builtin demo indicators |
| `internal/pkgdb/` | Package grounding: dpkg/apk/pacman/rpm parsers, digest verification (`ShouldStoreDigest`: system binaries + /boot resident; /usr/share lazy per-package) |
| `internal/report/` | `verdict.go` (decision matrix), `finding.go`/`rule_metadata.go` (registry: Title/Why/MITRE/Remediation per rule — fail-fast `mustRegister`), `palette.go` (canonical colors), `correlate.go`, `html/` (report: `html.go` + `report.css` + `app.js`) |
| `internal/events/` | Event bus, `ComputeVerdict` (class-aware posture), coverage stats |
| `internal/ui/` | `theme/theme.go` (Aurora Obsidian tokens), `tui/` (Flight Deck: model/view/overlay/anim), `plain/` (ANSI cards/verdict) |
| `internal/config/` | ~40 heuristic score overrides, `WeakRules`, `NeutralWarningRules`, `ValidModules`, limits |
| `internal/safeopen/` | Forensic open primitives + chroot `ResolveUnderRoot` |
| `internal/hasher/` | Single-pass MD5/SHA1/SHA256 (+ pooled buffers) |
| `internal/benchmark/` | Corpus loader/evaluator/metrics (precision/recall/FPR/RuleFPStat) |
| `internal/realworld/` | Profile compliance evaluator (14 environment profiles) |
| `testdata/benchmark_corpus/` | 122 contract cases (benign/malicious/suspicious/edge/partial) |
| `testdata/realworld_corpus/profiles/` | 14 profiles incl. `realistic-messy-host` (FP regression profile) |
| `testdata/fixtures/` | 14 golden fixture trees (clean_debian, compromised_cron, preload_rootkit, …) |
| `docs/` | RULES.md (rule authoring + schemas), TESTING.md, BUILDING.md, ENGINES.md, this file |
| `AGENTS.md` | Binding engineering rules (read it before changing anything) |

---

## 4. Detection inventory

### 4.1 Script heuristics (internal/scanner/heuristics.go)
17 compiled regex families, each double-gated by a byte-token prefilter:
`Script_Reverse_Shell_Interactive` (90), `Script_OpenSSL_Reverse_Shell` (95),
`Script_Netcat_Reverse_Shell` (90, single-line bridges), `Script_Socat_Reverse_Shell` (90),
`Script_Reverse_Shell_Inline` (85), `Webshell_PHP_Generic_Backdoor` (90),
`Script_Webshell_Traits` (70), `Script_Download_And_Execute` (65),
`Script_Python_Ransomware_Encryptor` (95), `Script_Data_Exfiltration_Stealer` (90),
`Script_C2_Exfiltration_Server` (75), `Script_PowerShell_Encoded_Execution` (85),
`Persistence_PAM_Exec_Suspicious` (90), `Persistence_Linker_Audit_Hijack` (85,
value-inspected), `Script_Cloud_Exfiltration_Tool` (80), `Script_Process_Hiding_Procfs` (90),
`Script_Webshell_PHP_` family. Doc files (.md/.rst/.txt/dist-info) suppress non-critical
families but **critical families always fire** (droppers/webshells/exfil/linker are on the
critical list since the stealth-channel fix); verdict demotion for pure docs is the
verdict engine's job, not the detector's.

### 4.2 De-obfuscation BFS (decode.go)
Depth ≤5, ≤50 candidates, ≤20 matches, 400ms wall-clock, 32MB decompression cap,
memory-budget aware. Layers: gzip/zlib/bzip2, whole-buffer + embedded base64
(Std/RawStd/URL/RawURL with strict validation + **assignment-prefix retry** for
`key=<b64>` staging), hex + `\xHH` runs, rev (echo/printf/heredoc/python-slice),
rot13, python dynamic decoders, `base64 -d` pipes, shell de-quote (`b'a's'h`, empty
quote pairs, backslash stripping), **UTF-16LE PowerShell** collapse, **single-byte XOR
brute-force** (sample-filtered, printable+attack-token gated, ≤8KB candidates).
Decode hits become `Script_Obfuscated_Payload` with layer chain metadata, +5 score,
ALERT floor 90 (YARA decode floor 85).

### 4.3 Archive member scanning (archives.go)
Magic-detected (not extension): zip/jar/war, tar, tar.gz. Caps: input ≤16MB,
≤512 members, ≤8MB per member, ≤64MB total. Members re-run script heuristics;
findings embed `Archive member "name": …` attribution.

### 4.4 ELF behavioral analyzer (elf_analysis.go + elf_go.go)
Syscall-import combos (reverse shell 90, C2 listener 85, injection 90, fileless 85 —
**pkg-owned binaries exempt**), W⊕X segments 75/85, PT_GNU_STACK+X 80,
per-section Shannon entropy >7.20 → 85, UPX 75/85, corrupted e_shoff 70,
DT_RPATH/DT_RUNPATH hijack 90/65, Go pclntab capability markers (base 35, escalate 70),
C2 endpoint extraction (ip:port from .rodata) → cross-matched vs IP IOC feed
(`Network_IOC_Static_C2_Reference` 75).

### 4.5 File capabilities (filecap.go)
`security.capability` xattr decoded (v1/v2/v3 formats, verified against real
binaries): volatile/world-writable dir → `Heuristic_File_Capability_Volatile` 85,
dangerous caps (sys_admin/ptrace/bpf/dac/setuid/…) unowned →
`Heuristic_File_Capability_Dangerous` 70, other → `…_Present` 35, pkg-owned exempt.
Native-only by design (YARA cannot inspect xattrs — documented exception).

### 4.6 IOC engine (internal/ioc)
- **Hashes**: O(1) map, always ALERT 100 (high-confidence by nature)
- **Path patterns**: YAML regex list, first match
- **IPs/CIDRs**: `.ips` files; high-confidence 90/ALERT, else 75/WARNING; RFC1918 special-IP gating
- **Domains**: `.domains` files, dot-boundary + subdomain matching, TLD-alphabetic gate,
  content scanning (`Script_Known_Bad_Domain_Reference` 70/90)
- **TLSH fuzzy**: `.tlsh` baseline, distance ≤30 → `Fuzzy_Similarity_Match` 85 ALERT,
  ≤60 → 60 WARNING; fileData-based (oversize stream files skip deliberately)
- **Known-benign**: path regex + `owner_matches_name_uid` (capture-group UID must equal
  file owner — fail-closed) + `executable_only`/`non_executable_only` qualifiers;
  go-build suppression requires canonical `bNNN/exe` layout for executables
  (anti-masquerading)
- **Allowlist**: SHA256 operator allowlist suppresses all heuristics

### 4.7 Package grounding (pkgdb)
dpkg md5sums/diversions, apk, pacman, rpm (sqlite/ndb/bdb via go-rpmdb).
Digest storage: system-binary paths + /boot resident (400k entry cap);
`/usr/share` via **lazy per-package md5sums loading** (zero resident cost).
`CheckTrojanedPackageBinary` covers bin/sbin/lib/libexec/boot/usr/share;
`/etc` deliberately excluded (admin-edited conffiles would false-alert).

---

## 5. Live triage modules

| Module | Key checks |
|---|---|
| **process** | Two-pass hidden-PID sweep (`os.ReadDir` vs raw `Fstatat` probes, 16-64 workers), memfd/fileless exec (ELF-magic verified), anonymous RWX injection (JIT/allowlist-aware), masquerading (comm vs exe vs cmdline), root-writable exe, reverse-shell stdio, container cap abuse, environ hooks (LD_PRELOAD/AUDIT, HISTFILE=/dev/null, C2 agent markers), deleted-exe tiering |
| **persistence** | cron (`/etc/crontab`, `anacrontab`, cron.{d,hourly,…}, spools, at), systemd (units/sockets/generators incl. `/run/systemd/generator*` derived-state gating, user units, wants/requires, masked, volatile-target generators ALERT 90), ssh (authorized_keys forced-command/UID-0/nologin, sshd_config PermitRootLogin/AuthorizedKeysCommand), profiles (system+user, LD_PRELOAD, PATH temp, alias hijack), loader (`ld.so.preload` any-content WARNING, temp lib ALERT, `ld.so.conf.d`), pam (pam_exec volatile ALERT 85, unowned modules), hooks (rc.local, init.d, rc*.d, udev RUN=, sudoers NOPASSWD/!authenticate, MOTD, apt hooks, XDG autostart, binfmt_misc), **extended vectors**: D-Bus activation (unowned NOTICE 40 + Exec analysis), polkit (unowned NOTICE, `polkit.spawn` volatile ALERT 85 / else WARNING 60), NM dispatcher + DHCP hooks (NOTICE + content), GRUB (`init=`/`rd.break` ALERT 90, unowned boot scripts NOTICE), initramfs hooks, hosts-file security-vendor blackholing (ALERT 85), nsswitch exotic modules (WARNING 65), firewall persistence (NOTICE + content), `~/.ssh/config` ProxyCommand + `~/.ssh/rc` (NOTICE 40 + content), anacrontab |
| **users** | extra UID 0 (ALERT 95 w/ empty shadow or keys), duplicate UIDs, shadow hygiene (empty pw WARNING 75), sudo/wheel/docker/lxd group posture, login.defs UID_MIN |
| **network** | socket-inode→PID map, `/proc/net/{tcp,tcp6,udp,raw,packet}`; IP-IOC on live connections, outbound interactive shell ALERT 95, raw sockets vs allowlist, loopback INFO |
| **kernel** | two-pass hidden-LKM (`/proc/modules` vs `/sys/module` live-state), **kallsyms three-way DKOM reconciliation** (ALERT — module symbols present while absent from both lists), 18 taint bits, modprobe `install=` hooks, eBPF tracefs kprobe/uprobe sensitive-symbol watch + bpffs hidden/suspicious objects; `--proc-root`/`--sys-root` flags enable all of this against cold mounts |
| **container** | runtime detection, docker/containerd/podman socket perms (world-writable ALERT 85, mounted-in-container ALERT 90), container-host posture scoring |
| **filesystem** | the walker pipeline itself (see §2) |

---

## 6. Scoring & verdict system

- Per-rule scores: hardcoded ints or YARA meta; ~40 configurable overrides in config
- Per-file display score = max rule + 5×(extra rules, cap +15) + 10 entropy bonus (gated)
- **Evidence strength**: StrengthDirect / Corroborated / Contextual / Incomplete —
  set by registry metadata + context profiles (`ClassifyContextProfile`: vendor_app_tree,
  doc_metadata, historical_artifact, package_test, container_namespace → demotions;
  hash IOCs and StrengthDirect ALERTs never demote)
- **Consolidation**: `ConsolidateSignals` — ALERT requires strong+strong, IOC, or
  high-confidence primitive; lone static anomalies stay SUSPICIOUS
- **Correlation**: cross-domain (path/hash/PID/socket) — ≥2 distinct mechanisms → MALICIOUS
- **Scan verdict** (`events.ComputeVerdict`): high-confidence ALERT (StrengthDirect/IOC/
  metadata) → **COMPROMISED**; any strong ALERT → SUSPICIOUS; strong WARNING → SUSPICIOUS;
  **NeutralWarningRules** (15 config-deviation rules) alone keep CLEAN below the notices
  threshold; `DefaultWeakRules` never escalate verdicts; notices ≥ threshold → SUSPICIOUS
- **FP-accuracy posture** (Phase 5, measured): lone-unowned persistence checks are NOTICE 40;
  binary content never line-scanned; key/cert entropy skipped; regexes single-line bridged;
  YARA linker rule requires assignment/write context

---

## 7. Output surfaces & design system

- **TUI "Flight Deck"** (Bubbletea, 60 FPS → 8 FPS idle saver): carded elevated panes,
  luminous active rail, per-module Aurora mini-meters, segmented progress with comet,
  braille distribution ring, telemetry HUD with sparkline, 5-tab dossier (Assessment/
  Artifact/Hex/MITRE/Remediation), overlay system (toasts fade 600ms; palette + quit
  modal over live frame — never wipe), real textinput command palette, expandable feed
  rows, mouse + OSC 52 yank + OSC 8 links, `--no-anim`/NO_COLOR/ASCII parity
- **Plain ANSI**: rounded-border finding cards keyed to canonical palette, executive
  risk-assessment verdict block with `[P1]` actions, OSC 8 file links, COLUMNS-aware wrap
- **HTML dossier**: single self-contained file, strict CSP nonces, DOM-safe vanilla JS,
  glass/Aurora aesthetic, donut + kill-chain + timeline + canvas topology with
  depth-of-field, sortable findings table (sticky head, 150ms debounce), MITRE heat
  matrix, slide-over dossier drawer, light/dark + print stylesheets
- **NDJSON**: streaming per-finding events for SIEM ingestion
- **Design system**: "Aurora Command Deck" — calm surfaces, threats loud; tokens in
  `theme.go` + `report/palette.go` (canonical registry: slate INFO, sky NOTICE, mint SAFE,
  amber WARNING, rose ALERT + Aurora ramp `#0E7490→#22D3EE→#E0FEFF`); motion spec
  120/200/300/600ms ease-out-quart; DESIGN.md is the source of truth

---

## 8. CLI

```
aether                       # interactive Flight Deck (TTY)
aether scan /path            # targeted filesystem scan
aether scan --quick|--full   # module profiles (default paths vs everything)
aether scan --root /mnt/img  # cold-mount/offline forensic mode
aether scan --proc-root P --sys-root S --root /mnt/img   # offline kernel reconciliation
aether scan --json-out f.ndjson --html-out r.html --plain
aether scan --baseline-out b.json   # snapshot
aether scan --baseline b.json       # delta hunt (unchanged WARNING/NOTICE → INFO)
aether scan --modules process,persistence,kernel --max-filesize --threads --nice
aether doctor               # environment diagnostics
aether ack /path --reason   # cryptographic acknowledgement (FP suppression)
aether rules validate|import|intel import|list
aether setup|update|version|demo
```
Config: `~/.config/aether/config.yaml` → `/etc/aether/config.yaml` (~40 score overrides,
TempDirs, allowlists, weak/neutral rule lists, limits).

---

## 9. Test & verification infrastructure

1. **Unit tests**: every detector has positive + benign-negative pairs (incl. evasion
   variants: tail/middle-of-file, NUL-padding, binary-extension, parameterized shells)
2. **Golden fixture suite**: 14 trees (`testdata/fixtures/`) asserting verdict + rules +
   counters + read-only guarantee + host confinement
3. **Contract corpus**: 122 cases (`testdata/benchmark_corpus`) — loader pairs
   `*.contract.json` (one case per directory!) with fixture content; categories
   BENIGN/MALICIOUS/SUSPICIOUS/EDGE/PARTIAL; **zero-FP invariant on benign + recall ≥95%
   + precision ≥95% CI gate** (`test/benchmark`)
4. **Realworld profiles**: 14 environment profiles (`testdata/realworld_corpus/profiles`,
   each = `profile_manifest.json` + `rootfs/` + optional synthetic `proc/`) asserting
   posture, alert/warning ceilings, forbidden rules; `realistic-messy-host` is the FP
   regression profile (mirrors measured stock-host false positives — must stay ≤ NOTICE)
5. **Race + scale**: `go test -race`, `TestRealWorldScaleAndMemory` (100k files, memory
   budget, throughput)
6. **Determinism**: 10-run byte-identical JSON output test

---

## 10. Conventions & invariants (binding — AGENTS.md)

1. Forensic read-only everywhere; safeopen primitives for persistent files; bounded
   buffers for pseudofs
2. Never execute sample content; never write to inspected paths
3. Dual-engine consistency for content rules (native regex + YARA) — exceptions must be
   documented (filecap is native-only: YARA cannot read xattrs)
4. **Every rule name must be registered** (`internal/report/rule_metadata.go`,
   `mustRegister` fails fast) with Title/Why/MITRE/Remediation
5. HTML: no `innerHTML`, nonce'd scripts, zero external requests (CI-tested)
6. UI colors only from `theme.go`/`report/palette.go` tokens — raw severity hexes in
   surface code are a regression
7. `go test ./...` must be 100% green before any commit; race-clean on changed paths
8. Truthful verification: never fabricate test results; report genuine numbers
9. Known-benign suppression must be fail-closed (owner verification, canonical layouts)
10. `/etc` is never digest-checked (conffile edits are normal admin behavior)

---

## 11. Honest gaps (as of 2026-11-22)

1. **Signature breadth**: 25 embedded YARA rules + small builtin intel vs THOR/ClamAV's
   thousands — recall grows via operator feeds (`rules import`, `.domains`, `.tlsh`,
   `.ips`); docs/RULES.md documents Neo23x0/YARA-Forge acquisition
2. **Synthetic corpus**: 122 cases are hand-built; no field-telemetry benchmark yet
3. **Linux-only** (no PE/Mach-O parsing; Windows/macOS out of scope)
4. **Cross-line regex bridges**: netcat fixed; other multi-line regexes
   (e.g. `reDataExfiltration` 1000-char bridges) deserve the same treatment
5. **No remote management** (by design — agentless triage; not a Wazuh/Sentinel replacement)
6. python-urlopen-pipe installer shape is an accepted false negative (documented in corpus)

## 12. Roadmap candidates (priority order)

1. Curated community-ruleset starter pack + `rules update` automation (recall breadth)
2. Cross-line regex audit for remaining bridges (FP)
3. Nightly host FP-count trend automation (accuracy tracking over time)
4. Real-world telemetry corpus collection (accuracy evidence)
5. Optional server mode (fleet aggregation) — only if product direction wants it

---

## 13. How to extend (lifecycles)

**New content rule**: add regex + token gate in `heuristics.go` (mirror the token list
pattern) → YARA rule in `embedded_rules.go` (same semantics) → `mustRegister` in
`rule_metadata.go` (Title/Why/MITRE/Remediation) → config score override → unit tests
(positive + benign negative) → corpus contract case if it's a new family.

**New persistence check**: follow `extended.go` pattern — `SafeReadRegularFile` /
`readTextForCommandAudit` (binary gate!), `scanLines`, `CheckSuspiciousCommand`,
`ConsolidateSignals`; register in `persistence.go` checks list; own-lone-existence
signals default NOTICE 40 (WARNING needs a content signal); add rule to
`DefaultNeutralWarningRules` if config-deviation class; register metadata; add fixture.

**New corpus case**: one directory per case under the right category, payload file +
`<name>.contract.json` (fields: id/name/category/subcategory/target_path/is_package_owned/
expected{verdict, allowed_severities, evidence_strength, min_confidence, expected_rules}).
Mind the verdict demotion rules when picking expectations (doc suffixes, vendor trees).

**New UI element**: tokens from `theme.go`/`palette.go` only; motion on the 60 FPS tick
(state-driven, `--no-anim`/NO_COLOR parity required); mouse geometry must mirror the
rendered view (see `mouse_test.go` pattern); NoColor/ASCII twin required.

---

## 14. Verified performance claims (safe to state publicly)

- 100% static, read-only, forensically clean (`O_NOATIME`), zero outbound traffic
- ~11 MB static binary, no dependencies, air-gapped
- 33,000+ files/sec sustained (100k-file scale benchmark, memory-budgeted <300MB)
- 26 test packages, 100% green, race-clean, deterministic output (10-run byte-identical)
- 122-case contract corpus, CI-gated precision/recall, per-rule FP report card
- Measured false-warning reduction: 28 → 2 warnings (−93%) on a stock Kali `/etc` scan
- Dual YARA-X engine (Rust + pure-Go fallback) with tested verdict parity
- kallsyms three-way DKOM rootkit reconciliation (Velociraptor-tier check)
- 4-distro package grounding with lazy digest verification

**Do NOT claim**: parity with THOR's signature breadth, Windows/macOS support, or
production-field history — the tool is new; frame it as methodology-rigorous and
invite community validation.
