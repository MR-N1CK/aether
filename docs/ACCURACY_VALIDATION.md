# Accuracy validation and interpretation

Aether is a point-in-time Linux compromise-assessment scanner. Synthetic fixture
success does not establish independent real-world detection accuracy, and a scan
without findings does not prove that a host is uncompromised.

## Evaluation boundaries

The component corpus adapter receives bytes, paths, file metadata, package
reference information, optional proc snapshots, and explicit collection errors.
Expected verdicts, categories, and expected corroboration are available only to
evaluation code. Changing those labels must not change detector output.

The IOC scenario uses the fixed feed in `testdata/benchmark_intel/known_hashes.txt`.
The non-executable documentation scenario includes an independent package SHA-256
reference. The permission scenario supplies `inspection_error` as a simulated
collector failure. These are explicit environmental inputs, not measured live
permission or package-manager checks. No fixture code is executed.

The adapter remains a component harness: some persistence and runtime scenarios
use static emulation. It does not establish production CLI, privilege, filesystem
race, or unseen-malware accuracy. End-to-end and unseen-corpus evaluation remain
separate work. Do not use this corpus to claim parity with commercial tools.

## Result semantics

- Severity labels use an explicit urgency ordering rather than string comparison.
- Exact malicious hash matches survive filename, package, and false-positive filters.
- Package ownership is `owned_unverified` until an available digest is checked.
  A content signature alone does not prove a package digest mismatch.
- Direct content in unverified documentation or test assets remains reviewable.
  Executable documentation filenames do not receive inert-document treatment.
- Signature errors, failed rules, hash-only inspection, size limits, timeouts,
  and collection errors limit the conclusion. A zero-file scan reports 0% file
  coverage; it cannot establish 100% inspection.
- Undefined precision, recall, false-positive rate, and category metrics have
  explicit validity flags. Empty evaluations do not report perfect scores.

## Reproduction

```sh
go test ./test/benchmark/... -count=1
AETHER_BENCHMARK_REPORT=/tmp/aether-benchmark.json go test ./test/benchmark -run '^TestRunDetectionBenchmark$' -count=1 -v
AETHER_VALIDATION_REPORT=/tmp/aether-validation.json go test ./test/realworld -run '^TestGenerateValidationSummary$' -count=1 -v
```

Profile tests inspect disposable fixture copies. The generated summary records
collected counts, elapsed time, and sampled test-process RSS. RSS includes the
test runtime and is not a standalone scanner measurement. Checks not performed
by the summary generator are null. Subsystem durations not collected are zero
and must not be interpreted as measured zero-cost work. The generator writes to
a temporary directory unless an output path is explicitly supplied.

Profile compliance checks the existing fixture manifests through a component
harness. Its assessment explicitly supplies privilege gaps for the restricted
profile; it does not exercise the production scan-to-assessment coverage path
for every profile. Some proc snapshots lack the links required for full process
inspection, so recorded inspected-process counts can be zero. A compliant or
`SAFE` fixture result is not proof of complete host or process coverage.

For release decisions, run `go test ./...`, vet, focused race checks, and native
YARA-X parity checks where that engine is provisioned. Keep the exact revision,
engine, ruleset, configuration, corpus, privilege level, and hardware with results.
Independent evaluation requires held-out samples and representative benign hosts;
report class-specific recall, false alarms, unknowns, and inspection limits.
