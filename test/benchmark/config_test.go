package benchmark_test

import (
	"path/filepath"

	"aether/internal/benchmark"
	"aether/internal/config"
)

// corpusConfig supplies a fixed reference feed independently of case labels.
// Changing a fixture's bytes must invalidate its exact-hash match.
func corpusConfig() *config.Config {
	cfg := config.NewDefaultConfig()
	cfg.Scan.IOCDir = filepath.Join(benchmark.GetCorpusRoot(), "..", "benchmark_intel")
	return cfg
}
