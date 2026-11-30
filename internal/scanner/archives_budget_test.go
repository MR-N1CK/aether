package scanner

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"aether/internal/config"
)

func TestArchiveMemberExtractionUsesSharedMemoryBudget(t *testing.T) {
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	member, err := zw.Create("payload.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := member.Write([]byte(strings.Repeat("A", 1<<20))); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	budget := NewMemoryBudget(512 << 10)
	_, err = scanArchiveMembers(context.Background(), budget, "/tmp/archive.zip", archive.Bytes(), config.NewDefaultConfig(), nil)
	if err == nil || !strings.Contains(err.Error(), "exceeds total memory budget") {
		t.Fatalf("expected oversized member reservation to fail against budget, got %v", err)
	}
	if used := budget.Used(); used != 0 {
		t.Fatalf("archive budget leaked %d bytes", used)
	}
}

func TestNestedBufferReservationDoesNotWaitOnHeldFileBuffer(t *testing.T) {
	budget := NewMemoryBudget(1 << 20)
	base, baseCapacity, err := budget.Acquire(context.Background(), 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	defer budget.Release(base, baseCapacity)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, _, err := budget.TryAcquire(ctx, 1<<20); err == nil {
		t.Fatal("nested reservation should fail immediately while the worker holds the budget")
	}
}

func TestArchiveCancellationChecksumAndForgedDirectoryLimits(t *testing.T) {
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	member, err := zw.CreateHeader(&zip.FileHeader{Name: "member.txt", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := member.Write([]byte("ordinary inert member")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	data := archive.Bytes()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := scanArchiveMembers(ctx, NewMemoryBudget(1<<20), "/archive.zip", data, config.NewDefaultConfig(), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled archive returned %v", err)
	}
	corrupt := append([]byte(nil), data...)
	memberOffset := bytes.Index(corrupt, []byte("ordinary inert member"))
	if memberOffset < 0 {
		t.Fatal("stored test member missing")
	}
	corrupt[memberOffset] ^= 0x01
	if _, err := scanArchiveMembers(context.Background(), NewMemoryBudget(1<<20), "/archive.zip", corrupt, config.NewDefaultConfig(), nil); err == nil {
		t.Fatal("member checksum failure was silently ignored")
	}
	forged := append([]byte(nil), data...)
	eocd := bytes.LastIndex(forged, []byte{'P', 'K', 5, 6})
	binary.LittleEndian.PutUint16(forged[eocd+10:eocd+12], maxArchiveEntries+1)
	if _, err := boundedZIPEntryCount(forged); err == nil {
		t.Fatal("forged entry count was accepted")
	}
}
