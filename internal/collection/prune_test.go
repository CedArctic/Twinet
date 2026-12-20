package collection

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func makeFinishedSession(t *testing.T, s *Store, status, reason string) Metadata {
	t.Helper()
	r, err := s.Start(Metadata{Lab: "lab", Group: "g1", AS: 3, Actor: "a1", AuthMethod: "ticket", Gateway: "gw"})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Add("output", []byte("hello"), nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(status, reason, 0); err != nil {
		t.Fatal(err)
	}
	m, err := ReadMetadata(s.Directory(), r.ID())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func writeUploadAck(t *testing.T, root string, m Metadata, hash string, offset int64, verifiedAt time.Time) {
	t.Helper()
	dir, err := sessionDir(root, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(UploadAck{
		URL:        "https://collector.example",
		Hash:       hash,
		Offset:     offset,
		VerifiedAt: verifiedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "uploaded.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPruneSafetyAndDelay(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	base := time.Now().UTC()
	delay := 4 * time.Hour

	// 1. No uploaded.json -> never deleted.
	noAck := makeFinishedSession(t, s, "complete", "")

	// 2. Hash mismatch -> never deleted.
	badHash := makeFinishedSession(t, s, "complete", "")
	writeUploadAck(t, dir, badHash, "0000000000000000000000000000000000000000000000000000000000000000", badHash.Bytes, base)

	// 3. Size/offset mismatch -> never deleted.
	badSize := makeFinishedSession(t, s, "complete", "")
	writeUploadAck(t, dir, badSize, badSize.SHA256, badSize.Bytes-1, base)

	// 4. Interrupted session with no executions-cleaned -> never deleted.
	interrupted := makeFinishedSession(t, s, "incomplete", interruptedReason)
	writeUploadAck(t, dir, interrupted, interrupted.SHA256, interrupted.Bytes, base)

	// 5. Verified session, eligible only after delay.
	ready := makeFinishedSession(t, s, "complete", "")
	writeUploadAck(t, dir, ready, ready.SHA256, ready.Bytes, base)

	// 6. Refused session, verified -> eligible after delay.
	refused := makeFinishedSession(t, s, "refused", "no hook")
	writeUploadAck(t, dir, refused, refused.SHA256, refused.Bytes, base)

	usedBefore := s.used.Load()

	// Before delay: nothing deleted.
	pruned, _, err := s.Prune(base.Add(delay-time.Second), delay)
	if err != nil || pruned != 0 {
		t.Fatalf("pruned before delay=%d err=%v, want 0", pruned, err)
	}

	// After delay: only ready and refused deleted.
	pruned, freed, err := s.Prune(base.Add(delay+time.Second), delay)
	if err != nil {
		t.Fatal(err)
	}
	if pruned != 2 {
		t.Fatalf("pruned=%d, want 2", pruned)
	}
	if freed != ready.Bytes+refused.Bytes {
		t.Fatalf("freed=%d, want %d", freed, ready.Bytes+refused.Bytes)
	}
	if gotUsed := s.used.Load(); gotUsed != usedBefore-freed {
		t.Fatalf("store used=%d, want %d", gotUsed, usedBefore-freed)
	}

	// Unsafe sessions must still exist.
	for _, keep := range []Metadata{noAck, badHash, badSize, interrupted} {
		if _, err := ReadMetadata(dir, keep.ID); err != nil {
			t.Fatalf("expected session %s to be retained, got %v", keep.ID, err)
		}
	}

	// Once executions-cleaned is written, interrupted session is pruned only after delay from cleanup.
	intDir, _ := sessionDir(dir, interrupted.ID)
	cleanedPath := filepath.Join(intDir, "executions-cleaned")
	if err := os.WriteFile(cleanedPath, []byte("cleaned\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanedAt := base.Add(2 * time.Hour)
	if err := os.Chtimes(cleanedPath, cleanedAt, cleanedAt); err != nil {
		t.Fatal(err)
	}
	if pruned, _, err := s.Prune(cleanedAt.Add(delay-time.Second), delay); err != nil || pruned != 0 {
		t.Fatalf("interrupted session pruned too early: pruned=%d err=%v", pruned, err)
	}
	if pruned, _, err := s.Prune(cleanedAt.Add(delay+time.Second), delay); err != nil || pruned != 1 {
		t.Fatalf("interrupted session not pruned after delay: pruned=%d err=%v", pruned, err)
	}
}
