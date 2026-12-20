package collection

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// DefaultPruneDelay is how long a finalized, collector-verified (and, if
// interrupted, cleaned up) session stays in the local spool before deletion.
const DefaultPruneDelay = 4 * time.Hour

// InterruptedReason is the reason recovery writes on a session the gateway
// didn't finalize. Prune and RecoverExecutions both match on it: if they
// disagreed, a crashed session could be pruned before its leftover device
// shells were cleaned up.
const InterruptedReason = "gateway stopped before session was finalized"

// ExecutionsCleanedFile marks an interrupted session whose leftover device
// shells RecoverExecutions has dealt with.
const ExecutionsCleanedFile = "executions-cleaned"

// Prune removes sessions from the local spool strictly after delay has elapsed
// since all of the following became true:
//   - the session is finalized (status != "recording", ended != nil, SHA256 set);
//   - uploaded.json exists and matches both the final SHA-256 and final byte size;
//   - if interrupted by a gateway crash, executions-cleaned exists.
//
// When any check fails or is uncertain, the session is retained.
func (s *Store) Prune(now time.Time, delay time.Duration) (int, int64, error) {
	if delay < 0 {
		return 0, 0, nil
	}
	metas, err := List(s.options.Dir)
	if err != nil {
		return 0, 0, err
	}
	var (
		pruned     int
		freedBytes int64
		errs       error
	)
	for _, m := range metas {
		if m.Status == "recording" || m.Ended == nil || m.SHA256 == "" || m.Bytes < 0 {
			continue
		}
		if s.isActive(m.ID) {
			continue
		}
		dir, err := sessionDir(s.options.Dir, m.ID)
		if err != nil {
			continue
		}

		ackPath := filepath.Join(dir, "uploaded.json")
		ackStat, err := os.Stat(ackPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				errs = errors.Join(errs, fmt.Errorf("session %s stat uploaded.json: %w", m.ID, err))
			}
			continue
		}
		rawAck, err := os.ReadFile(ackPath)
		if err != nil {
			errs = errors.Join(errs, fmt.Errorf("session %s read uploaded.json: %w", m.ID, err))
			continue
		}
		var ack UploadAck
		if err := json.Unmarshal(rawAck, &ack); err != nil {
			errs = errors.Join(errs, fmt.Errorf("session %s parse uploaded.json: %w", m.ID, err))
			continue
		}
		if ack.URL == "" || ack.Hash == "" || ack.Hash != m.SHA256 || ack.Offset != m.Bytes {
			continue
		}

		eventsStat, err := os.Stat(filepath.Join(dir, "events.jsonl"))
		if err != nil || eventsStat.Size() != m.Bytes {
			continue
		}

		readyAt := *m.Ended
		verifiedAt := ack.VerifiedAt
		if verifiedAt.IsZero() {
			verifiedAt = ackStat.ModTime()
		}
		if verifiedAt.After(readyAt) {
			readyAt = verifiedAt
		}

		if m.Status == "incomplete" && m.Reason == InterruptedReason {
			cleanedStat, err := os.Stat(filepath.Join(dir, ExecutionsCleanedFile))
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					errs = errors.Join(errs, fmt.Errorf("session %s stat executions-cleaned: %w", m.ID, err))
				}
				continue
			}
			if cleanedStat.ModTime().After(readyAt) {
				readyAt = cleanedStat.ModTime()
			}
		}

		if now.Sub(readyAt) < delay {
			continue
		}
		if s.isActive(m.ID) {
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			errs = errors.Join(errs, fmt.Errorf("session %s remove: %w", m.ID, err))
			continue
		}
		s.used.Add(-eventsStat.Size())
		pruned++
		freedBytes += eventsStat.Size()
	}
	return pruned, freedBytes, errs
}

func (s *Store) isActive(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.active[id]
	return ok
}
