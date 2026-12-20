package agent

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultExecLogPath is where twinetd appends start/end JSONL lines for
	// every /v1/exec, /v1/exec/batch item, and /v1/attach call.
	DefaultExecLogPath = "/var/log/twinet/exec.jsonl"

	execLogSchemaVersion = 1
	execLogTimeFormat    = "2006-01-02T15:04:05.000000000Z"
	maxExecLogLabelLen   = 64
)

type execLogStartEvent struct {
	V           int      `json:"v"`
	TS          string   `json:"ts"`
	Event       string   `json:"event"`
	Op          string   `json:"op"`
	Caller      string   `json:"caller"`
	ActorKind   string   `json:"actor_kind,omitempty"`
	Component   string   `json:"component,omitempty"`
	Lab         string   `json:"lab,omitempty"`
	Container   string   `json:"container"`
	Argv        []string `json:"argv"`
	ExecutionID string   `json:"execution_id"`
}

type execLogEndEvent struct {
	V           int    `json:"v"`
	TS          string `json:"ts"`
	Event       string `json:"event"`
	ExecutionID string `json:"execution_id"`
	ExitCode    int    `json:"exit_code"`
	DurationMS  int64  `json:"duration_ms"`
	Error       string `json:"error,omitempty"`
}

// execLog appends one JSON object per line to a file opened with O_APPEND so
// concurrent writes never interleave. Reopen swaps the descriptor atomically
// after opening the new path so logrotate never loses entries on failure.
type execLog struct {
	mu   sync.Mutex
	path string
	file *os.File
}

func openExecLogFile(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
}

func openExecLog(path string) (*execLog, error) {
	file, err := openExecLogFile(path)
	if err != nil {
		return nil, err
	}
	return &execLog{path: path, file: file}, nil
}

// Reopen opens the configured log path again and replaces the active file
// descriptor. It is called on SIGHUP to cooperate with logrotate.
func (l *execLog) Reopen() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	next, err := openExecLogFile(l.path)
	if err != nil {
		return err
	}
	prev := l.file
	l.file = next
	if prev != nil {
		_ = prev.Close()
	}
	return nil
}

func (l *execLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

func (l *execLog) write(entry any) error {
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return errors.New("exec log is closed")
	}
	n, err := l.file.Write(line)
	if err == nil && n != len(line) {
		return io.ErrShortWrite
	}
	return err
}

func (s *Server) logExecStart(event execLogStartEvent) {
	if s.execLog == nil {
		return
	}
	event.V = execLogSchemaVersion
	event.TS = s.execLogNow().UTC().Format(execLogTimeFormat)
	event.Event = "start"
	event.ActorKind = boundedEventText(strings.TrimSpace(event.ActorKind), maxExecLogLabelLen)
	event.Component = boundedEventText(strings.TrimSpace(event.Component), maxExecLogLabelLen)
	if err := s.execLog.write(event); err != nil {
		slog.Error("exec log write failed",
			"path", s.execLog.path, "event", "start",
			"execution_id", event.ExecutionID, "err", err)
	}
}

func (s *Server) logExecEnd(executionID string, exitCode int, duration time.Duration, errMsg string) {
	if s.execLog == nil {
		return
	}
	event := execLogEndEvent{
		V:           execLogSchemaVersion,
		TS:          s.execLogNow().UTC().Format(execLogTimeFormat),
		Event:       "end",
		ExecutionID: executionID,
		ExitCode:    exitCode,
		DurationMS:  duration.Milliseconds(),
	}
	if errMsg != "" {
		event.Error = boundedEventText(errMsg, maxEventDetail)
	}
	if err := s.execLog.write(event); err != nil {
		slog.Error("exec log write failed",
			"path", s.execLog.path, "event", "end",
			"execution_id", executionID, "err", err)
	}
}

func (s *Server) execLogNow() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *Server) closeExecLog() error {
	if s.execLog == nil {
		return nil
	}
	return s.execLog.Close()
}

// execCallerOf returns the trusted caller identity for the exec log. It reads
// only the verified client certificate's Common Name (or the authenticated
// principal populated by authorize in explicit loopback development mode).
func execCallerOf(r *http.Request) string {
	if r != nil && r.TLS != nil && len(r.TLS.PeerCertificates) > 0 && len(r.TLS.VerifiedChains) > 0 {
		return r.TLS.PeerCertificates[0].Subject.CommonName
	}
	if principal, ok := principalOf(r); ok {
		return principal.Name
	}
	return ""
}
