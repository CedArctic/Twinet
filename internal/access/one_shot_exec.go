package access

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/HongyuHe/twinet/internal/collection"
	"github.com/HongyuHe/twinet/internal/terminal"
)

const (
	oneShotExecPath        = "/v1/exec"
	oneShotOutputCap       = 1 << 20 // 1 MiB combined stdout+stderr in NDJSON stream
	oneShotChunkSize       = 16 << 10
	oneShotMaxRequestBytes = 1 << 20
	oneShotMinTimeoutS     = 1
	oneShotMaxTimeoutS     = 60
)

type oneShotExecRequest struct {
	Ticket   string   `json:"ticket"`
	Argv     []string `json:"argv"`
	TimeoutS int      `json:"timeout_s"`
}

type oneShotStartedEvent struct {
	Type        string `json:"type"`
	ShellID     string `json:"shell_id"`
	ExecutionID string `json:"execution_id"`
}

type oneShotOutputEvent struct {
	Type string `json:"type"`
	Data string `json:"data"`
}

type oneShotExitEvent struct {
	Type       string `json:"type"`
	Code       int    `json:"code"`
	Status     string `json:"status"`
	Dropped    int64  `json:"dropped"`
	DurationMS int64  `json:"duration_ms"`
}

// argvSHA256 computes the lowercase hex SHA-256 of the compact JSON-encoded
// argv array without HTML escaping so Go and Python agree for commands
// containing <, >, or &.
// argvSHA256 hashes each argument's bytes followed by one NUL byte
// (workspace-interfaces.md, "The argv hash"). Arguments can't contain NUL, so
// the encoding is unambiguous, and unlike JSON it doesn't depend on the
// encoder: Go's and Python's json disagree on non-ASCII text, DEL and U+2028.
func argvSHA256(argv []string) (string, error) {
	h := sha256.New()
	for _, a := range argv {
		if strings.IndexByte(a, 0) >= 0 {
			return "", errors.New("argument contains a NUL byte")
		}
		_, _ = h.Write([]byte(a))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// validateNonPublicListen verifies that the one-shot exec listener binds to a
// loopback or private address rather than a wildcard or public interface.
func validateNonPublicListen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid exec listen address %q: %w", addr, err)
	}
	if host == "" {
		return fmt.Errorf("exec listen address %q must bind an explicit loopback or private address", addr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil
	}
	if ip.IsUnspecified() || (!ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast()) {
		return fmt.Errorf("exec listen address %q must be loopback or private", addr)
	}
	return nil
}

// ExecHandler returns an http.Handler serving only POST /v1/exec for the
// course server's harness tool endpoint. It must be mounted on a separate,
// non-public listener from WSHandler.
func (s *Server) ExecHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(oneShotExecPath, s.handleOneShotExec)
	return mux
}

func (s *Server) handleOneShotExec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.tickets == nil {
		http.Error(w, "one-shot exec disabled", http.StatusServiceUnavailable)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, oneShotMaxRequestBytes)
	dec := json.NewDecoder(r.Body)
	var req oneShotExecRequest
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if req.Ticket == "" || len(req.Argv) == 0 || req.Argv[0] == "" {
		http.Error(w, "ticket and argv are required", http.StatusBadRequest)
		return
	}
	if req.TimeoutS < oneShotMinTimeoutS || req.TimeoutS > oneShotMaxTimeoutS {
		http.Error(w, "timeout_s must be between 1 and 60", http.StatusBadRequest)
		return
	}

	// Checks 1-4: signature, alg/iss/aud, exp/required claims, single-use jti.
	verified, err := s.tickets.Verify(req.Ticket)
	if err != nil {
		http.Error(w, ErrInvalidTicket.Error(), http.StatusUnauthorized)
		return
	}
	claims := verified.Claims
	if claims.Op != "exec" {
		s.cfg.Logger.Warn("exec ticket rejected", "reason", "op not exec", "op", claims.Op, "jti", claims.ID)
		http.Error(w, ErrInvalidTicket.Error(), http.StatusUnauthorized)
		return
	}

	// Check 5: device resolves within AS.
	deviceID, err := s.resolve(Session{AS: claims.AS}, claims.Device)
	if err != nil {
		s.cfg.Logger.Warn("exec ticket rejected", "reason", err.Error(), "as", claims.AS, "device", claims.Device, "jti", claims.ID)
		http.Error(w, ErrInvalidTicket.Error(), http.StatusUnauthorized)
		return
	}

	// Check 7: argv_sha256 matches the exact JSON-encoded argv array.
	gotHash, err := argvSHA256(req.Argv)
	if err != nil || subtle.ConstantTimeCompare([]byte(gotHash), []byte(strings.ToLower(claims.ArgvSHA256))) != 1 {
		s.cfg.Logger.Warn("exec ticket rejected", "reason", "argv_sha256 mismatch", "jti", claims.ID)
		http.Error(w, ErrInvalidTicket.Error(), http.StatusUnauthorized)
		return
	}

	// Fail closed before starting the command if recording is unavailable.
	if s.cfg.Collection == nil {
		s.cfg.Logger.Error("one-shot exec refused: recording store is not configured", "jti", claims.ID)
		http.Error(w, "recording unavailable", http.StatusServiceUnavailable)
		return
	}

	host, _ := os.Hostname()
	rec, err := s.cfg.Collection.Start(collection.Metadata{
		Lab:               s.cfg.Topology.Name,
		Group:             claims.Team,
		AS:                claims.AS,
		Actor:             claims.Subject,
		ActorKind:         claims.Kind,
		CourseSession:     claims.CourseSession,
		TicketID:          claims.ID,
		CodexThreadID:     claims.CodexThreadID,
		CodexItemID:       claims.CodexItemID,
		AuthMethod:        "ticket",
		KeyID:             vtKeyID(verified),
		RemoteAddress:     r.RemoteAddr,
		Gateway:           host,
		CaptureInput:      false,
		ShellEvents:       false,
		ApplicationEvents: false,
		TTY:               false,
		Rows:              0,
		Cols:              0,
	})
	if err != nil {
		s.cfg.Logger.Error("one-shot exec refused: cannot start recording", "error", err, "jti", claims.ID)
		http.Error(w, "recording unavailable", http.StatusServiceUnavailable)
		return
	}

	shellID := rec.ID()
	execID, err := collection.NewID()
	if err != nil {
		_ = rec.Close("incomplete", err.Error(), -1)
		http.Error(w, "recording unavailable", http.StatusServiceUnavailable)
		return
	}

	rec.Select(deviceID, execID)
	startFields := map[string]any{
		"source":       "gateway",
		"interactive":  false,
		"execution_id": execID,
	}
	if d, ok := s.cfg.Topology.Device(deviceID); ok {
		startFields["container"] = d.Container
		startFields["node"] = d.Node
	}
	if err := rec.Add("device_start", nil, startFields); err != nil {
		_ = rec.Close("incomplete", err.Error(), -1)
		http.Error(w, "recording unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := rec.Add("command_start", nil, map[string]any{
		"source":     "gateway",
		"argv":       req.Argv,
		"command_id": execID,
	}); err != nil {
		_ = rec.Close("incomplete", err.Error(), -1)
		http.Error(w, "recording unavailable", http.StatusServiceUnavailable)
		return
	}

	s.connections.Add(1)
	defer s.connections.Done()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	stream := newNDJSONStream(w)
	_ = stream.write(oneShotStartedEvent{
		Type:        "started",
		ShellID:     shellID,
		ExecutionID: execID,
	})

	execCtx, cancel := context.WithTimeout(r.Context(), time.Duration(req.TimeoutS)*time.Second)
	defer cancel()
	execCtx = terminal.WithExecutionID(execCtx, execID)
	// twinetd's exec log records who asked: the ticket's kind ("harness").
	execCtx = terminal.WithActor(execCtx, terminal.Actor{Kind: claims.Kind})

	out := &oneShotOutputSink{
		rec:    rec,
		stream: stream,
		cancel: cancel,
		cap:    oneShotOutputCap,
	}
	stdout := &oneShotWriter{sink: out, kind: "output"}
	stderr := &oneShotWriter{sink: out, kind: "stderr"}

	startedAt := time.Now()
	// Run argv verbatim with no shell wrapper and no argument re-splitting.
	code, runErr := s.cfg.Exec.Shell(execCtx, deviceID, append([]string(nil), req.Argv...),
		strings.NewReader(""), stdout, stderr, false, 0, 0)
	duration := time.Since(startedAt)

	recErr := out.getRecErr()
	dropped := out.getDropped()

	status := "completed"
	recStatus := "complete"
	recReason := "completed"
	switch {
	case errors.Is(execCtx.Err(), context.DeadlineExceeded):
		status = "timeout"
		recReason = "timeout"
	case recErr != nil:
		status = "failed"
		recStatus = "incomplete"
		recReason = recErr.Error()
	case runErr != nil:
		status = "failed"
		recStatus = "incomplete"
		recReason = runErr.Error()
	}

	if err := rec.Add("command_end", nil, map[string]any{
		"source":     "gateway",
		"command_id": execID,
		"exit_code":  code,
	}); err != nil && recErr == nil {
		recErr = err
		status = "failed"
		recStatus = "incomplete"
		recReason = err.Error()
	}
	endFields := map[string]any{"exit_code": code, "status": status}
	if recErr != nil {
		endFields["error"] = recErr.Error()
	} else if runErr != nil {
		endFields["error"] = runErr.Error()
	}
	if err := rec.Add("device_end", nil, endFields); err != nil && recErr == nil {
		status = "failed"
		recStatus = "incomplete"
		recReason = err.Error()
	}
	rec.Select("", "")
	if err := rec.Close(recStatus, recReason, code); err != nil {
		s.cfg.Logger.Error("one-shot exec recording close failed", "shell_id", shellID, "error", err)
		status = "failed"
	}

	_ = stream.write(oneShotExitEvent{
		Type:       "exit",
		Code:       code,
		Status:     status,
		Dropped:    dropped,
		DurationMS: duration.Milliseconds(),
	})
}

func vtKeyID(vt *VerifiedTicket) string {
	if vt == nil {
		return ""
	}
	return vt.KeyID
}

type ndjsonStream struct {
	mu      sync.Mutex
	w       io.Writer
	flusher http.Flusher
}

func newNDJSONStream(w http.ResponseWriter) *ndjsonStream {
	f, _ := w.(http.Flusher)
	return &ndjsonStream{w: w, flusher: f}
}

func (s *ndjsonStream) write(v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.w.Write(line)
	if s.flusher != nil {
		s.flusher.Flush()
	}
	return err
}

type oneShotOutputSink struct {
	mu      sync.Mutex
	rec     *collection.Recording
	stream  *ndjsonStream
	cancel  context.CancelFunc
	cap     int64
	sent    int64
	dropped int64
	recErr  error
}

func (o *oneShotOutputSink) write(kind string, p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		n := min(len(p), oneShotChunkSize)
		chunk := p[:n]
		p = p[n:]

		// Record first (fail closed if storage cannot keep up).
		if err := o.rec.Add(kind, chunk, nil); err != nil {
			o.mu.Lock()
			if o.recErr == nil {
				o.recErr = err
			}
			o.mu.Unlock()
			o.cancel()
			return 0, err
		}

		o.mu.Lock()
		remain := o.cap - o.sent
		var toSend []byte
		switch {
		case remain <= 0:
			o.dropped += int64(len(chunk))
		case int64(len(chunk)) <= remain:
			toSend = append([]byte(nil), chunk...)
			o.sent += int64(len(chunk))
		default:
			toSend = append([]byte(nil), chunk[:remain]...)
			o.sent += remain
			o.dropped += int64(len(chunk)) - remain
		}
		o.mu.Unlock()

		if len(toSend) > 0 {
			_ = o.stream.write(oneShotOutputEvent{
				Type: "output",
				Data: base64.StdEncoding.EncodeToString(toSend),
			})
		}
	}
	return total, nil
}

func (o *oneShotOutputSink) getDropped() int64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.dropped
}

func (o *oneShotOutputSink) getRecErr() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.recErr
}

type oneShotWriter struct {
	sink *oneShotOutputSink
	kind string
}

func (w *oneShotWriter) Write(p []byte) (int, error) {
	return w.sink.write(w.kind, p)
}
