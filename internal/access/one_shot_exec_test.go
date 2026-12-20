package access

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/HongyuHe/twinet/internal/collection"
	"github.com/HongyuHe/twinet/internal/model"
	"github.com/HongyuHe/twinet/internal/terminal"
)

type funcExecer struct {
	mu    sync.Mutex
	calls [][]string
	fn    func(ctx context.Context, deviceID string, cmd []string, stdout, stderr io.Writer) (int, error)
}

func (f *funcExecer) Shell(ctx context.Context, deviceID string, cmd []string,
	_ io.Reader, stdout, stderr io.Writer, tty bool, rows, cols int,
) (int, error) {
	if tty || rows != 0 || cols != 0 {
		return 1, errors.New("expected non-tty one-shot exec")
	}
	f.mu.Lock()
	f.calls = append(f.calls, append([]string(nil), cmd...))
	f.mu.Unlock()
	if f.fn != nil {
		return f.fn(ctx, deviceID, cmd, stdout, stderr)
	}
	return 0, nil
}

func (f *funcExecer) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *funcExecer) lastCall() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return nil
	}
	return f.calls[len(f.calls)-1]
}

type execTestEnv struct {
	server  *Server
	execSrv *httptest.Server
	wsSrv   *httptest.Server
	dir     string
	store   *collection.Store
	issuer  testIssuer
	logs    *bytes.Buffer
}

func newExecTestEnv(t *testing.T, exec Execer, withStore bool) *execTestEnv {
	t.Helper()
	dir := t.TempDir()
	var store *collection.Store
	if withStore {
		var err error
		store, err = collection.Open(collection.Options{Dir: dir})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
	}

	jwksPath := filepath.Join(dir, "jwks.json")
	iss := newTestIssuer(t, "kid-exec-1")
	writeJWKS(t, jwksPath, iss)

	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(key)

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	srv, err := New(Config{
		Topology:          twoASTopology(),
		Exec:              exec,
		HostKey:           signer,
		Collection:        store,
		ApplicationEvents: true, // ensure one-shot exec does NOT wrap argv with prepareCollectionCommand
		Logger:            logger,
		WSOrigin:          testOrigin,
		JWKSPath:          jwksPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	execSrv := httptest.NewServer(srv.ExecHandler())
	wsSrv := httptest.NewServer(srv.WSHandler())
	t.Cleanup(func() {
		execSrv.Close()
		wsSrv.Close()
		srv.connections.Wait()
	})
	return &execTestEnv{
		server:  srv,
		execSrv: execSrv,
		wsSrv:   wsSrv,
		dir:     dir,
		store:   store,
		issuer:  iss,
		logs:    &logs,
	}
}

func mustHarnessTicket(t *testing.T, iss testIssuer, jti, device string, argv []string, threadID, itemID string) string {
	t.Helper()
	sum, err := argvSHA256(argv)
	if err != nil {
		t.Fatal(err)
	}
	claims := baseClaims(time.Now().UTC(), jti, "exec", device, "")
	claims.Kind = "harness"
	claims.ArgvSHA256 = sum
	claims.CodexThreadID = threadID
	claims.CodexItemID = itemID
	return iss.signClaims(t, claims)
}

func postOneShotExec(t *testing.T, baseURL string, body any) *http.Response {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(baseURL+"/v1/exec", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

type ndjsonLine map[string]any

func readNDJSON(t *testing.T, r io.Reader) []ndjsonLine {
	t.Helper()
	var out []ndjsonLine
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var m ndjsonLine
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("invalid NDJSON line %q: %v", sc.Text(), err)
		}
		out = append(out, m)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan NDJSON: %v", err)
	}
	return out
}

func collectStreamOutput(t *testing.T, lines []ndjsonLine) []byte {
	t.Helper()
	var out []byte
	for _, line := range lines {
		if line["type"] != "output" {
			continue
		}
		s, _ := line["data"].(string)
		chunk, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("invalid base64 output chunk: %v", err)
		}
		out = append(out, chunk...)
	}
	return out
}

func TestOneShotExecArgvUnsplitAndRecordingMetadata(t *testing.T) {
	argv := []string{"sh", "-c", "echo 'a  b' | wc -c"}
	exec := &funcExecer{
		fn: func(_ context.Context, deviceID string, cmd []string, stdout, stderr io.Writer) (int, error) {
			if deviceID != model.DeviceID(3, "MSP") {
				return 1, errors.New("unexpected device " + deviceID)
			}
			_, _ = io.WriteString(stdout, "5\n")
			_, _ = io.WriteString(stderr, "warn\n")
			return 0, nil
		},
	}
	env := newExecTestEnv(t, exec, true)

	ticket := mustHarnessTicket(t, env.issuer, "jti-exec-1", "MSP", argv, "thr-123", "item-456")
	resp := postOneShotExec(t, env.execSrv.URL, map[string]any{
		"ticket":    ticket,
		"argv":      argv,
		"timeout_s": 10,
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d body=%s", resp.StatusCode, string(b))
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-ndjson") {
		t.Fatalf("Content-Type=%q, want application/x-ndjson", ct)
	}
	if !reflect.DeepEqual(exec.lastCall(), argv) {
		t.Fatalf("argv arrived modified/wrapped: got %#v want %#v", exec.lastCall(), argv)
	}

	lines := readNDJSON(t, resp.Body)
	if len(lines) < 3 {
		t.Fatalf("expected started + output + exit, got %#v", lines)
	}
	started := lines[0]
	if started["type"] != "started" {
		t.Fatalf("first event=%#v, want started", started)
	}
	shellID, _ := started["shell_id"].(string)
	execID, _ := started["execution_id"].(string)
	if shellID == "" || execID == "" {
		t.Fatalf("missing ids in started event: %#v", started)
	}
	output := string(collectStreamOutput(t, lines))
	if !strings.Contains(output, "5\n") || !strings.Contains(output, "warn\n") {
		t.Fatalf("combined output=%q, want stdout and stderr", output)
	}
	exit := lines[len(lines)-1]
	if exit["type"] != "exit" || exit["status"] != "completed" || exit["code"].(float64) != 0 || exit["dropped"].(float64) != 0 {
		t.Fatalf("exit event=%#v", exit)
	}
	if _, ok := exit["duration_ms"].(float64); !ok {
		t.Fatalf("exit missing duration_ms: %#v", exit)
	}

	// Verify exactly one finalized recording with harness + Codex metadata.
	metas, err := collection.List(env.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(metas) != 1 {
		t.Fatalf("recordings=%d, want 1", len(metas))
	}
	m := metas[0]
	if m.ID != shellID || m.Status != "complete" || m.ActorKind != "harness" ||
		m.CodexThreadID != "thr-123" || m.CodexItemID != "item-456" ||
		m.CourseSession == "" || m.TicketID != "jti-exec-1" || m.AuthMethod != "ticket" {
		t.Fatalf("unexpected recording metadata: %+v", m)
	}

	var eventTypes []string
	var cmdArgv []any
	if err := collection.ReadEvents(env.dir, m.ID, func(e collection.Event) error {
		eventTypes = append(eventTypes, e.Type)
		if e.Type == "command_start" {
			cmdArgv, _ = e.Fields["argv"].([]any)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(cmdArgv) != 3 || cmdArgv[2] != argv[2] {
		t.Fatalf("recorded command_start argv=%#v, want %#v", cmdArgv, argv)
	}
	for _, want := range []string{"device_start", "command_start", "output", "stderr", "command_end", "device_end", "session_end"} {
		found := false
		for _, got := range eventTypes {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing event %q in %v", want, eventTypes)
		}
	}
}

// The vectors come from the Python one-liner in workspace-interfaces.md
// ("The argv hash"), so the course server and the gateway agree byte for byte.
func TestArgvSHA256MatchesPythonVectors(t *testing.T) {
	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"vtysh", "-c", "show ip bgp"}, "098d06b38d4b7d4d18940b1dd5c6d4cdc54202f3d0f3b0e7532d9850a7ab7819"},
		{[]string{"grep", "café", "/etc/hosts"}, "42b94da742cc62d20ac553ec2c440b9f7d2811263f02e5d807585b6940ed463b"},
		{[]string{"echo", "a\u2028b", "\x7f"}, "169083251aebad3b6550fcaea128a56d108641f0d5b02c1dd2725dd14e5c6d64"},
		{[]string{"sh", "-c", "echo a && echo b > /dev/null"}, "98712f0a71348e83096868c39f345ab5b74ee729bc26c3b0be0624811d874be3"},
	} {
		got, err := argvSHA256(tc.argv)
		if err != nil || got != tc.want {
			t.Errorf("argvSHA256(%q) = %s, %v; want %s", tc.argv, got, err, tc.want)
		}
	}
	// Splitting an argument differently must change the hash.
	ab, _ := argvSHA256([]string{"a b"})
	aB, _ := argvSHA256([]string{"a", "b"})
	if ab == aB {
		t.Fatal(`["a b"] and ["a", "b"] hash the same`)
	}
	if _, err := argvSHA256([]string{"a\x00b"}); err == nil {
		t.Fatal("expected an error for an argument containing NUL")
	}
}

func TestOneShotExecArgvWithShellCharactersRunsUnchanged(t *testing.T) {
	argv := []string{"sh", "-c", "echo a && echo b > /dev/null"}
	claims := baseClaims(time.Now().UTC(), "jti-html", "exec", "MSP", "")
	claims.Kind = "harness"
	claims.ArgvSHA256 = "98712f0a71348e83096868c39f345ab5b74ee729bc26c3b0be0624811d874be3"
	claims.CodexThreadID = "t1"
	claims.CodexItemID = "i1"

	exec := &funcExecer{}
	env := newExecTestEnv(t, exec, true)
	resp := postOneShotExec(t, env.execSrv.URL, map[string]any{
		"ticket":    env.issuer.signClaims(t, claims),
		"argv":      argv,
		"timeout_s": 5,
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d body=%s", resp.StatusCode, string(b))
	}
	if !reflect.DeepEqual(exec.lastCall(), argv) {
		t.Fatalf("argv=%#v, want %#v", exec.lastCall(), argv)
	}
}

func TestOneShotExecRefusesMismatchedHashAndInvalidRequests(t *testing.T) {
	exec := &funcExecer{}
	env := newExecTestEnv(t, exec, true)

	// Mismatched argv_sha256 -> 401 generic error, command never runs, no recording.
	ticket := mustHarnessTicket(t, env.issuer, "jti-bad-hash", "MSP", []string{"show", "version"}, "t1", "i1")
	resp := postOneShotExec(t, env.execSrv.URL, map[string]any{
		"ticket":    ticket,
		"argv":      []string{"rm", "-rf", "/"},
		"timeout_s": 10,
	})
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(string(body)) != ErrInvalidTicket.Error() {
		t.Fatalf("hash mismatch status=%d body=%q", resp.StatusCode, string(body))
	}
	if !strings.Contains(env.logs.String(), "argv_sha256 mismatch") {
		t.Fatalf("expected detailed mismatch reason in logs, got %q", env.logs.String())
	}

	// Wrong op (attach instead of exec) -> 401.
	attachClaims := baseClaims(time.Now().UTC(), "jti-attach-op", "attach", "MSP", "")
	resp = postOneShotExec(t, env.execSrv.URL, map[string]any{
		"ticket":    env.issuer.signClaims(t, attachClaims),
		"argv":      []string{"true"},
		"timeout_s": 10,
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong op status=%d, want 401", resp.StatusCode)
	}

	// Device outside AS -> 401.
	wrongDev := mustHarnessTicket(t, env.issuer, "jti-other-as", "NYC", []string{"true"}, "t1", "i1")
	resp = postOneShotExec(t, env.execSrv.URL, map[string]any{
		"ticket":    wrongDev,
		"argv":      []string{"true"},
		"timeout_s": 10,
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong device status=%d, want 401", resp.StatusCode)
	}

	// Malformed requests (timeout out of range, missing argv) -> 400 and do not burn jti.
	goodTicket := mustHarnessTicket(t, env.issuer, "jti-after-400", "MSP", []string{"true"}, "t1", "i1")
	for _, tc := range []map[string]any{
		{"ticket": goodTicket, "argv": []string{"true"}, "timeout_s": 0},
		{"ticket": goodTicket, "argv": []string{"true"}, "timeout_s": 61},
		{"ticket": goodTicket, "argv": []string{}, "timeout_s": 5},
	} {
		resp = postOneShotExec(t, env.execSrv.URL, tc)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad request %#v status=%d, want 400", tc, resp.StatusCode)
		}
	}
	// Ticket is still usable after 400 rejections.
	resp = postOneShotExec(t, env.execSrv.URL, map[string]any{
		"ticket": goodTicket, "argv": []string{"true"}, "timeout_s": 5,
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid ticket after 400s status=%d, want 200", resp.StatusCode)
	}
	// Replaying the same ticket now fails with 401.
	resp = postOneShotExec(t, env.execSrv.URL, map[string]any{
		"ticket": goodTicket, "argv": []string{"true"}, "timeout_s": 5,
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed ticket status=%d, want 401", resp.StatusCode)
	}

	// GET is refused with 405.
	getResp, err := http.Get(env.execSrv.URL + "/v1/exec")
	if err != nil {
		t.Fatal(err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status=%d, want 405", getResp.StatusCode)
	}

	// Only the single valid call ran and created one recording.
	if exec.callCount() != 1 {
		t.Fatalf("exec calls=%d, want 1", exec.callCount())
	}
	metas, err := collection.List(env.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(metas) != 1 {
		t.Fatalf("recordings=%d, want 1", len(metas))
	}
}

func TestOneShotExecTimeoutGivesStatusTimeout(t *testing.T) {
	exec := &funcExecer{
		fn: func(ctx context.Context, _ string, _ []string, _, _ io.Writer) (int, error) {
			<-ctx.Done()
			return 124, ctx.Err()
		},
	}
	env := newExecTestEnv(t, exec, true)
	argv := []string{"sleep", "30"}
	ticket := mustHarnessTicket(t, env.issuer, "jti-timeout", "MSP", argv, "t1", "i1")
	resp := postOneShotExec(t, env.execSrv.URL, map[string]any{
		"ticket":    ticket,
		"argv":      argv,
		"timeout_s": 1,
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	lines := readNDJSON(t, resp.Body)
	if len(lines) < 2 {
		t.Fatalf("lines=%#v", lines)
	}
	exit := lines[len(lines)-1]
	if exit["type"] != "exit" || exit["status"] != "timeout" {
		t.Fatalf("exit=%#v, want status=timeout", exit)
	}
}

func TestOneShotExecCapsOutputAt1MiBAndCountsDropped(t *testing.T) {
	const stdoutBytes = 900 << 10
	const stderrBytes = 300 << 10
	const totalBytes = stdoutBytes + stderrBytes
	const wantDropped = totalBytes - oneShotOutputCap

	exec := &funcExecer{
		fn: func(_ context.Context, _ string, _ []string, stdout, stderr io.Writer) (int, error) {
			if _, err := stdout.Write(bytes.Repeat([]byte("A"), stdoutBytes)); err != nil {
				return 1, err
			}
			if _, err := stderr.Write(bytes.Repeat([]byte("B"), stderrBytes)); err != nil {
				return 1, err
			}
			return 0, nil
		},
	}
	env := newExecTestEnv(t, exec, true)
	argv := []string{"cat", "big"}
	ticket := mustHarnessTicket(t, env.issuer, "jti-big", "MSP", argv, "t1", "i1")
	resp := postOneShotExec(t, env.execSrv.URL, map[string]any{
		"ticket":    ticket,
		"argv":      argv,
		"timeout_s": 10,
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	lines := readNDJSON(t, resp.Body)
	got := collectStreamOutput(t, lines)
	if len(got) != oneShotOutputCap {
		t.Fatalf("streamed output=%d bytes, want %d", len(got), oneShotOutputCap)
	}
	exit := lines[len(lines)-1]
	if exit["status"] != "completed" || int64(exit["dropped"].(float64)) != wantDropped {
		t.Fatalf("exit=%#v, want dropped=%d", exit, wantDropped)
	}

	// Recording itself still holds the full output.
	metas, err := collection.List(env.dir)
	if err != nil || len(metas) != 1 {
		t.Fatalf("metas=%v err=%v", metas, err)
	}
	var recorded int64
	if err := collection.ReadEvents(env.dir, metas[0].ID, func(e collection.Event) error {
		if e.Type == "output" || e.Type == "stderr" {
			recorded += int64(len(e.Data))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if recorded != totalBytes {
		t.Fatalf("recorded output=%d bytes, want full %d", recorded, totalBytes)
	}
}

func TestOneShotExecReturns503WithoutRecordingStore(t *testing.T) {
	exec := &funcExecer{}
	env := newExecTestEnv(t, exec, false)
	argv := []string{"true"}
	ticket := mustHarnessTicket(t, env.issuer, "jti-nostore", "MSP", argv, "t1", "i1")
	resp := postOneShotExec(t, env.execSrv.URL, map[string]any{
		"ticket":    ticket,
		"argv":      argv,
		"timeout_s": 5,
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want 503", resp.StatusCode)
	}
	if exec.callCount() != 0 {
		t.Fatalf("exec ran despite unavailable recording store")
	}
}

func TestOneShotExecIsIsolatedFromWSListenerAndPublicAddrs(t *testing.T) {
	env := newExecTestEnv(t, &funcExecer{}, true)
	resp, err := http.Post(env.wsSrv.URL+"/v1/exec", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("POST /v1/exec on WS listener returned %d, want 404", resp.StatusCode)
	}
	resp, err = http.Get(env.execSrv.URL + "/term")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /term on exec listener returned %d, want 404", resp.StatusCode)
	}

	for _, ok := range []string{"127.0.0.1:8081", "[::1]:8081", "localhost:8081", "10.0.0.5:8081", "192.168.1.2:8081"} {
		if err := validateNonPublicListen(ok); err != nil {
			t.Fatalf("validateNonPublicListen(%q) unexpected error: %v", ok, err)
		}
	}
	for _, bad := range []string{":8081", "0.0.0.0:8081", "[::]:8081", "8.8.8.8:8081", "not-a-hostport"} {
		if err := validateNonPublicListen(bad); err == nil {
			t.Fatalf("validateNonPublicListen(%q) = nil, want error", bad)
		}
	}
}

func TestOneShotExecPassesTicketKindToTwinetd(t *testing.T) {
	got := make(chan terminal.Actor, 1)
	exec := &funcExecer{fn: func(ctx context.Context, _ string, _ []string, _, _ io.Writer) (int, error) {
		got <- terminal.ActorFromContext(ctx)
		return 0, nil
	}}
	env := newExecTestEnv(t, exec, true)
	argv := []string{"vtysh", "-c", "show ip bgp"}
	resp := postOneShotExec(t, env.execSrv.URL, map[string]any{
		"ticket":    mustHarnessTicket(t, env.issuer, "jti-actor", "MSP", argv, "t1", "i1"),
		"argv":      argv,
		"timeout_s": 5,
	})
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.ReadAll(resp.Body)
	select {
	case actor := <-got:
		if actor.Kind != "harness" {
			t.Fatalf("actor kind sent to twinetd = %q, want harness", actor.Kind)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("command never ran")
	}
}
