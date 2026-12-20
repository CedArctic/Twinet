package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/HongyuHe/twinet/internal/authz"
	"github.com/HongyuHe/twinet/internal/deploy"
	"github.com/HongyuHe/twinet/internal/pki"
	rt "github.com/HongyuHe/twinet/internal/runtime"
	"github.com/HongyuHe/twinet/internal/terminal"
)

type execLogRuntime struct {
	*sidecarRuntime
	execFn       func(context.Context, string, rt.ExecCmd) (rt.ExecResult, error)
	streamExecFn func(context.Context, string, rt.ExecCmd, uint32, uint32, io.Writer, io.Writer) (int, error)
}

func (r *execLogRuntime) Name() string { return "fake" }

func (r *execLogRuntime) Exec(ctx context.Context, name string, cmd rt.ExecCmd) (rt.ExecResult, error) {
	if r.execFn != nil {
		return r.execFn(ctx, name, cmd)
	}
	return rt.ExecResult{ExitCode: 0, Stdout: "ok"}, nil
}

func (r *execLogRuntime) StreamExec(ctx context.Context, name string, cmd rt.ExecCmd,
	rows, cols uint32, stdout, stderr io.Writer,
) (int, error) {
	if r.streamExecFn != nil {
		return r.streamExecFn(ctx, name, cmd, rows, cols, stdout, stderr)
	}
	_, _ = io.WriteString(stdout, "attached\n")
	return 0, nil
}

func readExecLogLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open exec log %s: %v", path, err)
	}
	defer func() { _ = f.Close() }()
	var lines []map[string]any
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		raw := scanner.Bytes()
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal(raw, &entry); err != nil {
			t.Fatalf("invalid JSONL line %q: %v", string(raw), err)
		}
		lines = append(lines, entry)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan exec log: %v", err)
	}
	return lines
}

func newMTLSExecTestServer(t *testing.T, runtime *execLogRuntime, logPath string) (*httptest.Server, *http.Client, *http.Client, string) {
	t.Helper()
	dir := t.TempDir()
	bundle, err := pki.Generate(dir, map[string][]string{"node-0": {"127.0.0.1", "localhost"}})
	if err != nil {
		t.Fatal(err)
	}
	observer, err := pki.IssueScoped(dir, t.TempDir(), "observer-node-0", authz.RoleOperator,
		[]string{"lab-a"}, []string{authz.ActionExec}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := pki.IssueScoped(dir, t.TempDir(), "gateway-front", authz.RoleOperator,
		[]string{"lab-a"}, []string{authz.ActionExec}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	log, err := openExecLog(logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })

	srv := &Server{
		cfg:     Config{Node: "node-0", Token: "cluster-token"},
		rt:      runtime,
		execLog: log,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/exec", srv.authorize(endpointPolicy{
		Action: authz.ActionExec, Mutation: true, ResolveRequest: scopeForContainer(authz.ActionExec),
	}, srv.handleExec))
	mux.HandleFunc("POST /v1/exec/batch", srv.authorize(endpointPolicy{
		Action: authz.ActionExec, Mutation: true, ResolveRequest: scopeForExecBatch(authz.ActionExec),
	}, srv.handleExecBatch))
	mux.HandleFunc("GET /v1/attach", srv.authorize(endpointPolicy{
		Action: authz.ActionExec, Mutation: true, ResolveRequest: scopeForAttach,
	}, srv.handleAttach))

	serverCert, err := tls.LoadX509KeyPair(bundle.Nodes["node-0"].CertPath, bundle.Nodes["node-0"].KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(bundle.CA.CertPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse CA")
	}
	httpServer := httptest.NewUnstartedServer(mux)
	httpServer.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
	}
	httpServer.StartTLS()
	t.Cleanup(httpServer.Close)

	clientFor := func(certPath, keyPath string) *http.Client {
		pair, loadErr := tls.LoadX509KeyPair(certPath, keyPath)
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{pair},
		}}}
	}
	return httpServer, clientFor(observer.CertPath, observer.KeyPath), clientFor(gateway.CertPath, gateway.KeyPath), "cluster-token"
}

func TestExecLogRecordsExecBatchAndAttachWithCertCaller(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "exec.jsonl")
	containers := map[string]rt.Container{
		"as3-atl": {Name: "as3-atl", State: rt.StateRunning, Labels: map[string]string{
			deploy.LabelManaged: "true", deploy.LabelLab: "lab-a",
		}},
		"as3-nyc": {Name: "as3-nyc", State: rt.StateRunning, Labels: map[string]string{
			deploy.LabelManaged: "true", deploy.LabelLab: "lab-a",
		}},
	}
	var gotAttachExecID string
	runtime := &execLogRuntime{
		sidecarRuntime: &sidecarRuntime{containers: containers},
		streamExecFn: func(ctx context.Context, _ string, _ rt.ExecCmd, _, _ uint32, stdout, _ io.Writer) (int, error) {
			id, err := terminal.ExecutionID(ctx)
			if err != nil {
				return 1, err
			}
			gotAttachExecID = id
			_, _ = io.WriteString(stdout, "hi")
			return 0, nil
		},
	}
	httpServer, observerClient, gatewayClient, token := newMTLSExecTestServer(t, runtime, logPath)

	// 1. /v1/exec with labels and a spoofed caller field in JSON.
	execBody := `{"container":"as3-atl","cmd":["vtysh","-c","show running-config"],"actor_kind":"system","component":"observer","caller":"spoofed-caller"}`
	req, err := http.NewRequest(http.MethodPost, httpServer.URL+"/v1/exec", strings.NewReader(execBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := observerClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("exec status = %d, want 200", resp.StatusCode)
	}

	// 2. /v1/exec/batch with two commands carrying distinct labels.
	batchBody := `{"requests":[` +
		`{"container":"as3-atl","cmd":["ip","addr"],"actor_kind":"system","component":"grader"},` +
		`{"container":"as3-nyc","cmd":["ip","route"]}` +
		`]}`
	req, err = http.NewRequest(http.MethodPost, httpServer.URL+"/v1/exec/batch", strings.NewReader(batchBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = observerClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("batch status = %d, want 200", resp.StatusCode)
	}

	// 3. /v1/attach with query labels and spoofed caller query param.
	attachID := "0123456789abcdef0123456789abcdef"
	attachURL := httpServer.URL + `/v1/attach?container=as3-atl&cmd=%5B%22bash%22%2C%22-i%22%5D&execution=` +
		attachID + `&actor_kind=student&component=web&caller=evil`
	req, err = http.NewRequest(http.MethodGet, attachURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = gatewayClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("attach status = %d, want 200", resp.StatusCode)
	}
	if gotAttachExecID != attachID {
		t.Fatalf("attach runtime execution_id = %q, want %q", gotAttachExecID, attachID)
	}

	lines := readExecLogLines(t, logPath)
	if len(lines) != 8 {
		t.Fatalf("got %d log lines, want 8 (4 starts + 4 ends): %#v", len(lines), lines)
	}

	starts := map[string]map[string]any{}
	ends := map[string]map[string]any{}
	for _, line := range lines {
		if v, ok := line["v"].(float64); !ok || v != 1 {
			t.Fatalf("unexpected schema version v=%#v in %#v", line["v"], line)
		}
		if ts, ok := line["ts"].(string); !ok || ts == "" {
			t.Fatalf("missing ts in %#v", line)
		} else if _, err := time.Parse(execLogTimeFormat, ts); err != nil {
			t.Fatalf("bad ts %q: %v", ts, err)
		}
		id, _ := line["execution_id"].(string)
		if id == "" {
			t.Fatalf("missing execution_id in %#v", line)
		}
		switch line["event"] {
		case "start":
			starts[id] = line
		case "end":
			ends[id] = line
		default:
			t.Fatalf("unexpected event %#v", line["event"])
		}
	}
	if len(starts) != 4 || len(ends) != 4 {
		t.Fatalf("starts=%d ends=%d, want 4 each", len(starts), len(ends))
	}

	// Verify every start has a matching end and check fields.
	var sawSingle, sawBatchLabeled, sawBatchUnlabeled, sawAttach bool
	for id, start := range starts {
		end, ok := ends[id]
		if !ok {
			t.Fatalf("start %s has no matching end", id)
		}
		if _, ok := end["exit_code"].(float64); !ok || end["exit_code"].(float64) != 0 {
			t.Fatalf("end exit_code = %#v, want 0", end["exit_code"])
		}
		if _, ok := end["duration_ms"].(float64); !ok {
			t.Fatalf("end missing duration_ms: %#v", end)
		}
		switch start["container"] {
		case "as3-atl":
			switch start["op"] {
			case "exec":
				if start["caller"] != "observer-node-0" {
					t.Fatalf("exec caller = %#v, want observer-node-0", start["caller"])
				}
				if start["lab"] != "lab-a" {
					t.Fatalf("exec lab = %#v, want lab-a", start["lab"])
				}
				if start["actor_kind"] == "system" && start["component"] == "observer" {
					sawSingle = true
				} else if start["actor_kind"] == "system" && start["component"] == "grader" {
					sawBatchLabeled = true
				} else {
					t.Fatalf("unexpected exec start labels: %#v", start)
				}
			case "attach":
				if id != attachID {
					t.Fatalf("attach execution_id = %q, want %q", id, attachID)
				}
				if start["caller"] != "gateway-front" {
					t.Fatalf("attach caller = %#v, want gateway-front", start["caller"])
				}
				if start["actor_kind"] != "student" || start["component"] != "web" {
					t.Fatalf("attach labels = (%#v, %#v), want (student, web)", start["actor_kind"], start["component"])
				}
				sawAttach = true
			}
		case "as3-nyc":
			if start["caller"] != "observer-node-0" {
				t.Fatalf("batch caller = %#v, want observer-node-0", start["caller"])
			}
			if _, hasKind := start["actor_kind"]; hasKind {
				t.Fatalf("unlabeled batch item should omit actor_kind: %#v", start)
			}
			if _, hasComp := start["component"]; hasComp {
				t.Fatalf("unlabeled batch item should omit component: %#v", start)
			}
			sawBatchUnlabeled = true
		}
	}
	if !sawSingle || !sawBatchLabeled || !sawBatchUnlabeled || !sawAttach {
		t.Fatalf("missing expected log records: single=%v batchLabeled=%v batchUnlabeled=%v attach=%v",
			sawSingle, sawBatchLabeled, sawBatchUnlabeled, sawAttach)
	}
}

func TestExecLogRecordsFailedExecAndAttachExitCodes(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "exec.jsonl")
	containers := map[string]rt.Container{
		"r1": {Name: "r1", State: rt.StateRunning, Labels: map[string]string{
			deploy.LabelManaged: "true", deploy.LabelLab: "lab-a",
		}},
	}
	runtime := &execLogRuntime{
		sidecarRuntime: &sidecarRuntime{containers: containers},
		execFn: func(_ context.Context, _ string, cmd rt.ExecCmd) (rt.ExecResult, error) {
			if cmd.Cmd[0] == "fail-exit" {
				return rt.ExecResult{ExitCode: 42, Stderr: "boom"}, nil
			}
			return rt.ExecResult{}, errors.New("runtime exploded")
		},
		streamExecFn: func(_ context.Context, _ string, _ rt.ExecCmd, _, _ uint32, _, _ io.Writer) (int, error) {
			return 17, nil
		},
	}
	httpServer, observerClient, gatewayClient, token := newMTLSExecTestServer(t, runtime, logPath)

	post := func(body string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, httpServer.URL+"/v1/exec", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := observerClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}

	// Non-zero command exit code.
	post(`{"container":"r1","cmd":["fail-exit"]}`)
	// Runtime error before an exit code exists.
	post(`{"container":"r1","cmd":["fail-runtime"]}`)
	// Non-zero attach exit code.
	req, err := http.NewRequest(http.MethodGet,
		httpServer.URL+`/v1/attach?container=r1&cmd=%5B%22sh%22%5D`, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := gatewayClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	lines := readExecLogLines(t, logPath)
	if len(lines) != 6 {
		t.Fatalf("got %d lines, want 6: %#v", len(lines), lines)
	}
	var gotCodes []int
	var sawRuntimeErr bool
	for _, line := range lines {
		if line["event"] == "end" {
			gotCodes = append(gotCodes, int(line["exit_code"].(float64)))
			if errMsg, ok := line["error"].(string); ok && strings.Contains(errMsg, "runtime exploded") {
				sawRuntimeErr = true
			}
		}
	}
	if len(gotCodes) != 3 || gotCodes[0] != 42 || gotCodes[1] != -1 || gotCodes[2] != 17 {
		t.Fatalf("end exit_codes = %v, want [42 -1 17]", gotCodes)
	}
	if !sawRuntimeErr {
		t.Fatalf("expected runtime error in end event, got %#v", lines)
	}
}

func TestExecLogReopensOnSIGHUP(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "exec.jsonl")
	rotatedPath := filepath.Join(dir, "exec.jsonl.1")

	log, err := openExecLog(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()

	srv := &Server{
		cfg:     Config{Node: "node-0", Listen: "127.0.0.1:0", Token: "tok", Insecure: true},
		execLog: log,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()

	// Wait briefly for Serve to register its SIGHUP handler.
	time.Sleep(50 * time.Millisecond)

	srv.logExecStart(execLogStartEvent{Op: "exec", Caller: "c1", Container: "r1", Argv: []string{"true"}, ExecutionID: "before"})
	if err := os.Rename(logPath, rotatedPath); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(logPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("exec log was not reopened after SIGHUP")
		}
		time.Sleep(10 * time.Millisecond)
	}

	srv.logExecStart(execLogStartEvent{Op: "exec", Caller: "c2", Container: "r2", Argv: []string{"true"}, ExecutionID: "after"})
	cancel()
	<-done

	rotatedLines := readExecLogLines(t, rotatedPath)
	if len(rotatedLines) != 1 || rotatedLines[0]["execution_id"] != "before" {
		t.Fatalf("rotated log = %#v, want [before]", rotatedLines)
	}
	newLines := readExecLogLines(t, logPath)
	if len(newLines) != 1 || newLines[0]["execution_id"] != "after" {
		t.Fatalf("new log = %#v, want [after]", newLines)
	}
}

func TestExecLogAtomicConcurrentWritesAndLabelSanitization(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "exec.jsonl")
	log, err := openExecLog(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()

	srv := &Server{execLog: log}
	const workers = 16
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := strings.Repeat("a", 16) + string(rune('0'+(i%10)))
			srv.logExecStart(execLogStartEvent{
				Op:          "exec",
				Caller:      "observer",
				ActorKind:   "system\n{\"injected\":true}",
				Component:   "  observer  ",
				Container:   "r1",
				Argv:        []string{"echo", strings.Repeat("x", 256)},
				ExecutionID: id,
			})
			srv.logExecEnd(id, 0, time.Millisecond, "")
		}(i)
	}
	wg.Wait()

	lines := readExecLogLines(t, logPath)
	if len(lines) != workers*2 {
		t.Fatalf("got %d valid JSONL lines, want %d", len(lines), workers*2)
	}
	for _, line := range lines {
		if line["event"] == "start" {
			if line["component"] != "observer" {
				t.Fatalf("component = %#v, want trimmed \"observer\"", line["component"])
			}
			if kind, _ := line["actor_kind"].(string); strings.ContainsAny(kind, "\r\n") {
				t.Fatalf("actor_kind kept newline: %#v", kind)
			}
		}
	}
}
