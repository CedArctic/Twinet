package access

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/HongyuHe/twinet/internal/collection"
	"github.com/HongyuHe/twinet/internal/model"
)

func newTestRecordedChannel(t *testing.T) (*recordedChannel, *collection.Store, string, func()) {
	t.Helper()
	dir := t.TempDir()
	store, err := collection.Open(collection.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := store.Start(collection.Metadata{
		Lab: "t", Group: "team3", AS: 3, Actor: "stu-001", AuthMethod: "ticket", Gateway: "gw",
	})
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	_ = ctx
	raw := &bytesChannel{}
	c := wrapChannel(raw, rec, true, cancel)
	c.shells = newShellTracker(c, true)
	c.out.prefix = []byte("\x1b]777;twinet=0123456789abcdef0123456789abcdef;")
	c.errOut.prefix = c.out.prefix
	cleanup := func() {
		cancel()
		_ = rec.Close("complete", "", 0)
		_ = store.Close()
	}
	return c, store, dir, cleanup
}

type bytesChannel struct {
	in  bytes.Buffer
	out bytes.Buffer
	err bytes.Buffer
}

func (b *bytesChannel) Read(p []byte) (int, error)  { return b.in.Read(p) }
func (b *bytesChannel) Write(p []byte) (int, error) { return b.out.Write(p) }
func (b *bytesChannel) Close() error                { return nil }
func (b *bytesChannel) Stderr() io.ReadWriter       { return &b.err }

func reportFrame(nonce, body string) string {
	return "\x1b]777;twinet=" + nonce + ";" + body + "\x07"
}

func readAllEvents(t *testing.T, dir, id string) []collection.Event {
	t.Helper()
	var events []collection.Event
	if err := collection.ReadEvents(dir, id, func(e collection.Event) error {
		events = append(events, e)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return events
}

func TestShellReportParserFixtures(t *testing.T) {
	const nonce = "0123456789abcdef0123456789abcdef"
	const parentID = "aaaaaaaaaaaaaaaa"
	const childID = "bbbbbbbbbbbbbbbb"
	c, _, dir, cleanup := newTestRecordedChannel(t)
	defer cleanup()

	emit := func(body string) {
		t.Helper()
		if _, err := c.Write([]byte(reportFrame(nonce, body))); err != nil {
			t.Fatal(err)
		}
	}

	// Ready report from parent bash 5.2.26.
	emit("sh;1;" + parentID + ";ready;100;1;1;5.2.26")
	// Empty line: end with no preceding start must be ignored.
	emit("sh;1;" + parentID + ";end;0;0;")
	// Pipeline command: false | true -> exit 0, pipestatus [1, 0].
	emit("sh;1;" + parentID + ";start;1;" + hex.EncodeToString([]byte("/root")) + ";" + hex.EncodeToString([]byte("false | true")))
	emit("sh;1;" + parentID + ";end;0;1,0;")
	// Non-ASCII command and updated cwd.
	emit("sh;1;" + parentID + ";start;2;" + hex.EncodeToString([]byte("/etc/frr")) + ";" + hex.EncodeToString([]byte("echo café")))
	emit("sh;1;" + parentID + ";end;0;0;")
	// history_off note on end flags the next start whose HISTCMD didn't advance.
	emit("sh;1;" + parentID + ";start;3;" + hex.EncodeToString([]byte("/etc/frr")) + ";" + hex.EncodeToString([]byte("set +o history")))
	emit("sh;1;" + parentID + ";end;0;0;history_off")
	emit("sh;1;" + parentID + ";start;3;" + hex.EncodeToString([]byte("/etc/frr")) + ";" + hex.EncodeToString([]byte("set +o history")))
	emit("sh;1;" + parentID + ";end;0;0;history_off,shopt_reset")
	// Start a nested bash inside parent's open command, then let the nested shell disappear mid-command.
	emit("sh;1;" + parentID + ";start;4;" + hex.EncodeToString([]byte("/root")) + ";" + hex.EncodeToString([]byte("bash -i")))
	emit("sh;1;" + childID + ";ready;250;100;2;5.2.26")
	emit("sh;1;" + childID + ";start;1;" + hex.EncodeToString([]byte("/root")) + ";" + hex.EncodeToString([]byte("sleep 99")))

	// Finish closes both open commands as incomplete.
	if err := c.shells.finish(); err != nil {
		t.Fatal(err)
	}
	if err := c.out.finish(); err != nil {
		t.Fatal(err)
	}

	raw := c.Channel.(*bytesChannel).out.String()
	if strings.Contains(raw, "twinet=") {
		t.Fatalf("OSC 777 report leaked into terminal output: %q", raw)
	}

	events := readAllEvents(t, dir, c.recording.ID())
	var (
		starts     []collection.Event
		ends       []collection.Event
		incomplete []collection.Event
		readies    []collection.Event
	)
	for _, e := range events {
		switch e.Type {
		case "shell_ready":
			readies = append(readies, e)
		case "command_start":
			starts = append(starts, e)
		case "command_end":
			ends = append(ends, e)
		case "command_incomplete":
			incomplete = append(incomplete, e)
		}
	}
	if len(readies) != 2 {
		t.Fatalf("shell_ready count=%d, want 2", len(readies))
	}
	if len(starts) != 6 {
		t.Fatalf("command_start count=%d, want 6", len(starts))
	}
	// Empty line must not produce a command_end.
	if len(ends) != 4 {
		t.Fatalf("command_end count=%d, want 4", len(ends))
	}
	// Check pipeline pipestatus [1, 0].
	ps, _ := ends[0].Fields["pipestatus"].([]any)
	if len(ps) != 2 || int(ps[0].(float64)) != 1 || int(ps[1].(float64)) != 0 {
		t.Fatalf("pipeline pipestatus=%#v, want [1 0]", ends[0].Fields["pipestatus"])
	}
	// Check non-ASCII command and cwd.
	if starts[1].Fields["command"] != "echo café" || starts[1].Fields["cwd"] != "/etc/frr" {
		t.Fatalf("non-ASCII start=%#v", starts[1].Fields)
	}
	// Check history_off detection when HISTCMD did not advance.
	if flagged, _ := starts[3].Fields["history_off"].(bool); !flagged {
		t.Fatalf("expected history_off=true on repeated HISTCMD start, got %#v", starts[3].Fields)
	}
	// Check nested shell linked to parent's open command via PPID.
	parentCmdID, _ := starts[4].Fields["command_id"].(string)
	if readies[1].Fields["parent_shell_id"] != parentID || readies[1].Fields["parent_command_id"] != parentCmdID {
		t.Fatalf("nested shell link=%#v, want parent_shell=%s parent_cmd=%s", readies[1].Fields, parentID, parentCmdID)
	}
	if starts[5].Fields["parent_shell_id"] != parentID || starts[5].Fields["parent_command_id"] != parentCmdID {
		t.Fatalf("nested start link=%#v, want parent_shell=%s parent_cmd=%s", starts[5].Fields, parentID, parentCmdID)
	}
	// Check both shells' unclosed commands marked incomplete.
	if len(incomplete) != 2 {
		t.Fatalf("command_incomplete count=%d, want 2: %#v", len(incomplete), incomplete)
	}
}

func TestShellReportCoverageGap(t *testing.T) {
	const nonce = "0123456789abcdef0123456789abcdef"
	c, _, dir, cleanup := newTestRecordedChannel(t)
	defer cleanup()

	c.shells.recordInput([]byte("echo 1\r"))
	c.shells.recordInput([]byte("echo 2\r\n"))
	// Still below threshold (2 < 3).
	var gaps int
	for _, e := range readAllEvents(t, dir, c.recording.ID()) {
		if e.Type == "coverage_gap" {
			gaps++
		}
	}
	if gaps != 0 {
		t.Fatalf("premature coverage_gap after 2 lines: %d", gaps)
	}
	// 3rd line triggers one coverage_gap event.
	c.shells.recordInput([]byte("echo 3\r"))
	c.shells.recordInput([]byte("echo 4\r"))
	for _, e := range readAllEvents(t, dir, c.recording.ID()) {
		if e.Type == "coverage_gap" {
			gaps++
		}
	}
	if gaps != 1 {
		t.Fatalf("coverage_gap count=%d, want 1", gaps)
	}
	// A valid report resets the gap detector.
	if _, err := c.Write([]byte(reportFrame(nonce, "sh;1;aaaaaaaaaaaaaaaa;ready;10;1;1;5.2.26"))); err != nil {
		t.Fatal(err)
	}
	c.shells.recordInput([]byte("a\rb\rc\r"))
	gaps = 0
	for _, e := range readAllEvents(t, dir, c.recording.ID()) {
		if e.Type == "coverage_gap" {
			gaps++
		}
	}
	if gaps != 2 {
		t.Fatalf("coverage_gap count after reset=%d, want 2", gaps)
	}
}

func TestHookLaunchCommandHasFD73AndNoFallback(t *testing.T) {
	const nonce = "0123456789abcdef0123456789abcdef"
	cmd := hookLaunchCommand(nonce, true)
	script := strings.Join(cmd[2:], "\n")
	if !strings.Contains(script, "exec 73>&2") || !strings.Contains(script, "TWINET_COLLECTION_FD=73") {
		t.Fatalf("launch script missing fd 73 setup: %s", script)
	}
	if !strings.Contains(script, bashHookPath) || !strings.Contains(script, "exec bash -i") {
		t.Fatalf("launch script missing hook check or bash -i: %s", script)
	}
	if strings.Contains(script, "mktemp") || strings.Contains(script, "exec /bin/sh") {
		t.Fatalf("launch script kept temp rcfile or /bin/sh fallback: %s", script)
	}

	// Execute with an empty PATH so bash cannot be found -> emits hook_error;no_bash and exits 126.
	proc := exec.Command(cmd[0], cmd[1:]...)
	proc.Env = []string{"PATH="}
	var stderr bytes.Buffer
	proc.Stderr = &stderr
	err := proc.Run()
	if err == nil || proc.ProcessState.ExitCode() != 126 {
		t.Fatalf("expected exit 126 without bash, got err=%v code=%d", err, proc.ProcessState.ExitCode())
	}
	if !strings.Contains(stderr.String(), "hook_error;no_bash") {
		t.Fatalf("expected hook_error;no_bash on stderr, got %q", stderr.String())
	}
}

func TestWSShellRefusedWithoutHook(t *testing.T) {
	cases := []struct {
		name string
		fn   func(ctx context.Context, cmd []string, stdout, stderr io.Writer) (int, error)
	}{
		{
			name: "no bash",
			fn: func(_ context.Context, cmd []string, _, stderr io.Writer) (int, error) {
				nonce := extractNonceFromCmd(cmd)
				_, _ = io.WriteString(stderr, reportFrame(nonce, "hook_error;no_bash"))
				return 126, nil
			},
		},
		{
			name: "no hook file",
			fn: func(_ context.Context, cmd []string, _, stderr io.Writer) (int, error) {
				nonce := extractNonceFromCmd(cmd)
				_, _ = io.WriteString(stderr, reportFrame(nonce, "hook_error;no_hook"))
				return 126, nil
			},
		},
		{
			name: "no ready in time",
			fn: func(ctx context.Context, _ []string, _, _ io.Writer) (int, error) {
				<-ctx.Done()
				return 1, ctx.Err()
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			store, err := collection.Open(collection.Options{Dir: dir})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = store.Close() }()

			jwksPath := filepath.Join(dir, "jwks.json")
			iss := newTestIssuer(t, "k1")
			writeJWKS(t, jwksPath, iss)
			_, key, _ := ed25519.GenerateKey(rand.Reader)
			signer, _ := ssh.NewSignerFromKey(key)

			srv, err := New(Config{
				Topology:         twoASTopology(),
				Exec:             &hookFakeExecer{fn: tc.fn},
				HostKey:          signer,
				Collection:       store,
				ShellEvents:      true,
				HookReadyTimeout: 50 * time.Millisecond,
				Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
				WSOrigin:         testOrigin,
				JWKSPath:         jwksPath,
			})
			if err != nil {
				t.Fatal(err)
			}
			httpSrv := httptest.NewServer(srv.WSHandler())
			defer httpSrv.Close()
			wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/term"

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			hdr := http.Header{}
			hdr.Set("Origin", testOrigin)
			conn, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
				HTTPHeader:   hdr,
				Subprotocols: []string{WSSubprotocol},
			})
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close(websocket.StatusNormalClosure, "") }()

			ticket := iss.signClaims(t, baseClaims(time.Now().UTC(), "jti-refuse", "attach", "MSP", ""))
			hello := `{"type":"hello","ticket":"` + ticket + `","rows":24,"cols":80,"received":0}`
			if err := conn.Write(ctx, websocket.MessageText, []byte(hello)); err != nil {
				t.Fatal(err)
			}

			var closeStatus websocket.StatusCode
			for {
				_, _, rerr := conn.Read(ctx)
				if rerr != nil {
					closeStatus = websocket.CloseStatus(rerr)
					break
				}
			}
			if closeStatus != wsCloseHookMissing {
				t.Fatalf("close code=%d, want %d (4012)", closeStatus, wsCloseHookMissing)
			}
			srv.connections.Wait()

			metas, err := collection.List(dir)
			if err != nil || len(metas) != 1 {
				t.Fatalf("recordings=%v err=%v, want 1", metas, err)
			}
			if metas[0].Status != "refused" {
				t.Fatalf("recording status=%q, want refused", metas[0].Status)
			}
		})
	}
}

type hookFakeExecer struct {
	fn func(ctx context.Context, cmd []string, stdout, stderr io.Writer) (int, error)
}

func (f *hookFakeExecer) Shell(ctx context.Context, _ string, cmd []string,
	_ io.Reader, stdout, stderr io.Writer, _ bool, _, _ int,
) (int, error) {
	return f.fn(ctx, cmd, stdout, stderr)
}

func extractNonceFromCmd(cmd []string) string {
	joined := strings.Join(cmd, " ")
	const marker = "TWINET_COLLECTION_NONCE="
	i := strings.Index(joined, marker)
	if i < 0 || len(joined) < i+len(marker)+32 {
		return ""
	}
	return joined[i+len(marker) : i+len(marker)+32]
}

func TestSessionMetadataVersionDigestAndClientAddress(t *testing.T) {
	top := twoASTopology()
	devID := model.DeviceID(3, "MSP")
	top.Devices[devID].ImageID = "sha256:deadbeefcafebabe"

	run := func(recordAddr bool) (collection.Metadata, []collection.Event) {
		t.Helper()
		dir := t.TempDir()
		store, err := collection.Open(collection.Options{Dir: dir})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = store.Close() }()
		srv := &Server{
			cfg: Config{
				Topology:            top,
				Exec:                &hookFakeExecer{fn: func(_ context.Context, _ []string, _, _ io.Writer) (int, error) { return 0, nil }},
				Collection:          store,
				TwinetVersion:       "abc1234",
				RecordClientAddress: recordAddr,
			},
		}
		_, cancel := context.WithCancel(context.Background())
		defer cancel()
		sess := Session{Group: "team3", AS: 3, Actor: "stu-001", AuthMethod: "ticket", RemoteAddress: "198.51.100.7:4321"}
		wrapped, rec, err := srv.startRecording(&bytesChannel{}, sess, false, 24, 80, cancel)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srv.executeSession(context.Background(), wrapped, sess, devID, []string{"true"}, false, 24, 80, false); err != nil {
			t.Fatal(err)
		}
		if err := rec.Close("complete", "", 0); err != nil {
			t.Fatal(err)
		}
		m, err := collection.ReadMetadata(dir, rec.ID())
		if err != nil {
			t.Fatal(err)
		}
		return m, readAllEvents(t, dir, rec.ID())
	}

	mOff, events := run(false)
	if mOff.TwinetVersion != "abc1234" {
		t.Fatalf("twinet_version=%q, want abc1234", mOff.TwinetVersion)
	}
	if mOff.RemoteAddress != "" {
		t.Fatalf("remote_address=%q when disabled, want empty", mOff.RemoteAddress)
	}
	var sawDigest bool
	for _, e := range events {
		if e.Type == "device_start" && e.Fields["image_digest"] == "sha256:deadbeefcafebabe" {
			sawDigest = true
		}
	}
	if !sawDigest {
		t.Fatalf("device_start missing image_digest: %#v", events)
	}

	mOn, _ := run(true)
	if mOn.RemoteAddress != "198.51.100.7:4321" {
		t.Fatalf("remote_address=%q when enabled, want 198.51.100.7:4321", mOn.RemoteAddress)
	}
}

func TestDeviceImageDigestFallsBackToPinnedReference(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name string
		dev  model.Device
		want string
	}{
		{"lock stamped", model.Device{Image: "router:dev@sha256:" + hex, ImageID: "sha256:fromlock"}, "sha256:fromlock"},
		{"pinned reference", model.Device{Image: "router:dev@sha256:" + hex}, "sha256:" + hex},
		{"plain tag", model.Device{Image: "router:dev"}, ""},
	} {
		if got := deviceImageDigest(&tc.dev); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
