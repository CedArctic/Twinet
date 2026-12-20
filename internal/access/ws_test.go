package access

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/HongyuHe/twinet/internal/collection"
	"github.com/HongyuHe/twinet/internal/terminal"
)

const testOrigin = "https://workspace.test.example"

type wsTestEnv struct {
	server  *Server
	httpSrv *httptest.Server
	wsURL   string
	dir     string
	store   *collection.Store
	issuer  testIssuer
	logs    *bytes.Buffer
}

func newWSTestEnv(t *testing.T, exec Execer, grace time.Duration, storeOpts *collection.Options) *wsTestEnv {
	t.Helper()
	dir := t.TempDir()
	var store *collection.Store
	if storeOpts != nil {
		opts := *storeOpts
		if opts.Dir == "" {
			opts.Dir = dir
		}
		var err error
		store, err = collection.Open(opts)
		if err != nil {
			t.Fatal(err)
		}
	}

	jwksPath := filepath.Join(dir, "jwks.json")
	iss := newTestIssuer(t, "kid-test-1")
	writeJWKS(t, jwksPath, iss)

	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(key)

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	srv, err := New(Config{
		Topology:     twoASTopology(),
		Exec:         exec,
		HostKey:      signer,
		Collection:   store,
		CaptureInput: true,
		Logger:       logger,
		WSOrigin:     testOrigin,
		JWKSPath:     jwksPath,
		GracePeriod:  grace,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(srv.WSHandler())
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/term"

	t.Cleanup(func() {
		srv.closeWSShells("test cleanup")
		httpSrv.Close()
		srv.connections.Wait()
		if store != nil {
			_ = store.Close()
		}
	})
	return &wsTestEnv{
		server:  srv,
		httpSrv: httpSrv,
		wsURL:   wsURL,
		dir:     dir,
		store:   store,
		issuer:  iss,
		logs:    &logs,
	}
}

func (e *wsTestEnv) dial(t *testing.T, origin, subprotocol string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	opts := &websocket.DialOptions{
		HTTPHeader: http.Header{},
	}
	if origin != "" {
		opts.HTTPHeader.Set("Origin", origin)
	}
	if subprotocol != "" {
		opts.Subprotocols = []string{subprotocol}
	}
	conn, resp, err := websocket.Dial(ctx, e.wsURL, opts)
	if conn != nil {
		conn.SetReadLimit(2 << 20)
	}
	return conn, resp, err
}

func (e *wsTestEnv) mustDial(t *testing.T, origin, subprotocol string) *websocket.Conn {
	t.Helper()
	conn, resp, err := e.dial(t, origin, subprotocol)
	if resp != nil && resp.Body != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func sendHello(t *testing.T, conn *websocket.Conn, ticket string, rows, cols int, received uint64) {
	t.Helper()
	msg := map[string]any{
		"type":     "hello",
		"ticket":   ticket,
		"rows":     rows,
		"cols":     cols,
		"received": received,
	}
	b, _ := json.Marshal(msg)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, b); err != nil {
		t.Fatalf("send hello: %v", err)
	}
}

func readReady(t *testing.T, conn *websocket.Conn) wsReadyMessage {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	typ, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read ready: %v", err)
	}
	if typ != websocket.MessageText {
		t.Fatalf("expected text ready frame, got %v", typ)
	}
	var ready wsReadyMessage
	if err := json.Unmarshal(data, &ready); err != nil {
		t.Fatalf("decode ready: %v", err)
	}
	if ready.Type != "ready" {
		t.Fatalf("expected ready message, got %+v", ready)
	}
	return ready
}

func expectCloseCode(t *testing.T, conn *websocket.Conn, want websocket.StatusCode) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		_, _, err := conn.Read(ctx)
		if err != nil {
			got := websocket.CloseStatus(err)
			if got != want {
				t.Fatalf("expected close code %d, got %d (err=%v)", want, got, err)
			}
			return
		}
	}
}

func TestOutputBufferWrapAndOverflow(t *testing.T) {
	b := newOutputBuffer(10)
	b.write([]byte("012345"))
	if got, lost := b.slice(0); string(got) != "012345" || lost != 0 {
		t.Fatalf("initial slice = %q lost=%d", got, lost)
	}
	b.write([]byte("6789abc")) // total=13, holds 3..12 = "3456789abc"
	if got, lost := b.slice(5); string(got) != "56789abc" || lost != 0 {
		t.Fatalf("wrapped exact slice = %q lost=%d", got, lost)
	}
	if got, lost := b.slice(1); string(got) != "3456789abc" || lost != 2 {
		t.Fatalf("overflow slice = %q lost=%d, want 3456789abc lost=2", got, lost)
	}
	b.write([]byte("ABCDEFGHIJKLMN")) // >= cap
	if got, lost := b.slice(0); string(got) != "EFGHIJKLMN" || lost != 17 {
		t.Fatalf("large write slice = %q lost=%d", got, lost)
	}
	if got, lost := b.slice(b.end()); len(got) != 0 || lost != 0 {
		t.Fatalf("at end slice = %q lost=%d", got, lost)
	}
}

func TestWSHandshakeOriginSubprotocolHelloAndOversize(t *testing.T) {
	exec := collectionExec(func(ctx context.Context, _ string, _ []string, in io.Reader, out, _ io.Writer, _ bool, _, _ int) (int, error) {
		_, _ = io.WriteString(out, "hi")
		_, _ = io.Copy(io.Discard, in)
		return 0, nil
	})
	env := newWSTestEnv(t, exec, time.Minute, &collection.Options{})
	env.server.helloTimeout = 150 * time.Millisecond

	t.Run("bad origin rejected with 403", func(t *testing.T) {
		conn, resp, err := env.dial(t, "https://evil.example", WSSubprotocol)
		if resp != nil && resp.Body != nil {
			defer resp.Body.Close()
		}
		if err == nil {
			_ = conn.CloseNow()
			t.Fatal("expected bad origin to be rejected")
		}
		if resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected HTTP 403, got %v", resp)
		}
	})

	t.Run("wrong subprotocol rejected before upgrade", func(t *testing.T) {
		conn, resp, err := env.dial(t, testOrigin, "wrong.proto")
		if resp != nil && resp.Body != nil {
			defer resp.Body.Close()
		}
		if err == nil {
			_ = conn.CloseNow()
			t.Fatal("expected wrong subprotocol to be rejected")
		}
		if resp == nil || resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected HTTP 400, got %v", resp)
		}
	})

	t.Run("late hello closes with 4008", func(t *testing.T) {
		conn := env.mustDial(t, testOrigin, WSSubprotocol)
		defer conn.CloseNow()
		expectCloseCode(t, conn, wsCloseHelloTimeout)
	})

	t.Run("non-hello frame first closes with 4008", func(t *testing.T) {
		conn := env.mustDial(t, testOrigin, WSSubprotocol)
		defer conn.CloseNow()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = conn.Write(ctx, websocket.MessageBinary, []byte("early"))
		expectCloseCode(t, conn, wsCloseHelloTimeout)
	})

	t.Run("oversized frame closes with 1009", func(t *testing.T) {
		conn := env.mustDial(t, testOrigin, WSSubprotocol)
		defer conn.CloseNow()
		big := bytes.Repeat([]byte("a"), maxWSFrameBytes+1)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = conn.Write(ctx, websocket.MessageBinary, big)
		expectCloseCode(t, conn, websocket.StatusMessageTooBig)
	})

	t.Run("device outside AS closes with 4003", func(t *testing.T) {
		conn := env.mustDial(t, testOrigin, WSSubprotocol)
		defer conn.CloseNow()
		tok := env.issuer.signClaims(t, baseClaims(time.Now(), "jti-other-as", "attach", "NYC", ""))
		sendHello(t, conn, tok, 24, 80, 0)
		expectCloseCode(t, conn, wsCloseForbidden)
	})
}

func TestWSResizePingExitMetadataAndFailClosed(t *testing.T) {
	gotResize := make(chan terminal.Size, 1)
	release := make(chan struct{})
	exec := collectionExec(func(ctx context.Context, device string, _ []string, _ io.Reader, out, _ io.Writer, tty bool, rows, cols int) (int, error) {
		if device != "as3/MSP" || !tty || rows != 40 || cols != 120 {
			return 2, fmt.Errorf("unexpected start: device=%s tty=%v %dx%d", device, tty, rows, cols)
		}
		changes, stop := terminal.From(ctx).Subscribe()
		defer stop()
		_, _ = io.WriteString(out, "welcome")
		for {
			select {
			case sz := <-changes:
				if sz.Rows == 50 && sz.Cols == 132 {
					gotResize <- sz
				}
			case <-release:
				return 0, nil
			case <-ctx.Done():
				return 1, ctx.Err()
			}
		}
	})
	env := newWSTestEnv(t, exec, time.Minute, &collection.Options{})
	conn := env.mustDial(t, testOrigin, WSSubprotocol)
	defer conn.CloseNow()

	tok := env.issuer.signClaims(t, baseClaims(time.Now(), "jti-happy", "attach", "MSP", ""))
	sendHello(t, conn, tok, 40, 120, 0)
	ready := readReady(t, conn)
	if ready.Resumed || ready.Lost != 0 || ready.ShellID == "" {
		t.Fatalf("unexpected ready: %+v", ready)
	}

	// Read welcome output.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	typ, data, err := conn.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || string(data) != "welcome" {
		t.Fatalf("output: typ=%v data=%q err=%v", typ, data, err)
	}

	// Send ping -> pong.
	_ = conn.Write(ctx, websocket.MessageText, []byte(`{"type":"ping","t":12345}`))
	typ, data, err = conn.Read(ctx)
	if err != nil || typ != websocket.MessageText || !strings.Contains(string(data), `"pong"`) || !strings.Contains(string(data), "12345") {
		t.Fatalf("pong: typ=%v data=%q err=%v", typ, data, err)
	}

	// Send resize -> reaches backend.
	_ = conn.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","rows":50,"cols":132}`))
	select {
	case sz := <-gotResize:
		if sz.Rows != 50 || sz.Cols != 132 {
			t.Fatalf("unexpected resize: %+v", sz)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("resize did not reach backend")
	}

	// Trigger exit -> exit control frame then close 1000.
	close(release)
	typ, data, err = conn.Read(ctx)
	if err != nil || typ != websocket.MessageText {
		t.Fatalf("expected exit frame, got typ=%v data=%q err=%v", typ, data, err)
	}
	var exitMsg wsExitMessage
	if err := json.Unmarshal(data, &exitMsg); err != nil || exitMsg.Type != "exit" || exitMsg.Code != 0 {
		t.Fatalf("unexpected exit frame: %q %v", data, err)
	}
	expectCloseCode(t, conn, websocket.StatusNormalClosure)

	// Wait briefly for recording finalization.
	deadline := time.Now().Add(2 * time.Second)
	var meta collection.Metadata
	for time.Now().Before(deadline) {
		m, err := collection.ReadMetadata(env.dir, ready.ShellID)
		if err == nil && m.Status == "complete" {
			meta = m
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if meta.AuthMethod != "ticket" || meta.Actor != "stu-001" || meta.ActorKind != "student" ||
		meta.CourseSession != "cs-11111111-2222-3333-4444-555555555555" || meta.TicketID != "jti-happy" ||
		meta.KeyID != "kid-test-1" || meta.Group != "team3" || meta.AS != 3 {
		t.Fatalf("unexpected session metadata: %+v", meta)
	}
	if strings.Contains(env.logs.String(), tok) {
		t.Fatal("raw ticket appeared in logs")
	}

	var sawAttach, sawResize bool
	if err := collection.ReadEvents(env.dir, ready.ShellID, func(ev collection.Event) error {
		if ev.Type == "viewer_attach" && ev.Fields["jti"] == "jti-happy" && ev.Fields["course_session"] == meta.CourseSession {
			sawAttach = true
		}
		if ev.Type == "resize" {
			sawResize = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !sawAttach || !sawResize {
		t.Fatalf("missing events: viewer_attach=%v resize=%v", sawAttach, sawResize)
	}

	// Fail closed when collection store is absent.
	noStore := newWSTestEnv(t, exec, time.Minute, nil)
	conn2 := noStore.mustDial(t, testOrigin, WSSubprotocol)
	defer conn2.CloseNow()
	tok2 := noStore.issuer.signClaims(t, baseClaims(time.Now(), "jti-nostore", "attach", "MSP", ""))
	sendHello(t, conn2, tok2, 24, 80, 0)
	expectCloseCode(t, conn2, wsCloseRecordingUnavail)
}

func TestWSTakeoverAndWrongSubReattach(t *testing.T) {
	exec := collectionExec(func(ctx context.Context, _ string, _ []string, _ io.Reader, _, _ io.Writer, _ bool, _, _ int) (int, error) {
		<-ctx.Done()
		return 0, ctx.Err()
	})
	env := newWSTestEnv(t, exec, time.Minute, &collection.Options{})

	c1 := env.mustDial(t, testOrigin, WSSubprotocol)
	defer c1.CloseNow()
	sendHello(t, c1, env.issuer.signClaims(t, baseClaims(time.Now(), "jti-t1", "attach", "MSP", "")), 24, 80, 0)
	ready1 := readReady(t, c1)

	// Different sub cannot reattach.
	cBad := env.mustDial(t, testOrigin, WSSubprotocol)
	defer cBad.CloseNow()
	wrongSub := baseClaims(time.Now(), "jti-badsub", "reattach", "", ready1.ShellID)
	wrongSub.Subject = "stu-999"
	sendHello(t, cBad, env.issuer.signClaims(t, wrongSub), 24, 80, 0)
	expectCloseCode(t, cBad, wsCloseTicketRejected)

	// Same sub takes over: c1 closes with 4009, c2 gets ready.
	c2 := env.mustDial(t, testOrigin, WSSubprotocol)
	defer c2.CloseNow()
	sendHello(t, c2, env.issuer.signClaims(t, baseClaims(time.Now(), "jti-t2", "reattach", "", ready1.ShellID)), 24, 80, 0)
	ready2 := readReady(t, c2)
	if ready2.ShellID != ready1.ShellID || ready2.Resumed {
		t.Fatalf("unexpected takeover ready: %+v", ready2)
	}
	expectCloseCode(t, c1, wsCloseTakeover)
}

func TestWSGracePeriodExactResumeOverflowAndExpiry(t *testing.T) {
	t.Run("exact offset resume after drop", func(t *testing.T) {
		var mu sync.Mutex
		var outW io.Writer
		readyCh := make(chan struct{})
		doneCh := make(chan struct{})
		exec := collectionExec(func(ctx context.Context, _ string, _ []string, _ io.Reader, out, _ io.Writer, _ bool, _, _ int) (int, error) {
			mu.Lock()
			outW = out
			mu.Unlock()
			_, _ = io.WriteString(out, "part1-")
			close(readyCh)
			select {
			case <-doneCh:
				return 0, nil
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		})
		env := newWSTestEnv(t, exec, 5*time.Second, &collection.Options{})
		c1 := env.mustDial(t, testOrigin, WSSubprotocol)
		sendHello(t, c1, env.issuer.signClaims(t, baseClaims(time.Now(), "jti-r1", "attach", "MSP", "")), 24, 80, 0)
		ready1 := readReady(t, c1)
		<-readyCh

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, first, err := c1.Read(ctx)
		if err != nil || string(first) != "part1-" {
			t.Fatalf("first read: %q %v", first, err)
		}
		// Drop the viewer.
		_ = c1.Close(websocket.StatusGoingAway, "drop")
		time.Sleep(50 * time.Millisecond)

		// Backend keeps emitting while detached.
		mu.Lock()
		_, _ = io.WriteString(outW, "part2-missed")
		mu.Unlock()

		// Reattach with exact byte offset and a new course_session.
		c2 := env.mustDial(t, testOrigin, WSSubprotocol)
		defer c2.CloseNow()
		re := baseClaims(time.Now(), "jti-r2", "reattach", "", ready1.ShellID)
		re.CourseSession = "cs-reattached"
		sendHello(t, c2, env.issuer.signClaims(t, re), 24, 80, uint64(len(first)))
		ready2 := readReady(t, c2)
		if !ready2.Resumed || ready2.Lost != 0 {
			t.Fatalf("expected exact resume, got %+v", ready2)
		}
		_, missed, err := c2.Read(ctx)
		if err != nil || string(missed) != "part2-missed" {
			t.Fatalf("replayed bytes = %q err=%v", missed, err)
		}
		close(doneCh)
		expectCloseCode(t, c2, websocket.StatusNormalClosure)

		var sawDetach, sawReattach, sawResume bool
		_ = collection.ReadEvents(env.dir, ready1.ShellID, func(ev collection.Event) error {
			switch ev.Type {
			case "viewer_detach":
				sawDetach = true
			case "viewer_attach":
				if ev.Fields["jti"] == "jti-r2" && ev.Fields["course_session"] == "cs-reattached" {
					sawReattach = true
				}
			case "resume":
				if ev.Fields["resumed"] == true && ev.Fields["lost"] == float64(0) {
					sawResume = true
				}
			}
			return nil
		})
		if !sawDetach || !sawReattach || !sawResume {
			t.Fatalf("missing grace events: detach=%v reattach=%v resume=%v", sawDetach, sawReattach, sawResume)
		}
	})

	t.Run("buffer overflow reports lost and sends notice", func(t *testing.T) {
		var mu sync.Mutex
		var outW io.Writer
		readyCh := make(chan struct{})
		exec := collectionExec(func(ctx context.Context, _ string, _ []string, _ io.Reader, out, _ io.Writer, _ bool, _, _ int) (int, error) {
			mu.Lock()
			outW = out
			mu.Unlock()
			_, _ = io.WriteString(out, "start")
			close(readyCh)
			<-ctx.Done()
			return 0, ctx.Err()
		})
		env := newWSTestEnv(t, exec, 5*time.Second, &collection.Options{})
		c1 := env.mustDial(t, testOrigin, WSSubprotocol)
		sendHello(t, c1, env.issuer.signClaims(t, baseClaims(time.Now(), "jti-o1", "attach", "MSP", "")), 24, 80, 0)
		ready1 := readReady(t, c1)
		<-readyCh

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, first, err := c1.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = c1.Close(websocket.StatusGoingAway, "drop")
		time.Sleep(50 * time.Millisecond)

		overflow := wsReplayBufferCap + 123
		payload := bytes.Repeat([]byte("X"), overflow)
		mu.Lock()
		_, _ = outW.Write(payload)
		mu.Unlock()

		c2 := env.mustDial(t, testOrigin, WSSubprotocol)
		defer c2.CloseNow()
		sendHello(t, c2, env.issuer.signClaims(t, baseClaims(time.Now(), "jti-o2", "reattach", "", ready1.ShellID)), 24, 80, uint64(len(first)))
		ready2 := readReady(t, c2)
		if !ready2.Resumed || ready2.Lost != 123 {
			t.Fatalf("expected lost=123, got %+v", ready2)
		}
		// Drain replayed bytes and confirm output_lost notice arrives.
		var replayed int
		var sawNotice bool
		for !sawNotice {
			typ, data, err := c2.Read(ctx)
			if err != nil {
				t.Fatalf("reading overflow replay: %v", err)
			}
			switch typ {
			case websocket.MessageBinary:
				replayed += len(data)
			case websocket.MessageText:
				var n wsNoticeMessage
				if json.Unmarshal(data, &n) == nil && n.Type == "notice" && n.Code == "output_lost" {
					sawNotice = true
				}
			}
		}
		if replayed != wsReplayBufferCap {
			t.Fatalf("replayed %d bytes, want %d", replayed, wsReplayBufferCap)
		}
	})

	t.Run("grace expiry ends shell with grace_expired", func(t *testing.T) {
		exec := collectionExec(func(ctx context.Context, _ string, _ []string, _ io.Reader, _, _ io.Writer, _ bool, _, _ int) (int, error) {
			<-ctx.Done()
			return 0, ctx.Err()
		})
		env := newWSTestEnv(t, exec, 150*time.Millisecond, &collection.Options{})
		c1 := env.mustDial(t, testOrigin, WSSubprotocol)
		sendHello(t, c1, env.issuer.signClaims(t, baseClaims(time.Now(), "jti-g1", "attach", "MSP", "")), 24, 80, 0)
		ready1 := readReady(t, c1)
		_ = c1.Close(websocket.StatusGoingAway, "drop")

		deadline := time.Now().Add(3 * time.Second)
		var meta collection.Metadata
		for time.Now().Before(deadline) {
			m, err := collection.ReadMetadata(env.dir, ready1.ShellID)
			if err == nil && m.Status == "complete" && m.Reason == "grace_expired" {
				meta = m
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if meta.Reason != "grace_expired" {
			t.Fatalf("expected grace_expired reason, got %+v", meta)
		}
		var sawExpired bool
		_ = collection.ReadEvents(env.dir, ready1.ShellID, func(ev collection.Event) error {
			if ev.Type == "grace_expired" {
				sawExpired = true
			}
			return nil
		})
		if !sawExpired {
			t.Fatal("missing grace_expired event")
		}

		// Reattach after expiry closes with 4013.
		c2 := env.mustDial(t, testOrigin, WSSubprotocol)
		defer c2.CloseNow()
		sendHello(t, c2, env.issuer.signClaims(t, baseClaims(time.Now(), "jti-g2", "reattach", "", ready1.ShellID)), 24, 80, 0)
		expectCloseCode(t, c2, wsCloseShellUnavailable)
	})
}

func TestWSSizeCapReachedClosesWith4010(t *testing.T) {
	exec := collectionExec(func(ctx context.Context, _ string, _ []string, _ io.Reader, out, _ io.Writer, _ bool, _, _ int) (int, error) {
		_, _ = out.Write(bytes.Repeat([]byte("Z"), 8192))
		<-ctx.Done()
		return 1, ctx.Err()
	})
	env := newWSTestEnv(t, exec, time.Minute, &collection.Options{
		MaxSessionBytes: 4096,
		MaxTotalBytes:   16384,
	})
	conn := env.mustDial(t, testOrigin, WSSubprotocol)
	defer conn.CloseNow()
	sendHello(t, conn, env.issuer.signClaims(t, baseClaims(time.Now(), "jti-cap", "attach", "MSP", "")), 24, 80, 0)
	_ = readReady(t, conn)
	expectCloseCode(t, conn, wsCloseSizeCapReached)
}

func TestWSRecordingDoesNotFailOnNilExecError(t *testing.T) {
	exec := collectionExec(func(context.Context, string, []string, io.Reader, io.Writer, io.Writer, bool, int, int) (int, error) {
		return 0, errors.New("boom")
	})
	env := newWSTestEnv(t, exec, time.Minute, &collection.Options{})
	conn := env.mustDial(t, testOrigin, WSSubprotocol)
	defer conn.CloseNow()
	sendHello(t, conn, env.issuer.signClaims(t, baseClaims(time.Now(), "jti-err", "attach", "MSP", "")), 24, 80, 0)
	ready := readReady(t, conn)
	expectCloseCode(t, conn, websocket.StatusNormalClosure)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if m, err := collection.ReadMetadata(env.dir, ready.ShellID); err == nil && m.Status == "incomplete" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("expected incomplete recording on exec error")
}

func TestWSHelloSizeIsClamped(t *testing.T) {
	type start struct{ rows, cols int }
	started := make(chan start, 1)
	exec := collectionExec(func(ctx context.Context, _ string, _ []string, _ io.Reader, _, _ io.Writer, _ bool, rows, cols int) (int, error) {
		started <- start{rows, cols}
		<-ctx.Done()
		return 0, ctx.Err()
	})
	env := newWSTestEnv(t, exec, time.Minute, &collection.Options{})
	conn := env.mustDial(t, testOrigin, WSSubprotocol)
	defer conn.CloseNow()
	sendHello(t, conn, env.issuer.signClaims(t, baseClaims(time.Now(), "jti-clamp", "attach", "MSP", "")), 9999, -3, 0)
	ready := readReady(t, conn)
	if ready.ShellID == "" {
		t.Fatal("expected a shell for an out-of-range size")
	}
	select {
	case got := <-started:
		if got.rows != 500 || got.cols != 1 {
			t.Fatalf("size not clamped: %dx%d, want 500x1", got.rows, got.cols)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shell did not start")
	}
}

func TestNewRefusesWebSocketWithoutRecording(t *testing.T) {
	dir := t.TempDir()
	jwksPath := filepath.Join(dir, "jwks.json")
	writeJWKS(t, jwksPath, newTestIssuer(t, "k1"))
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(key)
	exec := collectionExec(func(context.Context, string, []string, io.Reader, io.Writer, io.Writer, bool, int, int) (int, error) {
		return 0, nil
	})
	_, err := New(Config{
		Topology: twoASTopology(),
		Exec:     exec,
		HostKey:  signer,
		WSListen: "127.0.0.1:0",
		WSOrigin: testOrigin,
		JWKSPath: jwksPath,
	})
	if err == nil || !strings.Contains(err.Error(), "recording") {
		t.Fatalf("expected New to refuse a WebSocket front end without recording, got %v", err)
	}
}
