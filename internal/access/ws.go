package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/HongyuHe/twinet/internal/collection"
	"github.com/HongyuHe/twinet/internal/terminal"
)

const (
	// WSSubprotocol is the required WebSocket subprotocol for /term.
	WSSubprotocol = "twinet.term.v1"

	wsPath              = "/term"
	defaultHelloTimeout = 5 * time.Second
	maxWSFrameBytes     = 64 << 10
	wsReplayBufferCap   = 1 << 20
	wsViewerQueueCap    = 2 << 20
	wsWriteTimeout      = 10 * time.Second
	wsInputQueueLen     = 64

	// WebSocket close codes defined in workspace-interfaces.md section 2.
	wsCloseTicketRejected   websocket.StatusCode = 4001
	wsCloseForbidden        websocket.StatusCode = 4003
	wsCloseHelloTimeout     websocket.StatusCode = 4008
	wsCloseTakeover         websocket.StatusCode = 4009
	wsCloseSizeCapReached   websocket.StatusCode = 4010
	wsCloseRecordingUnavail websocket.StatusCode = 4011
	wsCloseHookMissing      websocket.StatusCode = 4012
	wsCloseShellUnavailable websocket.StatusCode = 4013
)

type wsClientMessage struct {
	Type     string          `json:"type"`
	Ticket   string          `json:"ticket,omitempty"`
	Rows     int             `json:"rows,omitempty"`
	Cols     int             `json:"cols,omitempty"`
	Received uint64          `json:"received,omitempty"`
	T        json.RawMessage `json:"t,omitempty"`
}

type wsReadyMessage struct {
	Type    string `json:"type"`
	ShellID string `json:"shell_id"`
	Resumed bool   `json:"resumed"`
	Lost    uint64 `json:"lost"`
}

type wsPongMessage struct {
	Type string          `json:"type"`
	T    json.RawMessage `json:"t,omitempty"`
}

type wsNoticeMessage struct {
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type wsExitMessage struct {
	Type   string `json:"type"`
	Code   int    `json:"code"`
	Reason string `json:"reason"`
}

// WSHandler returns an http.Handler serving the /term WebSocket endpoint.
func (s *Server) WSHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(wsPath, s.handleWS)
	return mux
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	if s.tickets == nil || s.cfg.WSOrigin == "" {
		http.Error(w, "websocket terminal disabled", http.StatusServiceUnavailable)
		return
	}
	// Exact Origin match before upgrade (interfaces section 2).
	if r.Header.Get("Origin") != s.cfg.WSOrigin {
		s.cfg.Logger.Warn("websocket rejected", "reason", "origin mismatch", "origin", r.Header.Get("Origin"))
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !offersSubprotocol(r.Header.Values("Sec-WebSocket-Protocol"), WSSubprotocol) {
		s.cfg.Logger.Warn("websocket rejected", "reason", "missing required subprotocol")
		http.Error(w, "unsupported subprotocol", http.StatusBadRequest)
		return
	}

	// Origin was already validated exactly above, so skip coder/websocket's
	// pattern-based check.
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:       []string{WSSubprotocol},
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	if conn.Subprotocol() != WSSubprotocol {
		_ = conn.Close(websocket.StatusProtocolError, "unsupported subprotocol")
		return
	}
	conn.SetReadLimit(maxWSFrameBytes)

	s.connections.Add(1)
	defer s.connections.Done()

	s.serveWSConn(r.Context(), conn, r.RemoteAddr)
}

func offersSubprotocol(values []string, want string) bool {
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			if strings.TrimSpace(part) == want {
				return true
			}
		}
	}
	return false
}

func (s *Server) serveWSConn(reqCtx context.Context, conn *websocket.Conn, remoteAddr string) {
	helloTimeout := s.helloTimeout
	if helloTimeout <= 0 {
		helloTimeout = defaultHelloTimeout
	}
	type helloRead struct {
		msgType websocket.MessageType
		payload []byte
		err     error
	}
	readCh := make(chan helloRead, 1)
	helloReadCtx, cancelHelloRead := context.WithCancel(reqCtx)
	defer cancelHelloRead()
	go func() {
		mt, data, rerr := conn.Read(helloReadCtx)
		readCh <- helloRead{msgType: mt, payload: data, err: rerr}
	}()

	timer := time.NewTimer(helloTimeout)
	var first helloRead
	select {
	case first = <-readCh:
		if !timer.Stop() {
			<-timer.C
		}
	case <-timer.C:
		_ = conn.Close(wsCloseHelloTimeout, "hello timeout")
		cancelHelloRead()
		<-readCh
		return
	}
	msgType, payload, err := first.msgType, first.payload, first.err
	if err != nil {
		if websocket.CloseStatus(err) == -1 {
			_ = conn.Close(websocket.StatusInternalError, "read error")
		}
		return
	}
	if msgType != websocket.MessageText {
		_ = conn.Close(wsCloseHelloTimeout, "expected hello")
		return
	}
	var hello wsClientMessage
	if err := json.Unmarshal(payload, &hello); err != nil || hello.Type != "hello" {
		_ = conn.Close(wsCloseHelloTimeout, "expected hello")
		return
	}

	verified, err := s.tickets.Verify(hello.Ticket)
	if err != nil {
		_ = conn.Close(wsCloseTicketRejected, ErrInvalidTicket.Error())
		return
	}
	claims := verified.Claims

	rows, cols := normalizeInitialSize(hello.Rows, hello.Cols)

	switch claims.Op {
	case "attach":
		deviceID, err := s.resolve(Session{AS: claims.AS}, claims.Device)
		if err != nil {
			s.cfg.Logger.Warn("websocket attach denied", "reason", err.Error(), "as", claims.AS, "device", claims.Device, "jti", claims.ID)
			_ = conn.Close(wsCloseForbidden, "device not allowed")
			return
		}
		shell, viewer, err := s.startWSShell(conn, reqCtx, verified, deviceID, remoteAddr, rows, cols)
		if err != nil {
			if errors.Is(err, errRecordingUnavailable) {
				_ = conn.Close(wsCloseRecordingUnavail, "recording unavailable")
				return
			}
			s.cfg.Logger.Error("websocket start shell failed", "error", err, "jti", claims.ID)
			_ = conn.Close(websocket.StatusInternalError, "gateway error")
			return
		}
		s.runWSViewer(shell, viewer)

	case "reattach":
		reqRows, reqCols := 0, 0
		if hello.Rows != 0 || hello.Cols != 0 {
			reqRows, reqCols = rows, cols
		}
		shell, viewer, code, reason := s.reattachWSShell(conn, reqCtx, verified, hello.Received, reqRows, reqCols)
		if viewer == nil {
			_ = conn.Close(code, reason)
			return
		}
		s.runWSViewer(shell, viewer)

	default:
		s.cfg.Logger.Warn("websocket rejected", "reason", "op not valid for /term", "op", claims.Op, "jti", claims.ID)
		_ = conn.Close(wsCloseTicketRejected, ErrInvalidTicket.Error())
	}
}

// normalizeInitialSize fills in a missing size (24x80) and clamps the rest to
// 1-500, the range resize accepts. A browser that reports an odd size gets a
// usable terminal rather than a close code it would retry forever.
func normalizeInitialSize(rows, cols int) (int, int) {
	if rows == 0 {
		rows = 24
	}
	if cols == 0 {
		cols = 80
	}
	return min(max(rows, 1), 500), min(max(cols, 1), 500)
}

var errRecordingUnavailable = errors.New("recording unavailable")

func (s *Server) startWSShell(conn *websocket.Conn, parentCtx context.Context, vt *VerifiedTicket, deviceID, remoteAddr string, rows, cols int) (*wsShell, *wsViewer, error) {
	if s.cfg.Collection == nil {
		s.cfg.Logger.Error("websocket refused: recording store is not configured")
		return nil, nil, errRecordingUnavailable
	}
	claims := vt.Claims
	sess := Session{
		Group:         claims.Team,
		AS:            claims.AS,
		Device:        deviceID,
		Actor:         claims.Subject,
		ActorKind:     claims.Kind,
		CourseSession: claims.CourseSession,
		TicketID:      claims.ID,
		KeyID:         vt.KeyID,
		AuthMethod:    "ticket",
		RemoteAddress: remoteAddr,
	}

	shellCtx, cancel := context.WithCancel(context.Background())
	control := terminal.New(uint32(rows), uint32(cols))
	shellCtx = terminal.With(shellCtx, control)

	rawCh := newWSShellChannel()
	wrapped, rec, err := s.startRecording(rawCh, sess, true, rows, cols, cancel)
	if err != nil {
		cancel()
		rawCh.closeInput()
		s.cfg.Logger.Error("websocket refused: cannot start recording", "error", err)
		return nil, nil, errRecordingUnavailable
	}

	shellID := rec.ID()
	shell := &wsShell{
		server:    s,
		id:        shellID,
		sub:       claims.Subject,
		ctx:       shellCtx,
		cancel:    cancel,
		control:   control,
		recording: rec,
		channel:   rawCh,
		done:      make(chan struct{}),
		replay:    newOutputBuffer(wsReplayBufferCap),
	}
	rawCh.shell = shell

	if err := rec.Add("viewer_attach", nil, map[string]any{
		"source":         "gateway",
		"jti":            claims.ID,
		"course_session": claims.CourseSession,
		"actor_kind":     claims.Kind,
		"reattach":       false,
	}); err != nil {
		cancel()
		rawCh.closeInput()
		_ = rec.Close("incomplete", err.Error(), -1)
		return nil, nil, errRecordingUnavailable
	}

	viewer := newWSViewer(parentCtx, conn, shell)
	readyBytes, _ := json.Marshal(wsReadyMessage{
		Type:    "ready",
		ShellID: shellID,
		Resumed: false,
		Lost:    0,
	})
	viewer.enqueue(websocket.MessageText, readyBytes)

	shell.mu.Lock()
	shell.viewer = viewer
	shell.mu.Unlock()

	s.wsMu.Lock()
	if s.wsShells == nil {
		s.wsShells = map[string]*wsShell{}
	}
	s.wsShells[shellID] = shell
	s.wsMu.Unlock()

	s.connections.Add(1)
	go func() {
		defer s.connections.Done()
		s.runWSShell(shell, wrapped, sess, rows, cols)
	}()

	return shell, viewer, nil
}

func (s *Server) reattachWSShell(conn *websocket.Conn, parentCtx context.Context, vt *VerifiedTicket, received uint64, reqRows, reqCols int) (*wsShell, *wsViewer, websocket.StatusCode, string) {
	claims := vt.Claims
	s.wsMu.Lock()
	shell := s.wsShells[claims.ShellID]
	s.wsMu.Unlock()
	if shell == nil {
		s.cfg.Logger.Warn("websocket reattach denied", "reason", "unknown shell_id", "shell_id", claims.ShellID, "jti", claims.ID)
		return nil, nil, wsCloseShellUnavailable, "shell unavailable"
	}

	viewer := newWSViewer(parentCtx, conn, shell)

	shell.mu.Lock()
	if shell.ended {
		shell.mu.Unlock()
		s.cfg.Logger.Warn("websocket reattach denied", "reason", "shell ended", "shell_id", claims.ShellID, "jti", claims.ID)
		return nil, nil, wsCloseShellUnavailable, "shell unavailable"
	}
	if shell.sub != claims.Subject {
		shell.mu.Unlock()
		s.cfg.Logger.Warn("websocket reattach denied", "reason", "sub mismatch", "shell_id", claims.ShellID, "jti", claims.ID)
		return nil, nil, wsCloseTicketRejected, ErrInvalidTicket.Error()
	}

	if shell.graceTimer != nil {
		shell.graceTimer.Stop()
		shell.graceTimer = nil
	}
	old := shell.viewer
	shell.viewer = viewer

	end := shell.replay.end()
	var (
		resumed      bool
		lost         uint64
		replayData   []byte
		redraw       bool
		resumeReason string
	)
	switch {
	case received == 0:
		resumed = false
		redraw = true
		resumeReason = "reload"
	case received > end:
		resumed = false
		redraw = true
		resumeReason = "offset_ahead"
	default:
		resumed = true
		replayData, lost = shell.replay.slice(received)
	}

	readyBytes, _ := json.Marshal(wsReadyMessage{
		Type:    "ready",
		ShellID: shell.id,
		Resumed: resumed,
		Lost:    lost,
	})
	viewer.enqueue(websocket.MessageText, readyBytes)
	if len(replayData) > 0 {
		for len(replayData) > 0 {
			n := min(len(replayData), maxWSFrameBytes)
			chunk := make([]byte, n)
			copy(chunk, replayData[:n])
			viewer.enqueue(websocket.MessageBinary, chunk)
			replayData = replayData[n:]
		}
	}
	if lost > 0 {
		noticeBytes, _ := json.Marshal(wsNoticeMessage{
			Type:    "notice",
			Code:    "output_lost",
			Message: fmt.Sprintf("%d bytes of output were not delivered", lost),
		})
		viewer.enqueue(websocket.MessageText, noticeBytes)
	}
	shell.mu.Unlock()

	if old != nil {
		old.forceClose(wsCloseTakeover, "opened elsewhere")
		if err := shell.recording.Add("viewer_detach", nil, map[string]any{
			"source": "gateway",
			"reason": "takeover",
			"offset": end,
		}); err != nil {
			shell.failRecording(err)
			viewer.forceClose(wsCloseRecordingUnavail, "recording unavailable")
			return nil, nil, wsCloseRecordingUnavail, "recording unavailable"
		}
	}

	if err := shell.recording.Add("viewer_attach", nil, map[string]any{
		"source":         "gateway",
		"jti":            claims.ID,
		"course_session": claims.CourseSession,
		"actor_kind":     claims.Kind,
		"reattach":       true,
	}); err != nil {
		shell.failRecording(err)
		viewer.forceClose(wsCloseRecordingUnavail, "recording unavailable")
		return nil, nil, wsCloseRecordingUnavail, "recording unavailable"
	}

	resumeFields := map[string]any{
		"source":   "gateway",
		"resumed":  resumed,
		"received": received,
		"offset":   end,
		"lost":     lost,
		"redraw":   redraw,
	}
	if resumeReason != "" {
		resumeFields["reason"] = resumeReason
	}
	if err := shell.recording.Add("resume", nil, resumeFields); err != nil {
		shell.failRecording(err)
		viewer.forceClose(wsCloseRecordingUnavail, "recording unavailable")
		return nil, nil, wsCloseRecordingUnavail, "recording unavailable"
	}

	if redraw {
		rows, cols := reqRows, reqCols
		if rows == 0 || cols == 0 {
			rows, cols = 24, 80
		}
		shell.triggerRedraw(rows, cols)
	}

	return shell, viewer, 0, ""
}

func (s *Server) runWSShell(shell *wsShell, ch Channel, sess Session, rows, cols int) {
	cmd := []string{"bash", "-i"}
	code, runErr := s.executeSession(shell.ctx, ch, sess, sess.Device, cmd, true, rows, cols, true)

	shell.mu.Lock()
	if shell.graceTimer != nil {
		shell.graceTimer.Stop()
		shell.graceTimer = nil
	}
	endReason := shell.endReason
	shell.ended = true
	viewer := shell.viewer
	shell.viewer = nil
	shell.mu.Unlock()

	shell.channel.closeInput()
	close(shell.done)
	shell.cancel()

	recErr := shell.recording.Err()
	status := "complete"
	closeReason := ""
	wsCode := websocket.StatusNormalClosure
	wsReason := "exited"

	switch {
	case endReason == "grace_expired":
		// Nothing was lost: the shell was recorded to the end, then ended on
		// purpose. "incomplete" stays reserved for recordings that may miss data.
		status = "complete"
		closeReason = "grace_expired"
		wsCode = wsCloseShellUnavailable
		wsReason = "grace_expired"
		_ = shell.recording.Add("grace_expired", nil, map[string]any{"source": "gateway"})
	case errors.Is(runErr, errHookMissing):
		status = "refused"
		closeReason = runErr.Error()
		wsCode = wsCloseHookMissing
		wsReason = "device shell has no recording hook"
	case endReason == "gateway shutdown":
		status = "incomplete"
		closeReason = "gateway shutdown"
		wsCode = websocket.StatusGoingAway
		wsReason = "gateway shutdown"
	case recErr != nil:
		status = "incomplete"
		closeReason = recErr.Error()
		if strings.Contains(recErr.Error(), "byte limit") {
			wsCode = wsCloseSizeCapReached
			wsReason = "recording size cap reached"
		} else {
			wsCode = wsCloseRecordingUnavail
			wsReason = "recording unavailable"
		}
	case runErr != nil:
		status = "incomplete"
		closeReason = runErr.Error()
		wsReason = "error"
	}

	if err := shell.recording.Close(status, closeReason, code); err != nil {
		s.cfg.Logger.Error("finalizing websocket recording", "shell_id", shell.id, "error", err)
		if wsCode == websocket.StatusNormalClosure {
			wsCode = wsCloseRecordingUnavail
			wsReason = "recording unavailable"
		}
	}

	s.wsMu.Lock()
	delete(s.wsShells, shell.id)
	s.wsMu.Unlock()

	if viewer != nil {
		if wsCode == websocket.StatusNormalClosure {
			exitBytes, _ := json.Marshal(wsExitMessage{
				Type:   "exit",
				Code:   code,
				Reason: wsReason,
			})
			viewer.enqueue(websocket.MessageText, exitBytes)
		}
		viewer.enqueueClose(wsCode, wsReason)
	}
}

func (s *Server) runWSViewer(shell *wsShell, viewer *wsViewer) {
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		viewer.writeLoop()
	}()

	detachReason := "disconnect"
	for {
		msgType, data, err := viewer.conn.Read(viewer.ctx)
		if err != nil {
			if st := websocket.CloseStatus(err); st != -1 {
				detachReason = fmt.Sprintf("close_%d", st)
			} else if errors.Is(err, context.Canceled) {
				detachReason = "canceled"
			}
			break
		}
		switch msgType {
		case websocket.MessageBinary:
			if len(data) == 0 {
				continue
			}
			buf := make([]byte, len(data))
			copy(buf, data)
			select {
			case shell.channel.inCh <- buf:
			case <-viewer.ctx.Done():
				goto done
			case <-shell.done:
				goto done
			}
		case websocket.MessageText:
			var msg wsClientMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				s.cfg.Logger.Debug("ignoring malformed websocket control frame", "shell_id", shell.id, "error", err)
				continue
			}
			switch msg.Type {
			case "resize":
				if msg.Rows < 1 || msg.Rows > 500 || msg.Cols < 1 || msg.Cols > 500 {
					s.cfg.Logger.Debug("ignoring invalid resize", "shell_id", shell.id, "rows", msg.Rows, "cols", msg.Cols)
					continue
				}
				shell.control.Resize(uint32(msg.Rows), uint32(msg.Cols))
				if err := shell.recording.Add("resize", nil, map[string]any{"rows": msg.Rows, "cols": msg.Cols}); err != nil {
					shell.failRecording(err)
					detachReason = "recording_error"
					goto done
				}
			case "ping":
				pong, _ := json.Marshal(wsPongMessage{Type: "pong", T: msg.T})
				viewer.enqueue(websocket.MessageText, pong)
			default:
				s.cfg.Logger.Debug("ignoring unknown websocket control message", "shell_id", shell.id, "type", msg.Type)
			}
		}
	}
done:
	viewer.stop()
	<-writerDone
	shell.detach(viewer, detachReason)
}

func (s *Server) closeWSShells(reason string) {
	s.wsMu.Lock()
	shells := make([]*wsShell, 0, len(s.wsShells))
	for _, sh := range s.wsShells {
		shells = append(shells, sh)
	}
	s.wsMu.Unlock()
	for _, sh := range shells {
		sh.end(reason)
	}
}

type wsShell struct {
	server    *Server
	id        string
	sub       string
	ctx       context.Context
	cancel    context.CancelFunc
	control   *terminal.Control
	recording *collection.Recording
	channel   *wsShellChannel
	done      chan struct{}

	mu         sync.Mutex
	viewer     *wsViewer
	replay     *outputBuffer
	graceTimer *time.Timer
	ended      bool
	endReason  string
}

func (sh *wsShell) emitOutput(p []byte) {
	if len(p) == 0 {
		return
	}
	sh.mu.Lock()
	sh.replay.write(p)
	viewer := sh.viewer
	var stalled bool
	if viewer != nil {
		cp := make([]byte, len(p))
		copy(cp, p)
		stalled = !viewer.enqueue(websocket.MessageBinary, cp)
		if stalled {
			sh.viewer = nil
		}
	}
	sh.mu.Unlock()

	if stalled && viewer != nil {
		viewer.forceClose(websocket.StatusGoingAway, "slow consumer")
		sh.afterDetach(viewer, "slow_consumer")
	}
}

func (sh *wsShell) detach(v *wsViewer, reason string) {
	sh.mu.Lock()
	if sh.viewer != v || sh.ended {
		sh.mu.Unlock()
		return
	}
	sh.viewer = nil
	sh.mu.Unlock()
	sh.afterDetach(v, reason)
}

func (sh *wsShell) afterDetach(_ *wsViewer, reason string) {
	sh.mu.Lock()
	if sh.ended || sh.viewer != nil {
		sh.mu.Unlock()
		return
	}
	offset := sh.replay.end()
	grace := sh.server.cfg.GracePeriod
	if grace <= 0 {
		grace = defaultGracePeriod
	}
	if sh.graceTimer != nil {
		sh.graceTimer.Stop()
	}
	sh.graceTimer = time.AfterFunc(grace, func() {
		sh.end("grace_expired")
	})
	sh.mu.Unlock()

	if err := sh.recording.Add("viewer_detach", nil, map[string]any{
		"source":        "gateway",
		"reason":        reason,
		"offset":        offset,
		"grace_seconds": int(grace.Seconds()),
	}); err != nil {
		sh.failRecording(err)
	}
}

func (sh *wsShell) end(reason string) {
	sh.mu.Lock()
	if sh.ended {
		sh.mu.Unlock()
		return
	}
	sh.endReason = reason
	if sh.graceTimer != nil {
		sh.graceTimer.Stop()
		sh.graceTimer = nil
	}
	viewer := sh.viewer
	sh.mu.Unlock()

	sh.channel.closeInput()
	sh.cancel()
	if viewer != nil {
		viewer.forceClose(websocket.StatusGoingAway, reason)
	}
}

func (sh *wsShell) failRecording(err error) {
	sh.server.cfg.Logger.Error("websocket recording failed", "shell_id", sh.id, "error", err)
	sh.end("recording_error")
}

func (sh *wsShell) triggerRedraw(rows, cols int) {
	if rows < 1 || cols < 1 || rows > 500 || cols > 500 {
		return
	}
	// Nudge the width or height briefly so the PTY receives SIGWINCH even when
	// the reloaded page reports the exact same dimensions.
	nudgeRows, nudgeCols := uint32(rows), uint32(cols)
	switch {
	case cols > 1:
		nudgeCols = uint32(cols - 1)
	case rows > 1:
		nudgeRows = uint32(rows - 1)
	default:
		sh.control.Resize(uint32(rows), uint32(cols))
		return
	}
	sh.control.Resize(nudgeRows, nudgeCols)
	go func() {
		timer := time.NewTimer(25 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
			sh.control.Resize(uint32(rows), uint32(cols))
		case <-sh.done:
		}
	}()
}

// wsShellChannel implements Channel for a WebSocket-backed shell. Input survives
// viewer detach/reattach; output feeds the replay buffer and active viewer.
type wsShellChannel struct {
	shell *wsShell

	inCh    chan []byte
	pending []byte
	inMu    sync.Mutex
	inDone  chan struct{}
	closeOp sync.Once
}

func newWSShellChannel() *wsShellChannel {
	return &wsShellChannel{
		inCh:   make(chan []byte, wsInputQueueLen),
		inDone: make(chan struct{}),
	}
}

func (c *wsShellChannel) closeInput() {
	c.closeOp.Do(func() { close(c.inDone) })
}

func (c *wsShellChannel) Read(p []byte) (int, error) {
	return c.ReadContext(context.Background(), p)
}

func (c *wsShellChannel) ReadContext(ctx context.Context, p []byte) (int, error) {
	c.inMu.Lock()
	defer c.inMu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(c.pending) == 0 {
		select {
		case data := <-c.inCh:
			c.pending = data
		case <-c.inDone:
			return 0, io.EOF
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *wsShellChannel) Write(p []byte) (int, error) {
	if c.shell != nil {
		c.shell.emitOutput(p)
	}
	return len(p), nil
}

func (c *wsShellChannel) Stderr() io.ReadWriter {
	return wsStderr{ch: c}
}

func (c *wsShellChannel) Close() error {
	c.closeInput()
	return nil
}

type wsStderr struct{ ch *wsShellChannel }

func (wsStderr) Read([]byte) (int, error) { return 0, io.EOF }
func (s wsStderr) Write(p []byte) (int, error) {
	return s.ch.Write(p)
}

type wsQueuedFrame struct {
	kind    websocket.MessageType
	data    []byte
	isClose bool
	code    websocket.StatusCode
	reason  string
}

type wsViewer struct {
	conn   *websocket.Conn
	ctx    context.Context
	cancel context.CancelFunc
	shell  *wsShell

	mu     sync.Mutex
	cond   *sync.Cond
	queue  []wsQueuedFrame
	queued int
	closed bool
}

func newWSViewer(parent context.Context, conn *websocket.Conn, shell *wsShell) *wsViewer {
	ctx, cancel := context.WithCancel(parent)
	v := &wsViewer{conn: conn, ctx: ctx, cancel: cancel, shell: shell}
	v.cond = sync.NewCond(&v.mu)
	return v
}

func (v *wsViewer) enqueue(kind websocket.MessageType, data []byte) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed || v.queued+len(data) > wsViewerQueueCap {
		return false
	}
	v.queue = append(v.queue, wsQueuedFrame{kind: kind, data: data})
	v.queued += len(data)
	v.cond.Signal()
	return true
}

func (v *wsViewer) enqueueClose(code websocket.StatusCode, reason string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return
	}
	v.queue = append(v.queue, wsQueuedFrame{isClose: true, code: code, reason: reason})
	v.closed = true
	v.cond.Signal()
}

func (v *wsViewer) stop() {
	v.mu.Lock()
	v.closed = true
	v.cond.Broadcast()
	v.mu.Unlock()
	v.cancel()
}

// forceClose sends the close frame first and cancels the viewer's context only
// afterwards. Cancelling first makes coder/websocket drop the TCP connection
// without a close frame, so the browser sees 1006 instead of the real code; on a
// takeover that turns 4009 ("don't reconnect") into "reconnect", and two tabs
// would keep taking the shell from each other. The close handshake runs in its
// own goroutine because it can wait up to 5 s for a dead peer, and callers sit
// on the shell's output path or a new viewer's handshake.
func (v *wsViewer) forceClose(code websocket.StatusCode, reason string) {
	v.mu.Lock()
	v.closed = true
	v.queue = nil
	v.queued = 0
	v.cond.Broadcast()
	v.mu.Unlock()
	go func() {
		_ = v.conn.Close(code, reason)
		v.cancel()
	}()
}

func (v *wsViewer) writeLoop() {
	for {
		v.mu.Lock()
		for len(v.queue) == 0 && !v.closed {
			v.cond.Wait()
		}
		if len(v.queue) == 0 && v.closed {
			v.mu.Unlock()
			return
		}
		frame := v.queue[0]
		v.queue[0] = wsQueuedFrame{}
		v.queue = v.queue[1:]
		v.queued -= len(frame.data)
		if len(v.queue) == 0 {
			v.queue = nil
		}
		v.mu.Unlock()

		if frame.isClose {
			_ = v.conn.Close(frame.code, frame.reason)
			v.cancel()
			return
		}
		writeCtx, cancel := context.WithTimeout(v.ctx, wsWriteTimeout)
		err := v.conn.Write(writeCtx, frame.kind, frame.data)
		cancel()
		if err != nil {
			v.cancel()
			_ = v.conn.Close(websocket.StatusGoingAway, "write error")
			return
		}
	}
}

// outputBuffer is a bounded ring buffer tracking absolute shell output offsets.
type outputBuffer struct {
	cap   int
	buf   []byte
	head  int
	size  int
	total uint64
}

func newOutputBuffer(capacity int) *outputBuffer {
	return &outputBuffer{cap: capacity}
}

func (b *outputBuffer) end() uint64 { return b.total }

func (b *outputBuffer) start() uint64 { return b.total - uint64(b.size) }

func (b *outputBuffer) write(p []byte) {
	if len(p) == 0 || b.cap <= 0 {
		b.total += uint64(len(p))
		return
	}
	b.total += uint64(len(p))
	if len(p) >= b.cap {
		if len(b.buf) != b.cap {
			b.buf = make([]byte, b.cap)
		}
		copy(b.buf, p[len(p)-b.cap:])
		b.head = 0
		b.size = b.cap
		return
	}
	if len(b.buf) < b.cap {
		need := b.size + len(p)
		if need > b.cap {
			need = b.cap
		}
		if need > len(b.buf) {
			newCap := max(len(b.buf)*2, 4096)
			if newCap < need {
				newCap = need
			}
			if newCap > b.cap {
				newCap = b.cap
			}
			grown := make([]byte, newCap)
			n1 := copy(grown, b.buf[b.head:min(b.head+b.size, len(b.buf))])
			if n1 < b.size {
				copy(grown[n1:], b.buf[:b.size-n1])
			}
			b.buf = grown
			b.head = 0
		}
	}
	for len(p) > 0 {
		tail := (b.head + b.size) % len(b.buf)
		space := len(b.buf) - b.size
		if space > 0 {
			n := min(len(p), min(space, len(b.buf)-tail))
			copy(b.buf[tail:], p[:n])
			b.size += n
			p = p[n:]
			continue
		}
		n := min(len(p), len(b.buf)-b.head)
		copy(b.buf[b.head:], p[:n])
		b.head = (b.head + n) % len(b.buf)
		p = p[n:]
	}
}

// slice returns all buffered bytes starting at from (clamped to start()) and
// the number of bytes lost before start().
func (b *outputBuffer) slice(from uint64) ([]byte, uint64) {
	if from >= b.total {
		return nil, 0
	}
	st := b.start()
	var lost uint64
	if from < st {
		lost = st - from
		from = st
	}
	n := int(b.total - from)
	if n == 0 || b.size == 0 {
		return nil, lost
	}
	offset := int(from - st)
	pos := (b.head + offset) % len(b.buf)
	out := make([]byte, n)
	first := min(n, len(b.buf)-pos)
	copy(out, b.buf[pos:pos+first])
	if first < n {
		copy(out[first:], b.buf[:n-first])
	}
	return out, lost
}
