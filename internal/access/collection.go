package access

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/HongyuHe/twinet/internal/collection"
	"github.com/HongyuHe/twinet/internal/images"
	"github.com/HongyuHe/twinet/internal/model"
	"github.com/HongyuHe/twinet/internal/terminal"
)

// Channel is the minimal bidirectional stream needed by the recorder,
// OSC 777 filter, and executeSession. ssh.Channel satisfies it directly.
type Channel interface {
	io.ReadWriteCloser
	Stderr() io.ReadWriter
}

// recordedChannel records before forwarding. A storage error closes the
// channel and cancels execution instead of continuing an unrecorded session.
type recordedChannel struct {
	streamMu          sync.Mutex
	appMu             sync.Mutex
	applications      map[string]*applicationState
	fragments         map[string]*applicationFragment
	parentCommand     string
	applicationEvents bool
	shells            *shellTracker
	refusedMu         sync.Mutex
	refusedReason     string
	Channel
	recording    *collection.Recording
	captureInput bool
	cancel       context.CancelFunc
	out, errOut  *recordedOutput
}

func wrapChannel(ch Channel, r *collection.Recording, input bool, cancel context.CancelFunc) *recordedChannel {
	c := &recordedChannel{Channel: ch, recording: r, captureInput: input, cancel: cancel}
	c.out = &recordedOutput{channel: c, writer: ch, kind: "output"}
	c.errOut = &recordedOutput{channel: c, writer: ch.Stderr(), kind: "stderr"}
	return c
}

func (c *recordedChannel) fail(err error) error {
	if err != nil {
		c.cancel()
		_ = c.Close()
	}
	return err
}

func (c *recordedChannel) Read(p []byte) (int, error) {
	if len(p) > 16384 {
		p = p[:16384]
	}
	return c.ReadContext(context.Background(), p)
}

func (c *recordedChannel) setRefused(reason string) {
	c.refusedMu.Lock()
	if c.refusedReason == "" {
		c.refusedReason = reason
	}
	c.refusedMu.Unlock()
}

func (c *recordedChannel) refused() string {
	c.refusedMu.Lock()
	defer c.refusedMu.Unlock()
	return c.refusedReason
}

func (c *recordedChannel) ReadContext(ctx context.Context, p []byte) (int, error) {
	n, err := (scopedInput{ctx: ctx, channel: c.Channel}).Read(p)
	if n > 0 {
		if c.captureInput {
			if recordErr := c.recording.Add("input", p[:n], nil); recordErr != nil {
				return 0, c.fail(recordErr)
			}
		}
		if c.shells != nil {
			c.shells.recordInput(p[:n])
		}
	}
	return n, err
}
func (c *recordedChannel) Write(p []byte) (int, error) { return c.out.Write(p) }
func (c *recordedChannel) Stderr() io.ReadWriter {
	return &stderrChannel{Reader: c.Channel.Stderr(), Writer: c.errOut}
}

type stderrChannel struct {
	io.Reader
	io.Writer
}

type recordedOutput struct {
	mu        sync.Mutex
	channel   *recordedChannel
	writer    io.Writer
	kind      string
	prefix    []byte
	pending   []byte
	commandID string
}

func (o *recordedOutput) writeRaw(p []byte) error {
	o.channel.streamMu.Lock()
	defer o.channel.streamMu.Unlock()
	for len(p) > 0 {
		n := min(len(p), 16384)
		if err := o.channel.recording.Add(o.kind, p[:n], nil); err != nil {
			return o.channel.fail(err)
		}
		if _, err := o.writer.Write(p[:n]); err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

func (o *recordedOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.prefix) == 0 {
		return len(p), o.writeRaw(p)
	}
	o.pending = append(o.pending, p...)
	for len(o.pending) > 0 {
		i := bytes.Index(o.pending, o.prefix)
		if i < 0 {
			n := len(o.pending)
			for k := min(n, len(o.prefix)-1); k > 0; k-- {
				if bytes.Equal(o.pending[n-k:], o.prefix[:k]) {
					n -= k
					break
				}
			}
			if err := o.writeRaw(o.pending[:n]); err != nil {
				return 0, err
			}
			o.pending = append([]byte(nil), o.pending[n:]...)
			break
		}
		if err := o.writeRaw(o.pending[:i]); err != nil {
			return 0, err
		}
		o.pending = o.pending[i:]
		end := bytes.IndexByte(o.pending, 7)
		if end < 0 {
			if len(o.pending) > 65536 {
				if err := o.writeRaw(o.pending); err != nil {
					return 0, err
				}
				o.pending = nil
			}
			break
		}
		message := string(o.pending[len(o.prefix):end])
		if !o.shellEvent(message) {
			if err := o.writeRaw(o.pending[:end+1]); err != nil {
				return 0, err
			}
		}
		o.pending = o.pending[end+1:]
	}
	return len(p), nil
}

func (o *recordedOutput) shellEvent(message string) bool {
	if strings.HasPrefix(message, "app;") || strings.HasPrefix(message, "capability;") {
		ok := o.channel.applicationEvent(message)
		if ok && o.channel.shells != nil {
			o.channel.shells.resetGap()
		}
		return ok
	}
	if o.channel.shells != nil {
		return o.channel.shells.handle(message)
	}
	return false
}

func (o *recordedOutput) finish() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	err := o.writeRaw(o.pending)
	o.pending = nil
	o.prefix = nil
	o.commandID = ""
	return err
}

// prepareCollectionCommand enables reports only inside the recorded execution.
// Interactive shells require the image hook at /etc/bash/twinet.sh with fd 73
// open and never fall back to /bin/sh.
func prepareCollectionCommand(ch *recordedChannel, cmd []string, shell, applications bool) []string {
	ch.applicationEvents = applications
	nonce, _ := collection.NewID()
	prefix := []byte("\x1b]777;twinet=" + nonce + ";")
	ch.out.mu.Lock()
	ch.out.prefix = prefix
	ch.out.mu.Unlock()
	ch.errOut.mu.Lock()
	ch.errOut.prefix = prefix
	ch.errOut.mu.Unlock()
	if shell {
		ch.shells = newShellTracker(ch, true)
		return hookLaunchCommand(nonce, applications)
	}
	if applications {
		return applicationSetupCommand(nonce, cmd)
	}
	return cmd
}

func (s *Server) executeSession(ctx context.Context, ch Channel, sess Session, device string, cmd []string, tty bool, rows, cols int, interactive bool) (int, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if sess.ActorKind != "" || sess.Component != "" {
		ctx = terminal.WithActor(ctx, terminal.Actor{Kind: sess.ActorKind, Component: sess.Component})
	}
	stdin := scopedInput{ctx: ctx, channel: ch}
	c, recording := ch.(*recordedChannel)
	if !recording {
		return s.cfg.Exec.Shell(ctx, device, cmd, stdin, ch, ch.Stderr(), tty, rows, cols)
	}
	segment, err := collection.NewID()
	if err != nil {
		return 1, err
	}
	ctx = terminal.WithExecutionID(ctx, segment)
	c.recording.Select(device, segment)
	fields := map[string]any{"source": "gateway", "interactive": interactive, "execution_id": segment}
	if d, ok := s.cfg.Topology.Device(device); ok {
		fields["container"] = d.Container
		fields["node"] = d.Node
		if digest := deviceImageDigest(d); digest != "" {
			fields["image_digest"] = digest
		}
	}
	if err := c.recording.Add("device_start", nil, fields); err != nil {
		return 1, c.fail(err)
	}
	if !interactive {
		if err := c.recording.Add("command_start", nil, map[string]any{"source": "gateway", "argv": cmd, "command_id": segment}); err != nil {
			return 1, c.fail(err)
		}
		c.parentCommand = segment
	}
	shell := interactive && s.cfg.ShellEvents && tty
	if shell || s.cfg.ApplicationEvents {
		cmd = prepareCollectionCommand(c, cmd, shell, s.cfg.ApplicationEvents)
	}
	if shell && c.shells != nil {
		c.shells.startReadyTimer(s.cfg.HookReadyTimeout)
	}
	code, runErr := s.cfg.Exec.Shell(ctx, device, cmd, stdin, ch, ch.Stderr(), tty, rows, cols)
	if c.shells != nil {
		c.shells.stopReadyTimer()
	}
	if err := c.out.finish(); err != nil && runErr == nil {
		runErr = err
	}
	if err := c.errOut.finish(); err != nil && runErr == nil {
		runErr = err
	}
	if c.shells != nil {
		if err := c.shells.finish(); err != nil && runErr == nil {
			runErr = err
		}
		if refusal := c.shells.refusalError(); refusal != nil {
			c.setRefused(refusal.Error())
			runErr = refusal
			if code == 0 {
				code = 126
			}
		}
	}
	if err := c.finishApplications(); err != nil && runErr == nil {
		runErr = err
	}
	if !interactive {
		_ = c.fail(c.recording.Add("command_end", nil, map[string]any{"source": "gateway", "command_id": segment, "exit_code": code}))
	}
	end := map[string]any{"exit_code": code}
	if runErr != nil {
		end["error"] = runErr.Error()
	}
	if err := c.recording.Add("device_end", nil, end); err != nil && runErr == nil {
		runErr = c.fail(err)
	}
	c.recording.Select("", "")
	return code, runErr
}

func resolveTwinetVersion(configured string) string {
	if configured != "" && configured != "none" {
		return configured
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" && setting.Value != "" {
				return setting.Value
			}
		}
	}
	return ""
}

func (s *Server) startRecording(ch Channel, sess Session, tty bool, rows, cols int, cancel context.CancelFunc) (Channel, *collection.Recording, error) {
	if s.cfg.Collection == nil {
		return ch, nil, nil
	}
	host, _ := os.Hostname()
	remoteAddr := ""
	if s.cfg.RecordClientAddress {
		remoteAddr = sess.RemoteAddress
	}
	m := collection.Metadata{
		Lab:               s.cfg.Topology.Name,
		Group:             sess.Group,
		AS:                sess.AS,
		Actor:             sess.Actor,
		AuthMethod:        sess.AuthMethod,
		KeyFingerprint:    sess.KeyFingerprint,
		KeyID:             sess.KeyID,
		CourseSession:     sess.CourseSession,
		ActorKind:         sess.ActorKind,
		TicketID:          sess.TicketID,
		CodexThreadID:     sess.CodexThreadID,
		CodexItemID:       sess.CodexItemID,
		RemoteAddress:     remoteAddr,
		Gateway:           host,
		TwinetVersion:     resolveTwinetVersion(s.cfg.TwinetVersion),
		CaptureInput:      s.cfg.CaptureInput,
		ShellEvents:       s.cfg.ShellEvents,
		ApplicationEvents: s.cfg.ApplicationEvents,
		TTY:               tty,
		Rows:              rows,
		Cols:              cols,
	}
	r, err := s.cfg.Collection.Start(m)
	if err != nil {
		return ch, nil, fmt.Errorf("cannot start collection: %w", err)
	}
	return wrapChannel(ch, r, s.cfg.CaptureInput, cancel), r, nil
}

// RecoverExecutions closes device processes whose recorded gateway died.
// Running this before listening prevents an old shell from outliving a session.
func (s *Server) RecoverExecutions(root string) error {
	metas, err := collection.List(root)
	if err != nil {
		return err
	}
	for _, m := range metas {
		if m.Lab != s.cfg.Topology.Name || m.Status != "incomplete" || m.Reason != collection.InterruptedReason {
			continue
		}
		ack := filepath.Join(root, m.ID, collection.ExecutionsCleanedFile)
		if _, err := os.Stat(ack); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			return err
		}
		active := map[string]string{}
		if err := collection.ReadEvents(root, m.ID, func(e collection.Event) error {
			if e.Type == "device_start" {
				if id, ok := e.Fields["execution_id"].(string); ok {
					active[id] = e.Device
				}
			}
			if e.Type == "device_end" {
				delete(active, e.Segment)
			}
			return nil
		}); err != nil {
			return err
		}
		ids := make([]string, 0, len(active))
		for id := range active {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		var failures []collection.CleanupFailure
		for _, id := range ids {
			device := active[id]
			command, err := terminal.CleanupCommand(id)
			if err != nil {
				failures = append(failures, collection.CleanupFailure{
					ExecutionID: id,
					Device:      device,
					Error:       err.Error(),
				})
				if s.cfg.Logger != nil {
					s.cfg.Logger.Warn("failed to clean interrupted recording execution",
						"session", m.ID, "execution_id", id, "device", device, "err", err)
				}
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			code, err := s.cfg.Exec.Shell(ctx, device, command, strings.NewReader(""), io.Discard, io.Discard, false, 0, 0)
			cancel()
			if err != nil || code != 0 {
				msg := fmt.Sprintf("exit %d", code)
				if err != nil {
					msg = fmt.Sprintf("exit %d: %v", code, err)
				}
				failures = append(failures, collection.CleanupFailure{
					ExecutionID: id,
					Device:      device,
					Error:       msg,
				})
				if s.cfg.Logger != nil {
					s.cfg.Logger.Warn("failed to clean interrupted recording execution",
						"session", m.ID, "execution_id", id, "device", device, "exit", code, "err", err)
				}
				continue
			}
			if s.cfg.Logger != nil {
				s.cfg.Logger.Info("cleaned interrupted recording execution", "session", m.ID, "device", device)
			}
		}
		if len(failures) > 0 {
			m.CleanupFailures = failures
			if err := collection.WriteMetadata(root, m.ID, m); err != nil {
				return err
			}
		}
		if err := os.WriteFile(ack, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// deviceImageDigest is the device's image digest: from the image lock when the
// lab has one, otherwise from a reference pinned as repo:tag@sha256:<hex>, as
// twinet deploy stamps it. A plain development tag has none.
func deviceImageDigest(d *model.Device) string {
	if d.ImageID != "" {
		return d.ImageID
	}
	return images.Digest(d.Image)
}
