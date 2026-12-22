// Package access is the front door: the SSH gateway students reach their
// devices through.
//
// The platform this replaces put an sshd inside every container, which is a
// login daemon in each of a thousand routers, a thousand copies of a password
// file to keep in step, and a process budget spent on waiting. Worse, it puts
// authorisation in the wrong place: once a student is inside a container, the
// only thing between them and another group's router is that they were given
// the right port number.
//
// Twinet authenticates once, at the edge, and then execs into the container
// through the node agent. Authorisation is a property of the connection, so a
// student who guesses another group's device name is refused by the same code
// that let them in, rather than by an accident of routing. There is exactly one
// place to rotate a credential, and no daemon inside the lab at all.
package access

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/HongyuHe/twinet/internal/collection"
	"github.com/HongyuHe/twinet/internal/model"
	"github.com/HongyuHe/twinet/internal/terminal"
)

// Session is one student's connection, after authentication.
type Session struct {
	Group                                            string
	AS                                               int
	Device                                           string
	Actor, AuthMethod, KeyFingerprint, RemoteAddress string
	CourseSession, ActorKind, TicketID, KeyID        string
	CodexThreadID, CodexItemID                       string
	// Component is an optional label for twinetd's exec log (with ActorKind).
	Component string
}

var _ Channel = (ssh.Channel)(nil)

// Execer runs a command inside a device, wherever it lives in the cluster.
type Execer interface {
	Shell(ctx context.Context, deviceID string, cmd []string, stdin io.Reader,
		stdout, stderr io.Writer, tty bool, rows, cols int) (int, error)
}

// Roster maps a credential to the AS it may reach.
type Roster struct {
	// Groups is keyed by the login name a student uses.
	Groups map[string]*Group `json:"groups"`
}

// Group is one student group's entry.
type Group struct {
	AS int `json:"as"`
	// PasswordHash is the salted hash of the group's password. The password
	// itself is never stored: a roster that leaks should not hand an attacker
	// working credentials for a class.
	PasswordHash string `json:"password_hash,omitempty"`
	Salt         string `json:"salt,omitempty"`
	// AuthorizedKeys are SSH public keys in authorized_keys format.
	AuthorizedKeys []string          `json:"authorized_keys,omitempty"`
	KeyActors      map[string]string `json:"key_actors,omitempty"`
}

// Config configures the gateway.
type Config struct {
	Topology *model.Topology
	Roster   *Roster
	Exec     Execer
	// HostKey is the server's identity. Regenerating it on every start would
	// train a class to ignore host-key warnings, which is the one habit a
	// networking course should not teach.
	HostKey ssh.Signer
	Listen  string
	// LegacyBase, when non-zero, additionally listens on base+ASN for each AS,
	// reproducing the "ssh -p 2003" entry point students may already know.
	LegacyBase          int
	Logger              *slog.Logger
	Collection          *collection.Store
	CaptureInput        bool
	ShellEvents         bool
	ApplicationEvents   bool
	HookReadyTimeout    time.Duration
	TwinetVersion       string
	RecordClientAddress bool

	// WebSocket front-end settings. When WSListen is non-empty, Serve also
	// exposes /term using ticket verification and the configured Origin.
	WSListen    string
	WSOrigin    string
	JWKSPath    string
	GracePeriod time.Duration
	Tickets     *TicketVerifier

	// ExecListen, when non-empty, serves POST /v1/exec on a separate,
	// non-public (loopback or private) address. It shares Tickets with the
	// WebSocket gateway and is never served on WSListen.
	ExecListen string
}

const defaultGracePeriod = 10 * time.Minute

// Server is the SSH and WebSocket gateway.
type Server struct {
	cfg    Config
	cfgSSH *ssh.ServerConfig

	tickets      *TicketVerifier
	helloTimeout time.Duration

	mu       sync.Mutex
	sessions int

	wsMu       sync.Mutex
	wsShells   map[string]*wsShell
	wsServer   *http.Server
	execServer *http.Server

	listeners   []net.Listener
	connections sync.WaitGroup
	// acceptors counts the legacy-port accept loops. Serve waits for them to
	// return before waiting on connections, so no Add races with that Wait.
	acceptors sync.WaitGroup
}

// New builds a gateway.
func New(cfg Config) (*Server, error) {
	if cfg.Topology == nil {
		return nil, fmt.Errorf("the gateway needs a topology")
	}
	if cfg.Exec == nil {
		return nil, fmt.Errorf("the gateway needs a way to reach devices")
	}
	if cfg.HostKey == nil {
		return nil, fmt.Errorf("the gateway needs a host key")
	}
	if cfg.Roster == nil {
		cfg.Roster = &Roster{Groups: map[string]*Group{}}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.GracePeriod <= 0 {
		cfg.GracePeriod = defaultGracePeriod
	}
	tickets := cfg.Tickets
	if tickets == nil && cfg.JWKSPath != "" {
		var err error
		tickets, err = NewTicketVerifier(cfg.JWKSPath, cfg.Logger)
		if err != nil {
			return nil, fmt.Errorf("load JWKS %s: %w", cfg.JWKSPath, err)
		}
	}
	if cfg.WSListen != "" {
		if cfg.WSOrigin == "" {
			return nil, fmt.Errorf("the WebSocket gateway needs an allowed origin")
		}
		if tickets == nil {
			return nil, fmt.Errorf("the WebSocket gateway needs a JWKS file or ticket verifier")
		}
		if cfg.Collection == nil {
			return nil, fmt.Errorf("the WebSocket gateway needs recording on: there is no unrecorded mode")
		}
	}
	if cfg.ExecListen != "" {
		if err := validateNonPublicListen(cfg.ExecListen); err != nil {
			return nil, err
		}
		if cfg.WSListen != "" && cfg.ExecListen == cfg.WSListen {
			return nil, fmt.Errorf("exec listen address must be separate from WebSocket listen address %q", cfg.WSListen)
		}
		if tickets == nil {
			return nil, fmt.Errorf("the one-shot exec endpoint needs a JWKS file or ticket verifier")
		}
	}
	for name, g := range cfg.Roster.Groups {
		if g != nil && isLegacyPasswordHash(g.PasswordHash) {
			cfg.Logger.Warn("group has a legacy password hash; reissue passwords", "group", name)
		}
	}

	s := &Server{
		cfg:          cfg,
		tickets:      tickets,
		helloTimeout: defaultHelloTimeout,
		wsShells:     map[string]*wsShell{},
	}
	s.cfgSSH = &ssh.ServerConfig{
		PasswordCallback:  s.authPassword,
		PublicKeyCallback: s.authPublicKey,
		// A failed login is cheap for an attacker and expensive for us, so the
		// number of tries is bounded rather than left to the default.
		MaxAuthTries:  3,
		ServerVersion: "SSH-2.0-Twinet",
	}
	s.cfgSSH.AddHostKey(cfg.HostKey)
	return s, nil
}

// authPassword authenticates a group by password.
func (s *Server) authPassword(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
	g, ok := s.cfg.Roster.Groups[c.User()]
	if !ok || g.PasswordHash == "" {
		// The same error and the same amount of work whether the group exists
		// or not, so a stranger cannot enumerate the class roster by timing.
		dummyPasswordHash(pass)
		return nil, fmt.Errorf("authentication failed")
	}
	match, err := verifyPassword(g.PasswordHash, string(pass))
	if err != nil {
		if errors.Is(err, errLegacyPasswordHash) && s.cfg.Logger != nil {
			s.cfg.Logger.Warn("group has a legacy password hash; reissue passwords", "group", c.User())
		}
		dummyPasswordHash(pass)
		return nil, fmt.Errorf("authentication failed")
	}
	if !match {
		return nil, fmt.Errorf("authentication failed")
	}
	p := permissionsFor(c.User(), g.AS)
	p.Extensions["auth_method"] = "password"
	p.Extensions["actor"] = c.User()
	return p, nil
}

func (s *Server) authPublicKey(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	g, ok := s.cfg.Roster.Groups[c.User()]
	if !ok {
		return nil, fmt.Errorf("authentication failed")
	}
	offered := key.Marshal()
	for _, line := range g.AuthorizedKeys {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare(pk.Marshal(), offered) == 1 {
			p := permissionsFor(c.User(), g.AS)
			p.Extensions["auth_method"] = "publickey"
			p.Extensions["fingerprint"] = ssh.FingerprintSHA256(key)
			p.Extensions["actor"] = g.KeyActors[ssh.FingerprintSHA256(key)]
			if p.Extensions["actor"] == "" {
				p.Extensions["actor"] = c.User()
			}
			return p, nil
		}
	}
	return nil, fmt.Errorf("authentication failed")
}

func permissionsFor(group string, asn int) *ssh.Permissions {
	return &ssh.Permissions{Extensions: map[string]string{
		"group": group,
		"as":    fmt.Sprint(asn),
	}}
}

// Serve listens until the context is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	addr := s.cfg.Listen
	if addr == "" {
		addr = ":2022"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}
	s.listeners = append(s.listeners, ln)
	s.cfg.Logger.Info("gateway listening", "addr", addr)

	// The legacy per-AS ports exist so a class that already knows
	// "ssh -p 2003 root@host" is not retrained for no reason. The port implies
	// the AS, but it does not authorise it: the credential still decides, so a
	// student connecting to another group's port reaches their own devices.
	if s.cfg.LegacyBase > 0 {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("parse listen address %s: %w", addr, err)
		}
		for _, asn := range s.cfg.Topology.SortedASNs() {
			if s.cfg.Topology.ASes[asn].Role != model.RoleStudent {
				continue
			}
			p := net.JoinHostPort(host, strconv.Itoa(s.cfg.LegacyBase+asn))
			l, err := net.Listen("tcp", p)
			if err != nil {
				s.cfg.Logger.Warn("legacy port unavailable", "port", p, "err", err)
				continue
			}
			s.listeners = append(s.listeners, l)
			s.acceptors.Add(1)
			go func() { defer s.acceptors.Done(); s.accept(ctx, l) }()
		}
	}

	var wsErrCh chan error
	if s.cfg.WSListen != "" {
		wsLn, err := net.Listen("tcp", s.cfg.WSListen)
		if err != nil {
			for _, l := range s.listeners {
				_ = l.Close()
			}
			return fmt.Errorf("listen WebSocket on %s: %w", s.cfg.WSListen, err)
		}
		s.listeners = append(s.listeners, wsLn)
		s.wsServer = &http.Server{
			Handler:           s.WSHandler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		wsErrCh = make(chan error, 1)
		go func() {
			err := s.wsServer.Serve(wsLn)
			if err != nil && err != http.ErrServerClosed {
				wsErrCh <- err
			}
			close(wsErrCh)
		}()
		s.cfg.Logger.Info("gateway WebSocket listening", "addr", s.cfg.WSListen, "origin", s.cfg.WSOrigin)
	}

	var execErrCh chan error
	if s.cfg.ExecListen != "" {
		execLn, err := net.Listen("tcp", s.cfg.ExecListen)
		if err != nil {
			if s.wsServer != nil {
				shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = s.wsServer.Shutdown(shutCtx)
				cancel()
			}
			for _, l := range s.listeners {
				_ = l.Close()
			}
			return fmt.Errorf("listen one-shot exec on %s: %w", s.cfg.ExecListen, err)
		}
		s.listeners = append(s.listeners, execLn)
		s.execServer = &http.Server{
			Handler:           s.ExecHandler(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      90 * time.Second,
		}
		execErrCh = make(chan error, 1)
		go func() {
			err := s.execServer.Serve(execLn)
			if err != nil && err != http.ErrServerClosed {
				execErrCh <- err
			}
			close(execErrCh)
		}()
		s.cfg.Logger.Info("gateway one-shot exec listening", "addr", s.cfg.ExecListen)
	}

	go func() {
		<-ctx.Done()
		s.closeWSShells("gateway shutdown")
		if s.execServer != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = s.execServer.Shutdown(shutCtx)
			cancel()
		}
		if s.wsServer != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = s.wsServer.Shutdown(shutCtx)
			cancel()
		}
		for _, l := range s.listeners {
			_ = l.Close()
		}
	}()

	s.accept(ctx, ln)
	s.acceptors.Wait()
	s.connections.Wait()
	if wsErrCh != nil {
		if err := <-wsErrCh; err != nil {
			return err
		}
	}
	if execErrCh != nil {
		if err := <-execErrCh; err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) accept(ctx context.Context, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.cfg.Logger.Warn("accept", "err", err)
			continue
		}
		s.connections.Add(1)
		go func() { defer s.connections.Done(); s.handleConn(ctx, c) }()
	}
}

func (s *Server) handleConn(ctx context.Context, nc net.Conn) {
	defer func() { _ = nc.Close() }()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-ctx.Done(); _ = nc.Close() }()
	_ = nc.SetDeadline(time.Now().Add(30 * time.Second))

	conn, chans, reqs, err := ssh.NewServerConn(nc, s.cfgSSH)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	// The handshake is bounded; the session that follows is not, because a
	// student debugging a routing table legitimately sits idle for a long time.
	_ = nc.SetDeadline(time.Time{})

	go ssh.DiscardRequests(reqs)

	group := conn.Permissions.Extensions["group"]
	var asn int
	_, _ = fmt.Sscanf(conn.Permissions.Extensions["as"], "%d", &asn)

	s.mu.Lock()
	s.sessions++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.sessions--
		s.mu.Unlock()
	}()

	var sessions sync.WaitGroup
	defer sessions.Wait()
	defer cancel()
	for ch := range chans {
		if ch.ChannelType() != "session" {
			_ = ch.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		c, chReqs, err := ch.Accept()
		if err != nil {
			continue
		}
		sessions.Add(1)
		go func() {
			defer sessions.Done()
			s.handleSession(ctx, c, chReqs, Session{Group: group, AS: asn, Actor: conn.Permissions.Extensions["actor"], AuthMethod: conn.Permissions.Extensions["auth_method"], KeyFingerprint: conn.Permissions.Extensions["fingerprint"], RemoteAddress: nc.RemoteAddr().String()})
		}()
	}
}

func (s *Server) handleSession(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request, sess Session) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer func() { _ = ch.Close() }()
	ch = newSessionChannel(ctx, ch)
	rows, cols, tty := 24, 80, false
	control := terminal.New(24, 80)
	ctx = terminal.With(ctx, control)
	var recording *collection.Recording
	var recorded *recordedChannel
	var done chan int
	for {
		select {
		case <-ctx.Done():
			_ = ch.Close()
			if done != nil {
				<-done
			}
			if recording != nil {
				if recorded != nil && recorded.refused() != "" {
					_ = recording.Close("refused", recorded.refused(), 126)
				} else {
					_ = recording.Close("incomplete", "connection interrupted", -1)
				}
			}
			return
		case code := <-done:
			if recording != nil {
				closeStatus, closeReason := "complete", ""
				if recorded != nil && recorded.refused() != "" {
					closeStatus, closeReason = "refused", recorded.refused()
				}
				if err := recording.Close(closeStatus, closeReason, code); err != nil {
					code = 1
					s.cfg.Logger.Error("finalizing recording", "error", err)
				}
			}
			_, _ = ch.SendRequest("exit-status", false, exitStatus(code))
			return
		case req, ok := <-reqs:
			if !ok {
				cancel()
				continue
			}
			switch req.Type {
			case "pty-req":
				if done != nil {
					_ = req.Reply(false, nil)
					continue
				}
				w, h, ok := parsePTY(req.Payload)
				if !ok || w < 1 || h < 1 || w > 65535 || h > 65535 {
					_ = req.Reply(false, nil)
					continue
				}
				cols, rows, tty = w, h, true
				control.Resize(uint32(rows), uint32(cols))
				_ = req.Reply(true, nil)
			case "window-change":
				if len(req.Payload) < 8 {
					_ = req.Reply(false, nil)
					continue
				}
				w, h := int(binary.BigEndian.Uint32(req.Payload[:4])), int(binary.BigEndian.Uint32(req.Payload[4:8]))
				if w < 1 || h < 1 || w > 65535 || h > 65535 {
					_ = req.Reply(false, nil)
					continue
				}
				cols, rows = w, h
				control.Resize(uint32(rows), uint32(cols))
				if recording != nil {
					if err := recording.Add("resize", nil, map[string]any{"rows": rows, "cols": cols}); err != nil {
						cancel()
					}
				}
				_ = req.Reply(true, nil)
			case "shell", "exec":
				if done != nil {
					_ = req.Reply(false, nil)
					continue
				}
				var command []string
				if req.Type == "exec" {
					command = []string{"sh", "-c", parseExec(req.Payload)}
				}
				wrapped, r, err := s.startRecording(ch, sess, tty, rows, cols, cancel)
				if err != nil {
					fmt.Fprintln(ch.Stderr(), err)
					_ = req.Reply(false, nil)
					return
				}
				recording = r
				recorded, _ = wrapped.(*recordedChannel)
				_ = req.Reply(true, nil)
				done = make(chan int, 1)
				runDone := done
				runRows, runCols, runTTY := rows, cols, tty
				go func() { runDone <- s.run(ctx, wrapped, sess, command, runTTY, runRows, runCols) }()
			default:
				_ = req.Reply(false, nil)
			}
		}
	}
}

// run resolves which device the student asked for and execs into it.
func (s *Server) run(ctx context.Context, ch Channel, sess Session, cmd []string, tty bool, rows, cols int) int {
	device := s.defaultDevice(sess.AS)
	if device == "" {
		fmt.Fprintf(ch, "AS %d has no devices you can reach.\r\n", sess.AS)
		return 1
	}
	if len(cmd) == 0 {
		// An interactive login lands in a menu rather than on a fixed router,
		// because a group has eight of them and guessing which one is wanted
		// is worse than asking.
		// The menu is a loop, not a single question.
		//
		// A group has eight routers and three hosts, and the work moves
		// between them constantly. Leaving the device shell used to drop the
		// connection, so looking at a neighbour meant a fresh ssh, a fresh
		// password, and a fresh menu -- roughly the tax the legacy platform's
		// `goto` built-in existed to remove. Coming back here instead is the
		// same thing without a command to learn.
		for {
			chosen, err := s.chooseDevice(ch, sess)
			if err != nil {
				return 0
			}
			code, err := s.executeSession(ctx, ch, sess, chosen,
				[]string{"bash", "-i"},
				tty, rows, cols, true)
			if err != nil {
				fmt.Fprintf(ch.Stderr(), "twinet: %v\r\n", err)
				return 1
			}
			_ = code
		}
	} else if name, rest, ok := splitDevicePrefix(cmd); ok {
		// "ssh group3@gw MSP show ip route" targets one device directly, which
		// is what a script wants.
		//
		// The split only happens when the first word is genuinely one of this
		// session's devices. Treating any bare first word as a device name
		// means "echo hello" is read as a device called echo: the command
		// fails with a confusing message, and the student is told their device
		// does not exist when the problem is that it was never a device name.
		if full, err := s.resolve(sess, name); err == nil {
			device, cmd = full, rest
		}
	}

	code, err := s.executeSession(ctx, ch, sess, device, cmd, tty, rows, cols, false)
	if err != nil {
		fmt.Fprintf(ch.Stderr(), "twinet: %v\r\n", err)
		return 1
	}
	return code
}

// resolve maps a short device name to a device the session is allowed to touch.
//
// This is the authorisation boundary, and it is deliberately a lookup within
// the session's own AS rather than a check applied to a global name. A student
// cannot name another group's router at all, so there is no rule to get wrong.
//
// A device answers to its ID within the AS (what `twinet inspect` lists, e.g.
// DCN_S1 for as3/DCN_S1) and to its name. The two differ for switches, whose
// name is the bare switch name (S1) of their L2 domain. The ID is built under
// the session's own AS, so it cannot reach another AS. A name shared by two
// devices is refused rather than guessed.
func (s *Server) resolve(sess Session, name string) (string, error) {
	if sess.AS == 0 {
		return "", fmt.Errorf("this session is not bound to an AS")
	}
	as, ok := s.cfg.Topology.ASes[sess.AS]
	if !ok {
		return "", fmt.Errorf("AS %d is not in this lab", sess.AS)
	}
	id := model.DeviceID(sess.AS, name)
	for _, d := range as.Devices {
		if strings.EqualFold(d.ID, id) {
			return d.ID, nil
		}
	}
	var found []string
	for _, d := range as.Devices {
		if strings.EqualFold(d.Name, name) {
			found = append(found, d.ID)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return "", fmt.Errorf("AS %d has no device called %q", sess.AS, name)
	default:
		return "", fmt.Errorf("AS %d has several devices called %q; use one of %s", sess.AS, name, strings.Join(found, ", "))
	}
}

func (s *Server) devices(asn int) []*model.Device {
	as, ok := s.cfg.Topology.ASes[asn]
	if !ok {
		return nil
	}
	out := append([]*model.Device(nil), as.Devices...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind == model.KindRouter
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (s *Server) defaultDevice(asn int) string {
	for _, d := range s.devices(asn) {
		if d.Kind == model.KindRouter {
			return d.ID
		}
	}
	return ""
}

// chooseDevice presents the session's own devices and reads a choice.
func (s *Server) chooseDevice(ch Channel, sess Session) (string, error) {
	devs := s.devices(sess.AS)
	fmt.Fprintf(ch, "\r\nTwinet: AS %d (%s)\r\n\r\n", sess.AS, sess.Group)
	for i, d := range devs {
		fmt.Fprintf(ch, "  %2d) %-12s %s\r\n", i+1, d.Name, d.Kind)
	}
	fmt.Fprintf(ch, "\r\nDevice number or name: ")

	var line []byte
	buf := make([]byte, 1)
	for {
		n, err := ch.Read(buf)
		if err != nil || n == 0 {
			return "", fmt.Errorf("no choice made")
		}
		switch buf[0] {
		case '\r', '\n':
			fmt.Fprint(ch, "\r\n")
			choice := strings.TrimSpace(string(line))
			line = nil
			switch {
			case choice == "":
				fmt.Fprintf(ch, "Device number or name: ")
				continue
			case choice == "exit" || choice == "quit" || choice == "logout":
				return "", fmt.Errorf("goodbye")
			case choice == "help" || choice == "?":
				s.printHelp(ch)
				fmt.Fprintf(ch, "Device number or name: ")
				continue
			case choice == "status":
				s.printStatus(ch, sess)
				fmt.Fprintf(ch, "Device number or name: ")
				continue
			case strings.HasPrefix(choice, "goto "):
				// Accepted because people who used the legacy platform will
				// type it. It does the same thing as naming the device.
				choice = strings.TrimSpace(strings.TrimPrefix(choice, "goto "))
			}
			var idx int
			if _, err := fmt.Sscanf(choice, "%d", &idx); err == nil && idx >= 1 && idx <= len(devs) {
				return devs[idx-1].ID, nil
			}
			if id, err := s.resolve(sess, choice); err == nil {
				return id, nil
			}
			fmt.Fprintf(ch, "No such device. Type `help` for what else you can do here.\r\n")
			fmt.Fprintf(ch, "Device number or name: ")
		case 0x7f, 0x08:
			if len(line) > 0 {
				line = line[:len(line)-1]
				fmt.Fprint(ch, "\b \b")
			}
		case 0x03, 0x04:
			return "", fmt.Errorf("cancelled")
		default:
			line = append(line, buf[0])
			_, _ = ch.Write(buf[:1])
		}
	}
}

// printHelp says what can be typed at the menu.
//
// Written out rather than left to be discovered, because the alternative is a
// student typing a device name at a prompt that gives no indication anything
// else is possible, and concluding the gateway is broken when it says "no such
// device".
func (s *Server) printHelp(ch io.Writer) {
	fmt.Fprint(ch, "\r\n"+
		"  <number> or <name>   open a shell on that device\r\n"+
		"  goto <name>          the same thing, spelled the way the old platform spelled it\r\n"+
		"  status               whether each of your devices is running\r\n"+
		"  help                 this\r\n"+
		"  exit                 close the connection\r\n"+
		"\r\n"+
		"Leaving a device shell brings you back here rather than disconnecting.\r\n"+
		"\r\n"+
		"From outside, `ssh <you>@<gateway> <DEVICE> <command>` runs one command\r\n"+
		"on one device, which is what a script wants.\r\n\r\n")
}

// printStatus reports whether each of the session's devices is running.
//
// A student whose router is not running sees every command fail in a way that
// looks like their configuration is wrong. Being able to ask is the difference
// between a minute and an afternoon.
func (s *Server) printStatus(ch io.Writer, sess Session) {
	devs := s.devices(sess.AS)
	fmt.Fprintf(ch, "\r\n")
	for _, d := range devs {
		state := "running"
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		code, err := s.cfg.Exec.Shell(ctx, d.ID, []string{"true"},
			nil, io.Discard, io.Discard, false, 0, 0)
		cancel()
		if err != nil || code != 0 {
			state = "NOT RUNNING"
		}
		fmt.Fprintf(ch, "  %-12s %-8s %s\r\n", d.Name, d.Kind, state)
	}
	fmt.Fprintf(ch, "\r\n")
}

// splitDevicePrefix recognises a possible "DEVICE rest of command".
//
// It only reports what the shape of the request could mean. Whether the first
// word is actually a device is decided by looking it up in the session's own
// autonomous system, because that is the only place the answer exists and the
// only place the authorisation boundary lives.
func splitDevicePrefix(cmd []string) (string, []string, bool) {
	if len(cmd) != 3 || cmd[0] != "sh" {
		return "", nil, false
	}
	body := strings.TrimLeftFunc(cmd[2], unicode.IsSpace)
	i := strings.IndexFunc(body, unicode.IsSpace)
	if i < 1 {
		return "", nil, false
	}
	name := body[:i]
	rest := strings.TrimLeftFunc(body[i:], unicode.IsSpace)
	if rest == "" || strings.ContainsAny(name, "/.=|&;$<>`\"'") {
		return "", nil, false
	}
	return name, []string{"sh", "-c", rest}, true
}

func parsePTY(payload []byte) (cols, rows int, ok bool) {
	if len(payload) < 4 {
		return 0, 0, false
	}
	n := int(payload[0])<<24 | int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if len(payload) < 4+n+8 {
		return 0, 0, false
	}
	p := payload[4+n:]
	cols = int(p[0])<<24 | int(p[1])<<16 | int(p[2])<<8 | int(p[3])
	rows = int(p[4])<<24 | int(p[5])<<16 | int(p[6])<<8 | int(p[7])
	return cols, rows, true
}

func parseExec(payload []byte) string {
	if len(payload) < 4 {
		return ""
	}
	n := int(payload[0])<<24 | int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if len(payload) < 4+n {
		return ""
	}
	return string(payload[4 : 4+n])
}

func exitStatus(code int) []byte {
	return []byte{byte(code >> 24), byte(code >> 16), byte(code >> 8), byte(code)}
}

// LoadHostKey reads the gateway's identity, creating it once if absent.
//
// It is persisted rather than generated per start because a host key that
// changes on every restart trains a class to click through host-key warnings,
// which is the one habit a networking course should not teach.
func LoadHostKey(path string) (ssh.Signer, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		return ssh.ParsePrivateKey(raw)
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := marshalED25519(priv)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(der), 0o600); err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(pem.EncodeToMemory(der))
}

// LoadRoster reads a roster from disk.
func LoadRoster(path string) (*Roster, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r Roster
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("roster %s: %w", path, err)
	}
	if r.Groups == nil {
		r.Groups = map[string]*Group{}
	}
	return &r, nil
}

// Save writes a roster.
func (r *Roster) Save(path string) error {
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

// SetPassword stores a verifier for a group, never the password.
func (g *Group) SetPassword(pass string) error {
	var salt [argon2SaltLen]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return err
	}
	g.Salt = ""
	g.PasswordHash = hashPassword(pass, salt[:])
	return nil
}

// GeneratePassword returns a memorable but unguessable credential.
func GeneratePassword() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return strings.ToLower(base64.RawURLEncoding.EncodeToString(b[:])), nil
}
