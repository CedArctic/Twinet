package access

import (
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HongyuHe/twinet/internal/collection"
)

const (
	bashHookPath            = "/etc/bash/twinet.sh"
	reportFD                = 73
	defaultHookReadyTimeout = 5 * time.Second
	coverageGapNewlines     = 3
)

// errHookMissing marks an interactive shell refused because bash, the hook
// file, or the hook's ready report was missing.
var errHookMissing = errors.New("device shell has no recording hook")

var shellIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

type shellState struct {
	id              string
	pid             int
	ppid            int
	shlvl           int
	bashVersion     string
	parentShellID   string
	parentCommandID string
	lastHistCmd     int64
	hasHistCmd      bool
	historyOff      bool
	openCommandID   string
}

type shellTracker struct {
	mu          sync.Mutex
	channel     *recordedChannel
	enabled     bool
	shells      map[string]*shellState
	shellsByPID map[int]*shellState

	readySeen     bool
	refusedReason string
	readyTimer    *time.Timer

	inputBytes    int64
	inputNewlines int
	lastInputCR   bool
	gapReported   bool
	gapThreshold  int
}

func newShellTracker(ch *recordedChannel, enabled bool) *shellTracker {
	return &shellTracker{
		channel:      ch,
		enabled:      enabled,
		shells:       map[string]*shellState{},
		shellsByPID:  map[int]*shellState{},
		gapThreshold: coverageGapNewlines,
	}
}

func (t *shellTracker) startReadyTimer(timeout time.Duration) {
	if !t.enabled {
		return
	}
	if timeout <= 0 {
		timeout = defaultHookReadyTimeout
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.readySeen || t.refusedReason != "" {
		return
	}
	t.readyTimer = time.AfterFunc(timeout, func() {
		t.mu.Lock()
		if t.readySeen || t.refusedReason != "" {
			t.mu.Unlock()
			return
		}
		t.refusedReason = "shell did not send ready report in time"
		t.mu.Unlock()
		t.channel.cancel()
		_ = t.channel.Close()
	})
}

func (t *shellTracker) stopReadyTimer() {
	t.mu.Lock()
	if t.readyTimer != nil {
		t.readyTimer.Stop()
		t.readyTimer = nil
	}
	t.mu.Unlock()
}

func (t *shellTracker) refusalError() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled {
		return nil
	}
	if t.refusedReason != "" {
		return fmt.Errorf("%w: %s", errHookMissing, t.refusedReason)
	}
	if !t.readySeen {
		return fmt.Errorf("%w: shell exited before sending ready report", errHookMissing)
	}
	return nil
}

func (t *shellTracker) recordInput(p []byte) {
	if len(p) == 0 {
		return
	}
	var emit bool
	var fields map[string]any
	t.mu.Lock()
	if !t.enabled {
		t.mu.Unlock()
		return
	}
	t.inputBytes += int64(len(p))
	for _, b := range p {
		switch b {
		case '\r':
			t.inputNewlines++
			t.lastInputCR = true
		case '\n':
			if !t.lastInputCR {
				t.inputNewlines++
			}
			t.lastInputCR = false
		default:
			t.lastInputCR = false
		}
	}
	threshold := t.gapThreshold
	if threshold <= 0 {
		threshold = coverageGapNewlines
	}
	if !t.gapReported && t.inputNewlines >= threshold {
		t.gapReported = true
		emit = true
		openCount := 0
		for _, st := range t.shells {
			if st.openCommandID != "" {
				openCount++
			}
		}
		fields = map[string]any{
			"source":        "gateway",
			"reason":        "input_without_reports",
			"input_bytes":   t.inputBytes,
			"newlines":      t.inputNewlines,
			"open_commands": openCount,
		}
	}
	t.mu.Unlock()
	if emit {
		_ = t.channel.fail(t.channel.recording.Add("coverage_gap", nil, fields))
	}
}

func (t *shellTracker) resetGapLocked() {
	t.inputBytes = 0
	t.inputNewlines = 0
	t.lastInputCR = false
	t.gapReported = false
}

func (t *shellTracker) resetGap() {
	t.mu.Lock()
	t.resetGapLocked()
	t.mu.Unlock()
}

func (t *shellTracker) handle(message string) bool {
	if strings.HasPrefix(message, "hook_error;") {
		reason := ""
		switch message {
		case "hook_error;no_bash":
			reason = "bash not installed"
		case "hook_error;no_hook":
			reason = "hook " + bashHookPath + " missing"
		default:
			return false
		}
		t.mu.Lock()
		if t.readyTimer != nil {
			t.readyTimer.Stop()
			t.readyTimer = nil
		}
		if t.refusedReason == "" {
			t.refusedReason = reason
		}
		t.mu.Unlock()
		t.channel.cancel()
		_ = t.channel.Close()
		return true
	}

	fields := strings.Split(message, ";")
	if len(fields) < 4 || fields[0] != "sh" || fields[1] != "1" || !shellIDPattern.MatchString(fields[2]) {
		return false
	}
	shellID := fields[2]
	kind := fields[3]

	switch kind {
	case "ready":
		if len(fields) != 8 {
			return false
		}
		pid, err := strconv.Atoi(fields[4])
		if err != nil {
			return false
		}
		ppid, err := strconv.Atoi(fields[5])
		if err != nil {
			return false
		}
		shlvl, err := strconv.Atoi(fields[6])
		if err != nil {
			return false
		}
		bashVersion := fields[7]

		t.mu.Lock()
		if t.readyTimer != nil {
			t.readyTimer.Stop()
			t.readyTimer = nil
		}
		t.readySeen = true
		t.resetGapLocked()
		st := t.ensureShellLocked(shellID)
		st.pid = pid
		st.ppid = ppid
		st.shlvl = shlvl
		st.bashVersion = bashVersion
		if pid > 0 {
			t.shellsByPID[pid] = st
		}
		data := map[string]any{
			"source":       "bash_reported",
			"shell_id":     shellID,
			"pid":          pid,
			"ppid":         ppid,
			"shlvl":        shlvl,
			"bash_version": bashVersion,
		}
		if parent, ok := t.shellsByPID[ppid]; ok && parent != st {
			st.parentShellID = parent.id
			st.parentCommandID = parent.openCommandID
			data["parent_shell_id"] = parent.id
			if parent.openCommandID != "" {
				data["parent_command_id"] = parent.openCommandID
			}
		}
		t.mu.Unlock()
		_ = t.channel.fail(t.channel.recording.Add("shell_ready", nil, data))
		return true

	case "start":
		if len(fields) != 7 {
			return false
		}
		histCmd, err := strconv.ParseInt(fields[4], 10, 64)
		if err != nil {
			return false
		}
		cwdBytes, err := hex.DecodeString(fields[5])
		if err != nil {
			return false
		}
		cmdBytes, err := hex.DecodeString(fields[6])
		if err != nil {
			return false
		}
		cmdID, err := collection.NewID()
		if err != nil {
			return false
		}

		t.mu.Lock()
		t.resetGapLocked()
		st := t.ensureShellLocked(shellID)
		var prevIncomplete string
		if st.openCommandID != "" {
			prevIncomplete = st.openCommandID
		}
		historyOff := st.historyOff || (st.hasHistCmd && histCmd <= st.lastHistCmd)
		st.lastHistCmd = histCmd
		st.hasHistCmd = true
		st.openCommandID = cmdID
		data := map[string]any{
			"source":     "bash_reported",
			"shell_id":   shellID,
			"command_id": cmdID,
			"command":    string(cmdBytes),
			"cwd":        string(cwdBytes),
			"histcmd":    histCmd,
		}
		if historyOff {
			data["history_off"] = true
		}
		if st.parentShellID != "" {
			data["parent_shell_id"] = st.parentShellID
		}
		if st.parentCommandID != "" {
			data["parent_command_id"] = st.parentCommandID
		}
		t.mu.Unlock()

		if prevIncomplete != "" {
			_ = t.channel.fail(t.channel.recording.Add("command_incomplete", nil, map[string]any{
				"source":     "bash_reported",
				"shell_id":   shellID,
				"command_id": prevIncomplete,
				"reason":     "new command started before previous command ended",
			}))
		}
		_ = t.channel.fail(t.channel.recording.Add("command_start", nil, data))
		return true

	case "end":
		if len(fields) != 7 {
			return false
		}
		exitCode, err := strconv.Atoi(fields[4])
		if err != nil {
			return false
		}
		pipeStatus, ok := parsePipeStatus(fields[5])
		if !ok {
			return false
		}
		notes := parseNotes(fields[6])
		noteHistoryOff := containsString(notes, "history_off")

		t.mu.Lock()
		t.resetGapLocked()
		st := t.ensureShellLocked(shellID)
		hadOpen := st.openCommandID != ""
		openID := st.openCommandID
		st.openCommandID = ""
		wasHistoryOff := st.historyOff
		st.historyOff = noteHistoryOff
		t.mu.Unlock()

		// An end with no matching start is an empty line; ignore it.
		if !hadOpen {
			return true
		}
		data := map[string]any{
			"source":     "bash_reported",
			"shell_id":   shellID,
			"command_id": openID,
			"exit_code":  exitCode,
		}
		if len(pipeStatus) > 0 {
			data["pipestatus"] = pipeStatus
		}
		if len(notes) > 0 {
			data["notes"] = notes
		}
		if wasHistoryOff || noteHistoryOff {
			data["history_off"] = true
		}
		_ = t.channel.fail(t.channel.recording.Add("command_end", nil, data))
		return true

	default:
		return false
	}
}

func (t *shellTracker) finish() error {
	t.stopReadyTimer()
	t.mu.Lock()
	type pending struct {
		shellID   string
		commandID string
	}
	var open []pending
	ids := make([]string, 0, len(t.shells))
	for id := range t.shells {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		st := t.shells[id]
		if st.openCommandID != "" {
			open = append(open, pending{shellID: id, commandID: st.openCommandID})
			st.openCommandID = ""
		}
	}
	t.mu.Unlock()

	var firstErr error
	for _, item := range open {
		if err := t.channel.recording.Add("command_incomplete", nil, map[string]any{
			"source":     "bash_reported",
			"shell_id":   item.shellID,
			"command_id": item.commandID,
			"reason":     "shell ended before another prompt",
		}); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (t *shellTracker) ensureShellLocked(id string) *shellState {
	if st, ok := t.shells[id]; ok {
		return st
	}
	st := &shellState{id: id}
	t.shells[id] = st
	return st
}

func parsePipeStatus(raw string) ([]int, bool) {
	if raw == "" {
		return nil, true
	}
	parts := strings.Split(raw, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out = append(out, v)
	}
	return out, true
}

func parseNotes(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func vtyshCapabilityProbe(nonce string) string {
	return fmt.Sprintf(`cap=absent
if command -v vtysh >/dev/null 2>&1; then
  cap=$(vtysh --twinet-collection-version 2>/dev/null) || cap=unsupported
  [ "$cap" = 1 ] || cap=unsupported
fi
printf '\033]777;twinet=%s;capability;vtysh;%%s\007' "$cap" >&%d
`, nonce, reportFD)
}

func hookLaunchCommand(nonce string, applications bool) []string {
	var inner strings.Builder
	// Open fd 73 inside bash rather than /bin/sh: dash (Debian/Ubuntu) only
	// accepts single-digit fds and fails on "exec 73>&2".
	fmt.Fprintf(&inner, "exec %d>&2\n", reportFD)
	if applications {
		inner.WriteString(vtyshCapabilityProbe(nonce))
	}
	fmt.Fprintf(&inner, "export TWINET_COLLECTION_NONCE=%s TWINET_COLLECTION_FD=%d\n", nonce, reportFD)
	inner.WriteString("exec bash -i\n")

	var outer strings.Builder
	fmt.Fprintf(&outer, "if ! command -v bash >/dev/null 2>&1; then printf '\\033]777;twinet=%s;hook_error;no_bash\\007' >&2; exit 126; fi\n", nonce)
	fmt.Fprintf(&outer, "if [ ! -r %s ]; then printf '\\033]777;twinet=%s;hook_error;no_hook\\007' >&2; exit 126; fi\n", bashHookPath, nonce)
	outer.WriteString("exec bash -c \"$1\"\n")
	return []string{"/bin/sh", "-c", outer.String(), "twinet-hook", inner.String()}
}

func applicationSetupCommand(nonce string, cmd []string) []string {
	var inner strings.Builder
	fmt.Fprintf(&inner, "exec %d>&2\n", reportFD)
	inner.WriteString(vtyshCapabilityProbe(nonce))
	fmt.Fprintf(&inner, "export TWINET_COLLECTION_NONCE=%s TWINET_COLLECTION_FD=%d\n", nonce, reportFD)
	inner.WriteString("exec \"$@\"")

	outer := `if command -v bash >/dev/null 2>&1; then
  s=$1
  shift
  exec bash -c "$s" twinet-collection "$@"
fi
shift
exec "$@"`
	return append([]string{"/bin/sh", "-c", outer, "twinet-collection", inner.String()}, cmd...)
}
