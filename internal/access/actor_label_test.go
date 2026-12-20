package access

import (
	"bytes"
	"context"
	"io"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/HongyuHe/twinet/internal/terminal"
)

type noopSSHChannel struct {
	ssh.Channel
}

func (noopSSHChannel) Read([]byte) (int, error)    { return 0, io.EOF }
func (noopSSHChannel) Write(p []byte) (int, error) { return len(p), nil }
func (noopSSHChannel) Close() error                { return nil }
func (noopSSHChannel) CloseWrite() error           { return nil }
func (noopSSHChannel) Stderr() io.ReadWriter       { return &bytes.Buffer{} }

type captureActorExecer struct {
	actor terminal.Actor
}

func (e *captureActorExecer) Shell(ctx context.Context, _ string, _ []string,
	_ io.Reader, _, _ io.Writer, _ bool, _, _ int,
) (int, error) {
	e.actor = terminal.ActorFromContext(ctx)
	return 0, nil
}

func TestExecuteSessionPropagatesActorLabels(t *testing.T) {
	execer := &captureActorExecer{}
	srv := &Server{cfg: Config{Exec: execer}}
	sess := Session{Group: "as3", AS: 3, Actor: "alice", ActorKind: "student", Component: "gateway"}
	if _, err := srv.executeSession(context.Background(), noopSSHChannel{}, sess, "as3-atl", []string{"bash"}, false, 24, 80, true); err != nil {
		t.Fatal(err)
	}
	if execer.actor.Kind != "student" || execer.actor.Component != "gateway" {
		t.Fatalf("forwarded actor = %#v, want student/gateway", execer.actor)
	}
}
