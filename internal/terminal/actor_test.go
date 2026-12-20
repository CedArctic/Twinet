package terminal

import (
	"context"
	"testing"
)

func TestActorContext(t *testing.T) {
	if got := ActorFromContext(nil); got != (Actor{}) { //nolint:staticcheck // verifies nil-context guard
		t.Fatalf("nil context actor = %#v, want empty", got)
	}
	if got := ActorFromContext(context.Background()); got != (Actor{}) {
		t.Fatalf("empty context actor = %#v, want empty", got)
	}
	want := Actor{Kind: "system", Component: "observer"}
	ctx := WithActor(context.Background(), want)
	if got := ActorFromContext(ctx); got != want {
		t.Fatalf("actor = %#v, want %#v", got, want)
	}
}
