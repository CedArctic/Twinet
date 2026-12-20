package cli

import "testing"

func TestExecCommandAcceptsActorLabelFlags(t *testing.T) {
	cmd := newExecCmd(&Options{})
	for _, name := range []string{"actor-kind", "component"} {
		if cmd.Flags().Lookup(name) == nil {
			t.Fatalf("twinet exec is missing --%s flag", name)
		}
	}
}
