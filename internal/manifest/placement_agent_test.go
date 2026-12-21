package manifest_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HongyuHe/twinet/internal/manifest"
)

func writePlacementLab(t *testing.T, placement string) string {
	t.Helper()
	dir := t.TempDir()
	body := `apiVersion: twinet.dev/v1
kind: Lab
metadata:
  name: placement-agent-test
kinds:
  router:
    image: hyhe/twinet-router:0.1
addressing:
  as_block: "{{ .AS }}.0.0.0/8"
  router_loopback: "{{ .AS }}.150.{{ .RouterID }}.1/24"
  router_router: "{{ .AS }}.0.{{ add 1 .LinkIndex }}.0/24"
  router_host: "{{ .AS }}.100.{{ .RouterID }}.0/24"
  inter_as: "179.{{ .Low }}.{{ .High }}.0/24"
templates:
  pair:
    routers:
      r1: {id: 1}
autonomous_systems:
  - {list: [1], template: pair}
` + placement
	if err := os.WriteFile(filepath.Join(dir, "twinet.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestPlacementAgentValidation(t *testing.T) {
	t.Run("no nodes with agent true fails with hint", func(t *testing.T) {
		dir := writePlacementLab(t, `placement:
  strategy: single-node
  runtime: containerd
  agent: true
`)
		loaded, err := manifest.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		d := loaded.Validate()
		if !d.HasErrors() {
			t.Fatalf("expected error for placement.agent without addr, got:\n%s", d.String())
		}
		if !strings.Contains(d.String(), "placement.agent") || !strings.Contains(d.String(), "addr") {
			t.Fatalf("expected placement.agent/addr error with hint, got:\n%s", d.String())
		}
	})

	t.Run("node missing addr with agent true fails", func(t *testing.T) {
		dir := writePlacementLab(t, `placement:
  strategy: single-node
  runtime: containerd
  agent: true
  nodes:
    - {name: node-0, front: true}
`)
		loaded, err := manifest.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		d := loaded.Validate()
		if !d.HasErrors() {
			t.Fatalf("expected error for node missing addr, got:\n%s", d.String())
		}
		if !strings.Contains(d.String(), "placement.nodes[0].addr") {
			t.Fatalf("expected placement.nodes[0].addr error, got:\n%s", d.String())
		}
	})

	t.Run("single node with agent true and addr is valid and keeps durability warning", func(t *testing.T) {
		dir := writePlacementLab(t, `placement:
  strategy: single-node
  runtime: containerd
  agent: true
  nodes:
    - {name: node-0, addr: "127.0.0.1:7200", front: true}
`)
		loaded, err := manifest.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		d := loaded.Validate()
		if d.HasErrors() {
			t.Fatalf("unexpected validation errors:\n%s", d.String())
		}
		if loaded.Lab.State.ReplicationFactor != 1 {
			t.Fatalf("ReplicationFactor = %d, want 1", loaded.Lab.State.ReplicationFactor)
		}
		if !strings.Contains(d.String(), "single-node durability") {
			t.Fatalf("expected single-node durability warning, got:\n%s", d.String())
		}
	})

	t.Run("agent false without nodes remains valid", func(t *testing.T) {
		dir := writePlacementLab(t, `placement:
  strategy: single-node
  runtime: containerd
`)
		loaded, err := manifest.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		d := loaded.Validate()
		if d.HasErrors() {
			t.Fatalf("unexpected validation errors:\n%s", d.String())
		}
	})
}
