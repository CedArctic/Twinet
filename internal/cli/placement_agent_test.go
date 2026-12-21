package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/HongyuHe/twinet/internal/model"
)

func TestClusteredHonorsPlacementAgent(t *testing.T) {
	tests := []struct {
		name      string
		placement model.Placement
		want      bool
	}{
		{
			name: "single-node without agent is local",
			placement: model.Placement{
				Strategy: "single-node",
				Nodes:    []model.NodeSpec{{Name: "node-0", Addr: "127.0.0.1:7200"}},
			},
			want: false,
		},
		{
			name: "single-node with agent true uses agent",
			placement: model.Placement{
				Strategy: "single-node",
				Agent:    true,
				Nodes:    []model.NodeSpec{{Name: "node-0", Addr: "127.0.0.1:7200"}},
			},
			want: true,
		},
		{
			name: "one node pack-by-as without agent is local",
			placement: model.Placement{
				Strategy: "pack-by-as",
				Nodes:    []model.NodeSpec{{Name: "node-0", Addr: "127.0.0.1:7200"}},
			},
			want: false,
		},
		{
			name: "one node pack-by-as with agent true uses agent",
			placement: model.Placement{
				Strategy: "pack-by-as",
				Agent:    true,
				Nodes:    []model.NodeSpec{{Name: "node-0", Addr: "127.0.0.1:7200"}},
			},
			want: true,
		},
		{
			name: "single-node with two nodes and agent true uses agent",
			placement: model.Placement{
				Strategy: "single-node",
				Agent:    true,
				Nodes: []model.NodeSpec{
					{Name: "node-0", Addr: "127.0.0.1:7200", Front: true},
					{Name: "node-1", Addr: "127.0.0.1:7201"},
				},
			},
			want: true,
		},
		{
			name: "two nodes pack-by-as without agent uses agent",
			placement: model.Placement{
				Strategy: "pack-by-as",
				Nodes: []model.NodeSpec{
					{Name: "node-0", Addr: "127.0.0.1:7200", Front: true},
					{Name: "node-1", Addr: "127.0.0.1:7201"},
				},
			},
			want: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			top := &model.Topology{Lab: &model.Lab{Placement: tc.placement}}
			if got := clustered(top); got != tc.want {
				t.Fatalf("clustered() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWarnSingleNodeDurabilityWithAgentTrue(t *testing.T) {
	var buf bytes.Buffer
	single := &model.Topology{
		Name: "one-node",
		Lab: &model.Lab{
			Placement: model.Placement{
				Strategy: "single-node",
				Agent:    true,
				Nodes:    []model.NodeSpec{{Name: "node-0", Addr: "127.0.0.1:7200"}},
			},
		},
	}
	warnSingleNodeDurability(&buf, single)
	if !strings.Contains(buf.String(), "one-node is single-node") {
		t.Fatalf("expected durability warning for single-node agent lab, got %q", buf.String())
	}

	buf.Reset()
	multi := &model.Topology{
		Name: "multi-node",
		Lab: &model.Lab{
			Placement: model.Placement{
				Strategy: "pack-by-as",
				Nodes: []model.NodeSpec{
					{Name: "node-0", Addr: "127.0.0.1:7200"},
					{Name: "node-1", Addr: "127.0.0.1:7201"},
				},
			},
		},
	}
	warnSingleNodeDurability(&buf, multi)
	if buf.Len() != 0 {
		t.Fatalf("did not expect single-node warning for multi-node lab, got %q", buf.String())
	}
}

func TestSingleNodeAgentTakesAgentPathForImageSurvey(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/images" {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{pinnedRouter: pinnedRouterDigest})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	top := &model.Topology{
		Name: "agent-one-node",
		Lab: &model.Lab{
			Placement: model.Placement{
				Strategy: "single-node",
				Agent:    true,
				Nodes:    []model.NodeSpec{{Name: "node-0", Addr: addr, Front: true}},
			},
		},
		Devices: map[string]*model.Device{
			"as1/r1": {ID: "as1/r1", Node: "node-0", Image: pinnedRouter},
		},
	}
	if err := resolveImageIDs(t.Context(), top, "synthetic-token"); err != nil {
		t.Fatalf("resolveImageIDs returned error: %v", err)
	}
	if hits.Load() == 0 {
		t.Fatal("expected single-node placement.agent=true lab to query the node agent")
	}
	if got := top.Devices["as1/r1"].ImageID; got != pinnedRouterDigest {
		t.Fatalf("device ImageID = %q, want %q", got, pinnedRouterDigest)
	}
}
