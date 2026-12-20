package client

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HongyuHe/twinet/internal/agent"
	"github.com/HongyuHe/twinet/internal/terminal"
)

func TestAttachStreamsSendsActorLabels(t *testing.T) {
	cases := []struct {
		name     string
		actor    terminal.Actor
		wantKind string
		wantComp string
		wantHasK bool
		wantHasC bool
	}{
		{
			name:     "with kind and component",
			actor:    terminal.Actor{Kind: "system", Component: "observer"},
			wantKind: "system", wantComp: "observer", wantHasK: true, wantHasC: true,
		},
		{
			name:     "with kind only",
			actor:    terminal.Actor{Kind: "student"},
			wantKind: "student", wantHasK: true, wantHasC: false,
		},
		{
			name:     "empty actor omits params",
			actor:    terminal.Actor{},
			wantHasK: false, wantHasC: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotQuery := make(chan string, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotQuery <- r.URL.RawQuery
				hj, ok := w.(http.Hijacker)
				if !ok {
					http.Error(w, "no hijack", http.StatusInternalServerError)
					return
				}
				conn, buf, err := hj.Hijack()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n")
				_ = buf.Flush()
				_, _ = io.WriteString(conn, "\x00twinet-exit:0\n")
			}))
			defer srv.Close()

			node := &Node{Name: "n0", Addr: srv.URL, Token: "tok"}
			ctx := terminal.WithActor(context.Background(), tc.actor)
			var out bytes.Buffer
			code, err := node.AttachStreams(ctx, "r1", []string{"true"}, false, 24, 80, strings.NewReader(""), &out, &out)
			if err != nil || code != 0 {
				t.Fatalf("AttachStreams code=%d err=%v", code, err)
			}
			rawQuery := <-gotQuery
			req, err := http.NewRequest(http.MethodGet, "http://example/v1/attach?"+rawQuery, nil)
			if err != nil {
				t.Fatal(err)
			}
			q := req.URL.Query()
			if q.Has("actor_kind") != tc.wantHasK || q.Get("actor_kind") != tc.wantKind {
				t.Fatalf("actor_kind has=%v val=%q, want has=%v val=%q",
					q.Has("actor_kind"), q.Get("actor_kind"), tc.wantHasK, tc.wantKind)
			}
			if q.Has("component") != tc.wantHasC || q.Get("component") != tc.wantComp {
				t.Fatalf("component has=%v val=%q, want has=%v val=%q",
					q.Has("component"), q.Get("component"), tc.wantHasC, tc.wantComp)
			}
		})
	}
}

func TestExecSendsActorLabels(t *testing.T) {
	var got agent.ExecRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(agent.ExecResponse{ExitCode: 0})
	}))
	defer srv.Close()

	node := &Node{Name: "n0", Addr: srv.URL, Token: "tok", http: srv.Client()}
	if _, err := node.Exec(context.Background(), agent.ExecRequest{
		Container: "r1",
		Cmd:       []string{"vtysh", "-c", "show running-config"},
		ActorKind: "system",
		Component: "observer",
	}); err != nil {
		t.Fatal(err)
	}
	if got.ActorKind != "system" || got.Component != "observer" {
		t.Fatalf("received actor labels = (%q, %q), want (system, observer)", got.ActorKind, got.Component)
	}
}
