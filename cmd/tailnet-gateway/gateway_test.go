package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeWhois map[string]Peer

func (f fakeWhois) Lookup(_ context.Context, ip string) (Peer, error) {
	p, ok := f[ip]
	if !ok {
		return Peer{}, errors.New("unknown")
	}
	return p, nil
}

var policy = Policy{
	AgentTag:    "tag:agent",
	Agents:      map[string]string{"nALEMBERT": "alembert", "nCOLOFON": "colofon"},
	AgentDomain: "agents.example",
	People:      []string{"austin@example.com"},
}

func TestIdentify(t *testing.T) {
	cases := []struct {
		name string
		peer Peer
		want string
	}{
		{"agent", Peer{Host: "kumi-alembert", StableID: "nALEMBERT", Tags: []string{"tag:agent"}}, "alembert@agents.example"},
		{"agent with other tags too", Peer{Host: "kumi-colofon", StableID: "nCOLOFON", Tags: []string{"tag:box", "tag:agent"}}, "colofon@agents.example"},
		// The name is the node's own choice and decides nothing.
		{"agent named after another agent", Peer{Host: "kumi-tama", StableID: "nALEMBERT", Tags: []string{"tag:agent"}}, "alembert@agents.example"},
		{"unmapped node renamed after an agent", Peer{Host: "kumi-alembert", StableID: "nSTRANGER", Tags: []string{"tag:agent"}}, ""},
		{"mapped node without the agent tag", Peer{Host: "kumi-alembert", StableID: "nALEMBERT", Tags: []string{"tag:hub"}}, ""},
		{"admitted login on a tagged node", Peer{Host: "x", StableID: "nX", Tags: []string{"tag:hub"}, Login: "austin@example.com"}, ""},
		{"admitted person", Peer{Host: "aria", Login: "austin@example.com"}, "austin@example.com"},
		{"other person", Peer{Host: "phone", Login: "someone@example.com"}, ""},
		{"no login, no tags", Peer{Host: "odd"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := policy.Identify(tc.peer)
			if tc.want == "" {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestParseWhois(t *testing.T) {
	agent, err := parseWhois([]byte(`{"Node":{"Name":"kumi-alembert.tail0.ts.net.","StableID":"nALEMBERT","Tags":["tag:agent"]},"UserProfile":{"LoginName":"tagged-devices"}}`))
	require.NoError(t, err)
	assert.Equal(t, Peer{Host: "kumi-alembert", StableID: "nALEMBERT", Tags: []string{"tag:agent"}}, agent)

	person, err := parseWhois([]byte(`{"Node":{"Name":"aria.tail0.ts.net.","StableID":"nARIA"},"UserProfile":{"LoginName":"Austin@Example.com"}}`))
	require.NoError(t, err)
	assert.Equal(t, Peer{Host: "aria", StableID: "nARIA", Login: "austin@example.com"}, person)

	_, err = parseWhois([]byte(`{"Node":{}}`))
	assert.Error(t, err)
	_, err = parseWhois([]byte(`{"Node":{"Name":"kumi-x.tail0.ts.net."}}`))
	assert.Error(t, err, "no StableID")
}

func TestCachedWhois(t *testing.T) {
	calls := 0
	now := time.Unix(0, 0)
	c := &cachedWhois{next: whoisFunc(func(string) (Peer, error) {
		calls++
		return Peer{Host: "kumi-a"}, nil
	}), ttl: time.Minute, now: func() time.Time { return now }}
	for range 3 {
		_, err := c.Lookup(t.Context(), "100.0.0.1")
		require.NoError(t, err)
	}
	assert.Equal(t, 1, calls)
	now = now.Add(2 * time.Minute)
	_, err := c.Lookup(t.Context(), "100.0.0.1")
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
}

type whoisFunc func(string) (Peer, error)

func (f whoisFunc) Lookup(_ context.Context, ip string) (Peer, error) { return f(ip) }

// seen is what the upstream received.
type seen struct {
	path, auth, email, groups, body string
	other                           http.Header
}

func newGateway(t *testing.T, upstream string) *Gateway {
	t.Helper()
	u, err := url.Parse(upstream)
	require.NoError(t, err)
	return &Gateway{
		Upstream: u, Key: "gw-key", EmailHeader: "X-Gateway-Email", GroupsHeader: "X-Gateway-Groups", Groups: "diderot-users",
		Whois: fakeWhois{
			"100.0.0.1": {Host: "kumi-alembert", StableID: "nALEMBERT", Tags: []string{"tag:agent"}},
			"100.0.0.2": {Host: "phone", Login: "someone@example.com"},
		},
		Policy: policy, RetryAfter: 2 * time.Minute, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

func TestGatewayForwardsAsTheNode(t *testing.T) {
	var got []seen
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, seen{r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("X-Gateway-Email"), r.Header.Get("X-Gateway-Groups"), string(b), r.Header.Clone()})
		w.WriteHeader(http.StatusNoContent)
	}))
	defer up.Close()
	h := newGateway(t, up.URL).Handler()

	for _, path := range []string{"/mcp", "/v1/ingest/agent-sessions/6f1c3c52-4c4e-4b8a-9d9a-6b1f6f0f2a11"} {
		req := httptest.NewRequest(http.MethodPut, path, strings.NewReader("doc"))
		req.RemoteAddr = "100.0.0.1:5555"
		req.Header.Set("Authorization", "Bearer placeholder")
		req.Header.Set("X-Gateway-Email", "austin@example.com")
		req.Header.Set("X-Gateway-Groups", "diderot-admins")
		req.Header.Set("X-Auth-Request-Groups", "diderot-admins")
		req.Header.Set("Tailscale-User-Login", "austin@example.com")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusNoContent, rr.Code, path)
	}
	require.Len(t, got, 2)
	for _, s := range got {
		assert.Equal(t, "Bearer gw-key", s.auth)
		assert.Equal(t, "alembert@agents.example", s.email)
		assert.Equal(t, "diderot-users", s.groups)
		assert.Equal(t, "doc", s.body)
		assert.Empty(t, s.other.Values("X-Auth-Request-Groups"))
		assert.Empty(t, s.other.Values("Tailscale-User-Login"))
		assert.Len(t, s.other.Values("X-Gateway-Groups"), 1)
	}
}

func TestGatewayRefuses(t *testing.T) {
	reached := false
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer up.Close()
	h := newGateway(t, up.URL).Handler()
	cases := []struct {
		name, addr, path string
		want             int
	}{
		{"unknown node", "100.0.0.9:1", "/mcp", http.StatusForbidden},
		{"person not admitted", "100.0.0.2:1", "/mcp", http.StatusForbidden},
		{"route not forwarded", "100.0.0.1:1", "/v1/retrieve", http.StatusNotFound},
		{"admin UI not forwarded", "100.0.0.1:1", "/admin", http.StatusNotFound},
		{"dot segments out of push", "100.0.0.1:1", "/v1/ingest/agent-sessions/../../me/agent-session-privacy", http.StatusNotFound},
		{"escaped slash", "100.0.0.1:1", "/v1/ingest/agent-sessions/a%2F..%2F..%2Fme", http.StatusNotFound},
		{"push route with no session", "100.0.0.1:1", "/v1/ingest/agent-sessions/", http.StatusNotFound},
		{"double slash", "100.0.0.1:1", "//mcp", http.StatusNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, nil)
			req.RemoteAddr = tc.addr
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			assert.Equal(t, tc.want, rr.Code)
		})
	}
	assert.False(t, reached)
}

func TestGatewayDiderotDown(t *testing.T) {
	up := httptest.NewServer(http.NotFoundHandler())
	addr := up.URL
	up.Close()
	h := newGateway(t, addr).Handler()
	req := httptest.NewRequest(http.MethodPut, "/v1/ingest/agent-sessions/x", strings.NewReader("doc"))
	req.RemoteAddr = "100.0.0.1:1"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusServiceUnavailable, rr.Code)
	assert.Equal(t, "120", rr.Header().Get("Retry-After"))
}

func TestCallerIPBehindServe(t *testing.T) {
	g := &Gateway{BehindServe: true}
	cases := []struct {
		name, remote string
		xff          []string
		want         string
	}{
		{"serve names the caller", "127.0.0.1:5000", []string{"100.108.255.110"}, "100.108.255.110"},
		{"no header from serve", "127.0.0.1:5000", nil, ""},
		{"two headers", "127.0.0.1:5000", []string{"100.0.0.1", "100.0.0.2"}, ""},
		{"a list", "127.0.0.1:5000", []string{"100.0.0.1, 100.0.0.2"}, ""},
		{"not an address", "127.0.0.1:5000", []string{"kumi-alembert"}, ""},
		{"not loopback: the header is ignored", "100.0.0.9:5000", []string{"100.108.255.110"}, "100.0.0.9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/mcp", nil)
			r.RemoteAddr = tc.remote
			for _, v := range tc.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			got, err := g.callerIP(r)
			if tc.want == "" {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	// Without BehindServe a loopback caller is loopback, whatever it says.
	r := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set("X-Forwarded-For", "100.108.255.110")
	got, err := (&Gateway{}).callerIP(r)
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1", got)
}

func TestParseAgents(t *testing.T) {
	got, err := ParseAgents("# agents on aria\nnALEMBERT alembert\n\nnCOLOFON  colofon  # the reviewer\n")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"nALEMBERT": "alembert", "nCOLOFON": "colofon"}, got)
	for _, bad := range []string{"nA", "nA alembert extra", "nA Alembert", "nA alembert\nnA colofon"} {
		_, err := ParseAgents(bad)
		assert.Error(t, err, bad)
	}
}
