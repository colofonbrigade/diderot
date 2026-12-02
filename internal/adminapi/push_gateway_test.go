package adminapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ownerPusher records the owner each push was served for.
type ownerPusher struct{ owners []string }

func (p *ownerPusher) ServePut(w http.ResponseWriter, _ *http.Request, owner string) {
	p.owners = append(p.owners, owner)
	w.WriteHeader(http.StatusNoContent)
}

func (p *ownerPusher) ServeGet(w http.ResponseWriter, _ *http.Request, owner string) {
	p.owners = append(p.owners, owner)
	w.WriteHeader(http.StatusNoContent)
}

func pushGatewayServer(t *testing.T, gatewayToken string) (*http.ServeMux, *ownerPusher) {
	t.Helper()
	s := newTestServer("tok", nil)
	s.SetSelfServiceGroups([]string{"members", "admins"})
	pusher := &ownerPusher{}
	s.SetSessionPush(pusher)
	require.NoError(t, s.SetPushGateway(gatewayToken, proxyMCPIdentity()))
	mux := http.NewServeMux()
	require.NoError(t, s.MountSelfService(mux))
	return mux, pusher
}

const pushPath = "/v1/ingest/agent-sessions/6f1c3c52-4c4e-4b8a-9d9a-6b1f6f0f2a11"

func TestSessionPushThroughGateway(t *testing.T) {
	cases := []struct {
		name       string
		bearer     string
		email      string
		groups     string
		remoteAddr string
		want       int
		owner      string
	}{
		{name: "gateway names a member", bearer: "gw-key", email: "alembert@agents.kumi", groups: "members",
			want: http.StatusNoContent, owner: "alembert@agents.kumi"},
		{name: "gateway names nobody", bearer: "gw-key", want: http.StatusUnauthorized},
		{name: "gateway key from outside the trusted CIDRs", bearer: "gw-key", email: "alembert@agents.kumi",
			groups: "members", remoteAddr: "198.51.100.7:4000", want: http.StatusUnauthorized},
		{name: "gateway names a non-member", bearer: "gw-key", email: "stranger@example.com", groups: "guests",
			want: http.StatusForbidden},
		{name: "direct bearer ignores identity headers", bearer: "tok", email: "alembert@agents.kumi",
			groups: "members", want: http.StatusNoContent, owner: "operator@example.com"},
		{name: "wrong bearer", bearer: "nope", email: "alembert@agents.kumi", groups: "members",
			want: http.StatusUnauthorized},
	}
	for _, method := range []string{http.MethodPut, http.MethodGet} {
		for _, tc := range cases {
			t.Run(method+" "+tc.name, func(t *testing.T) {
				mux, pusher := pushGatewayServer(t, "gw-key")
				req := httptest.NewRequest(method, pushPath, nil)
				req.Header.Set("Authorization", "Bearer "+tc.bearer)
				if tc.email != "" {
					req.Header.Set("X-Auth-Request-User", tc.email)
				}
				if tc.groups != "" {
					req.Header.Set("X-Auth-Request-Groups", tc.groups)
				}
				if tc.remoteAddr != "" {
					req.RemoteAddr = tc.remoteAddr
				}
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, req)
				assert.Equal(t, tc.want, rr.Code, rr.Body.String())
				if tc.owner != "" {
					assert.Equal(t, []string{tc.owner}, pusher.owners)
				} else {
					assert.Empty(t, pusher.owners)
				}
			})
		}
	}
}

// With no gateway key configured, a bearer equal to the empty key (none) is
// just a /v1 bearer, and identity headers are never read.
func TestSessionPushWithoutGateway(t *testing.T) {
	mux, pusher := pushGatewayServer(t, "")
	req := httptest.NewRequest(http.MethodPut, pushPath, nil)
	req.Header.Set("X-Auth-Request-User", "alembert@agents.kumi")
	req.Header.Set("X-Auth-Request-Groups", "members")
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusUnauthorized, rr.Code)
	assert.Empty(t, pusher.owners)
}

func TestSetPushGatewayNeedsIdentity(t *testing.T) {
	s := newTestServer("tok", nil)
	require.Error(t, s.SetPushGateway("gw-key", nil))
	require.NoError(t, s.SetPushGateway("", nil))
}
