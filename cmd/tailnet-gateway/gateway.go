package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Peer is what the tailnet says about the node a request came from.
type Peer struct {
	// Host is the node's first DNS label (kumi-alembert).
	Host string
	// Tags are the node's ACL tags; a tagged node belongs to no person.
	Tags []string
	// Login is the owning person's login, empty for a tagged node.
	Login string
}

// Whois names the tailnet node behind an address.
type Whois interface {
	Lookup(ctx context.Context, ip string) (Peer, error)
}

// cliWhois asks the tailscale command (`tailscale whois --json <ip>`), which
// talks to the local tailscaled or the macOS app alike.
type cliWhois struct{ command string }

func (w cliWhois) Lookup(ctx context.Context, ip string) (Peer, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, w.command, "whois", "--json", ip).Output()
	if err != nil {
		return Peer{}, fmt.Errorf("tailscale whois %s: %w", ip, err)
	}
	return parseWhois(out)
}

func parseWhois(raw []byte) (Peer, error) {
	var r struct {
		Node struct {
			Name string
			Tags []string
		}
		UserProfile struct {
			LoginName string
		}
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return Peer{}, fmt.Errorf("tailscale whois: %w", err)
	}
	host, _, _ := strings.Cut(r.Node.Name, ".")
	if host == "" {
		return Peer{}, errors.New("tailscale whois: no node name")
	}
	p := Peer{Host: host, Tags: r.Node.Tags}
	// A tagged node's profile is the placeholder "tagged-devices": it names
	// nobody.
	if len(r.Node.Tags) == 0 {
		p.Login = strings.ToLower(strings.TrimSpace(r.UserProfile.LoginName))
	}
	return p, nil
}

// cachedWhois remembers each address's answer for ttl. Tailnet addresses
// are stable per node, and a session push makes many requests in a row.
type cachedWhois struct {
	next Whois
	ttl  time.Duration
	now  func() time.Time

	mu      sync.Mutex
	entries map[string]cachedPeer
}

type cachedPeer struct {
	peer Peer
	at   time.Time
}

func (c *cachedWhois) Lookup(ctx context.Context, ip string) (Peer, error) {
	c.mu.Lock()
	e, ok := c.entries[ip]
	c.mu.Unlock()
	if ok && c.now().Sub(e.at) < c.ttl {
		return e.peer, nil
	}
	p, err := c.next.Lookup(ctx, ip)
	if err != nil {
		return Peer{}, err
	}
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[string]cachedPeer{}
	}
	c.entries[ip] = cachedPeer{peer: p, at: c.now()}
	c.mu.Unlock()
	return p, nil
}

// Policy turns a peer into the email Diderot will know it by.
type Policy struct {
	// AgentTag marks an agent's node (tag:agent).
	AgentTag string
	// AgentPrefix starts an agent node's name; the rest is the agent
	// (kumi-alembert is alembert).
	AgentPrefix string
	// AgentDomain makes an agent's email (alembert@<domain>).
	AgentDomain string
	// People are the logins of untagged nodes allowed through, as
	// themselves. Empty admits no person.
	People []string
}

var agentName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

// Identify answers the email for p, or why it has none.
func (pol Policy) Identify(p Peer) (string, error) {
	if len(p.Tags) > 0 {
		if !slices.Contains(p.Tags, pol.AgentTag) {
			return "", fmt.Errorf("node %s is tagged %v, not %s", p.Host, p.Tags, pol.AgentTag)
		}
		name, ok := strings.CutPrefix(p.Host, pol.AgentPrefix)
		if !ok || !agentName.MatchString(name) {
			return "", fmt.Errorf("agent node %s isn't named %s<agent>", p.Host, pol.AgentPrefix)
		}
		return name + "@" + pol.AgentDomain, nil
	}
	if p.Login != "" && slices.Contains(pol.People, p.Login) {
		return p.Login, nil
	}
	return "", fmt.Errorf("node %s (%q) isn't an agent or an admitted person", p.Host, p.Login)
}

// Gateway forwards the routes Diderot's clients need, as the caller the
// tailnet says it is.
type Gateway struct {
	Upstream     *url.URL
	Key          string
	EmailHeader  string
	GroupsHeader string
	Groups       string
	Whois        Whois
	Policy       Policy
	// RetryAfter is what a client is told to wait when Diderot can't be
	// reached; the session client keeps unsent sessions and tries again.
	RetryAfter time.Duration
	Logger     *slog.Logger
	// Transport reaches the upstream; nil is http.DefaultTransport.
	Transport http.RoundTripper
	// BehindServe says the gateway listens on loopback behind `tailscale
	// serve`, which replaces any X-Forwarded-For a caller sends with the
	// caller's tailnet address. Only then, and only on a loopback
	// connection, is that header the caller.
	BehindServe bool
}

// callerIP is the tailnet address the request came from.
func (g *Gateway) callerIP(r *http.Request) (string, error) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "", errors.New("no peer address")
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return "", errors.New("no peer address")
	}
	if !g.BehindServe || !peer.IsLoopback() {
		return peer.String(), nil
	}
	values := r.Header.Values("X-Forwarded-For")
	if len(values) != 1 || strings.Contains(values[0], ",") {
		return "", errors.New("expected one X-Forwarded-For from tailscale serve")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(values[0]))
	if err != nil {
		return "", errors.New("X-Forwarded-For isn't an address")
	}
	return ip.String(), nil
}

// forwarded says which paths reach Diderot: MCP, and session push.
func forwarded(path string) bool {
	return path == "/mcp" || strings.HasPrefix(path, "/v1/ingest/agent-sessions/")
}

type callerKey struct{}

// Handler is the gateway.
func (g *Gateway) Handler() http.Handler {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(g.Upstream)
			pr.Out.Host = g.Upstream.Host
			// Whatever the caller sent about who it is goes; the gateway
			// says it instead.
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del(g.EmailHeader)
			if g.GroupsHeader != "" {
				pr.Out.Header.Del(g.GroupsHeader)
			}
			pr.Out.Header.Set("Authorization", "Bearer "+g.Key)
			pr.Out.Header.Set(g.EmailHeader, pr.In.Context().Value(callerKey{}).(string))
			if g.GroupsHeader != "" {
				pr.Out.Header.Set(g.GroupsHeader, g.Groups)
			}
		},
		Transport: g.Transport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			g.Logger.Warn("diderot unreachable", "path", r.URL.Path, "err", err)
			w.Header().Set("Retry-After", strconv.Itoa(int(g.RetryAfter.Seconds())))
			http.Error(w, "diderot is unreachable; try again later", http.StatusServiceUnavailable)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if !forwarded(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		ip, err := g.callerIP(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		peer, err := g.Whois.Lookup(r.Context(), ip)
		if err != nil {
			g.Logger.Warn("whois failed", "peer", ip, "err", err)
			http.Error(w, "the tailnet doesn't know this caller", http.StatusForbidden)
			return
		}
		email, err := g.Policy.Identify(peer)
		if err != nil {
			g.Logger.Info("refused", "peer", ip, "why", err)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		g.Logger.Info("forward", "as", email, "node", peer.Host, "method", r.Method, "path", r.URL.Path)
		proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, email)))
	})
}
