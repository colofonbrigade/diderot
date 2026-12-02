// Command tailnet-gateway sits in front of Diderot on a tailnet and lets
// its nodes use Diderot with no Diderot credential of their own. It asks
// tailscale which node each request came from, maps the node to an email
// (an agent's tagged node through the agents map, keyed by the node's
// StableID, never its self-chosen name; a person's node by its login),
// and forwards /mcp and the session push route with the agent-gateway key
// and that email in the trusted-proxy headers. Whatever identity a caller
// sent is dropped. When Diderot can't be reached it answers 503 with
// Retry-After, and `diderot sessions` keeps the sessions it hasn't sent.
//
// Diderot must set DIDEROT_GATEWAY_API_KEY to the same key,
// DIDEROT_GATEWAY_CIDRS to the address the gateway's connections arrive
// from (not DIDEROT_TRUSTED_PROXY_CIDRS, which the browser UI trusts too),
// and DIDEROT_TRUSTED_PROXY_MCP_EMAIL_HEADER and
// DIDEROT_TRUSTED_PROXY_GROUPS_HEADER to -email-header and -groups-header.
//
// The account the gateway runs as is inside the boundary: it can read the
// key, and with -behind-serve anything that reaches the loopback listener
// names its caller in X-Forwarded-For.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "tailnet-gateway:", err)
		os.Exit(1)
	}
}

func run() error {
	listen := flag.String("listen", "", "address to listen on: the node's tailnet address and a port, or loopback with -behind-serve")
	upstream := flag.String("upstream", "", "Diderot's base URL")
	keyFile := flag.String("key-file", "", "file holding DIDEROT_GATEWAY_API_KEY's value")
	emailHeader := flag.String("email-header", "X-Gateway-Email", "Diderot's DIDEROT_TRUSTED_PROXY_MCP_EMAIL_HEADER")
	groupsHeader := flag.String("groups-header", "X-Gateway-Groups", "Diderot's DIDEROT_TRUSTED_PROXY_GROUPS_HEADER")
	groups := flag.String("groups", "diderot-users", "groups every caller gets (one of DIDEROT_SELF_SERVICE_GROUPS, to push sessions)")
	agentTag := flag.String("agent-tag", "tag:agent", "the tag of agents' nodes")
	agentsFile := flag.String("agents-file", "", `file mapping agent nodes to agents: "<StableID> <agent>" per line (tailscale whois --json shows a node's StableID)`)
	agentDomain := flag.String("agent-domain", "", "agents' emails are <agent>@<this>")
	people := flag.String("people", "", "comma-separated logins of untagged nodes allowed through as themselves")
	tailscale := flag.String("tailscale", "tailscale", "the tailscale command")
	behindServe := flag.Bool("behind-serve", false, "listening on loopback behind `tailscale serve`: a loopback caller is the one its X-Forwarded-For names")
	retryAfter := flag.Duration("retry-after", 5*time.Minute, "how long a client waits when Diderot is unreachable")
	flag.Parse()

	if *behindServe && !strings.HasPrefix(*listen, "127.0.0.1:") && !strings.HasPrefix(*listen, "[::1]:") {
		return errors.New("-behind-serve needs a loopback -listen: anyone else could send X-Forwarded-For")
	}
	if *listen == "" || *upstream == "" || *keyFile == "" || *agentDomain == "" || *agentsFile == "" {
		return errors.New("-listen, -upstream, -key-file, -agents-file and -agent-domain are required")
	}
	if strings.TrimSpace(*emailHeader) == "" || strings.TrimSpace(*groupsHeader) == "" {
		return errors.New("-email-header and -groups-header must name Diderot's headers: an unset one would pass a caller's own through")
	}
	rawAgents, err := os.ReadFile(*agentsFile)
	if err != nil {
		return err
	}
	agents, err := ParseAgents(string(rawAgents))
	if err != nil {
		return err
	}
	up, err := url.Parse(*upstream)
	if err != nil || up.Scheme == "" || up.Host == "" {
		return fmt.Errorf("-upstream %q isn't a URL", *upstream)
	}
	raw, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	key := strings.TrimSpace(string(raw))
	if key == "" {
		return errors.New("the key file is empty")
	}
	var admitted []string
	for _, p := range strings.Split(*people, ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			admitted = append(admitted, p)
		}
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g := &Gateway{
		Upstream: up, Key: key,
		EmailHeader: *emailHeader, GroupsHeader: *groupsHeader, Groups: *groups,
		Whois: &cachedWhois{next: cliWhois{command: *tailscale}, ttl: time.Minute, now: time.Now},
		Policy: Policy{
			AgentTag: *agentTag, Agents: agents, AgentDomain: *agentDomain, People: admitted,
		},
		RetryAfter:  *retryAfter,
		BehindServe: *behindServe,
		Logger:      logger,
	}
	srv := &http.Server{
		Addr:              *listen,
		Handler:           g.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	logger.Info("listening", "addr", *listen, "upstream", up.String(), "agents", len(agents), "domain", *agentDomain)
	return srv.ListenAndServe()
}
