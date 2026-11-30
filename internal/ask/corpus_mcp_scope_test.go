package ask

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bluesky-social/diderot/internal/retrieve"
)

const mcpTestSessionID = "0e1f0000-0000-4000-8000-0000000000aa"

func mcpSessionReferenceFixture() *fakeExactReferenceResolver {
	resolver := mcpReferenceFixture()
	resolver.items[mcpTestSessionID] = fakeExactReferenceItem{scope: "internal", resolved: ResolvedReference{
		EventID: 50, Source: "agent_session", Content: strings.Repeat("event_id 51 | records 0-9 | a long outline entry\n", 400),
		Truncated: true,
	}}
	return resolver
}

func TestSessionSearchScope(t *testing.T) {
	session := mcpResolvedReference{Handle: mcpTestSessionID, Kind: ReferenceSessionUUID}
	upper := mcpResolvedReference{Handle: strings.ToUpper(mcpTestSessionID), Kind: ReferenceSessionUUID}
	linear := mcpResolvedReference{Handle: "ENG-770", Kind: ReferenceLinearIssue}
	for _, tc := range []struct {
		name     string
		question string
		refs     []mcpResolvedReference
		sessions []string
		rest     string
	}{
		{name: "no session", question: "what did ENG-770 decide", refs: []mcpResolvedReference{linear}},
		{name: "session alone", question: mcpTestSessionID, refs: []mcpResolvedReference{session}},
		{name: "session with filler", question: "What happened in session " + mcpTestSessionID + "?",
			refs: []mcpResolvedReference{session}},
		{name: "session with terms", question: "session " + mcpTestSessionID + " why the claim goes to the proposer",
			refs: []mcpResolvedReference{session}, sessions: []string{mcpTestSessionID},
			rest: "session why the claim goes to the proposer"},
		{name: "handle spelled in capitals", question: strings.ToUpper(mcpTestSessionID) + " on_behalf",
			refs: []mcpResolvedReference{upper}, sessions: []string{mcpTestSessionID}, rest: "on_behalf"},
		{name: "other handles are taken out of the ranked text", question: mcpTestSessionID + " ENG-770 gateway key",
			refs: []mcpResolvedReference{session, linear}, sessions: []string{mcpTestSessionID}, rest: "gateway key"},
		{name: "a second handle is not something to look for", question: mcpTestSessionID + " ENG-770",
			refs: []mcpResolvedReference{session, linear}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sessions, rest := sessionSearchScope(tc.question, tc.refs)
			require.Equal(t, tc.sessions, sessions)
			require.Equal(t, tc.rest, rest)
		})
	}
}

func TestCorpusMCPRetrieveSearchesWithinANamedSession(t *testing.T) {
	retriever := &fakeCorpusRetriever{result: &retrieve.Result{Hits: []retrieve.Hit{
		{EventID: 52, Source: "agent_session", Content: "the start goes to the proposer"},
	}}}
	server := newMCPReferenceServer(t, retriever, mcpSessionReferenceFixture())

	result := callMCPRetrieve(t, server, mcpTestSessionID+" why the claim goes to the proposer")
	require.NotEqual(t, true, result["isError"])
	require.Equal(t, 1, retriever.retrieveCalls)
	require.Equal(t, "why the claim goes to the proposer", retriever.retrieveReq.Question, "the handle is not ranked")
	require.Equal(t, []string{mcpTestSessionID}, retriever.retrieveReq.Filters.WithinSessions)
	require.Equal(t, []string{"agent_session"}, retriever.retrieveReq.Filters.Sources)
	require.Equal(t, withinSessionTopK, retriever.retrieveReq.TopK)
	require.NotEmpty(t, retriever.retrieveReq.Filters.AllowedScopes, "the caller's scopes still bound the search")

	var decoded mcpRetrieveOutput
	text := result["content"].([]any)[0].(map[string]any)["text"].(string)
	require.NoError(t, json.Unmarshal([]byte(text), &decoded))
	require.Len(t, decoded.References, 1)
	require.Equal(t, withinSessionReferenceText, decoded.References[0].Content, "the outline gives way to the hits")
	require.False(t, decoded.References[0].Truncated)
	require.Len(t, decoded.Hits, 1)
	require.Equal(t, int64(52), decoded.Hits[0].EventID)
}

func TestCorpusMCPRetrieveSessionAloneKeepsItsOutline(t *testing.T) {
	retriever := &fakeCorpusRetriever{result: &retrieve.Result{}}
	resolver := mcpSessionReferenceFixture()
	server := newMCPReferenceServer(t, retriever, resolver)

	question := "session " + mcpTestSessionID
	result := callMCPRetrieve(t, server, question)
	require.NotEqual(t, true, result["isError"])
	require.Equal(t, question, retriever.retrieveReq.Question)
	require.Empty(t, retriever.retrieveReq.Filters.WithinSessions)

	references := result["structuredContent"].(map[string]any)["references"].([]any)
	require.Len(t, references, 1)
	require.Contains(t, references[0].(map[string]any)["content"], "event_id 51 | records 0-9")
}

// A named session the caller cannot read fails closed before any search, as
// every other unavailable handle does.
func TestCorpusMCPRetrieveUnreadableSessionFailsClosed(t *testing.T) {
	retriever := &fakeCorpusRetriever{result: &retrieve.Result{}}
	resolver := mcpSessionReferenceFixture()
	item := resolver.items[mcpTestSessionID]
	item.scope = "owner:someone-else@example.com"
	resolver.items[mcpTestSessionID] = item
	server := newMCPReferenceServer(t, retriever, resolver)

	result := callMCPRetrieve(t, server, mcpTestSessionID+" why the claim goes to the proposer")
	require.Equal(t, true, result["isError"])
	require.Equal(t, 0, retriever.retrieveCalls)
}

func TestFitRetrieveOutput(t *testing.T) {
	hit := func(id int64) retrieveOutputHit {
		return retrieveOutputHit{EventID: id, Source: "slack", Content: strings.Repeat("x", 4000)}
	}
	encoded := func(out mcpRetrieveOutput) int {
		b, err := json.Marshal(out)
		require.NoError(t, err)
		return len(b)
	}

	t.Run("small results are untouched", func(t *testing.T) {
		in := mcpRetrieveOutput{Hits: []retrieveOutputHit{hit(1), hit(2)}}
		require.Equal(t, in, fitRetrieveOutput(in))
	})
	t.Run("the lowest-ranked hits go first", func(t *testing.T) {
		var hits []retrieveOutputHit
		for id := int64(1); id <= 20; id++ {
			hits = append(hits, hit(id))
		}
		out := fitRetrieveOutput(mcpRetrieveOutput{Hits: hits})
		require.LessOrEqual(t, encoded(out), mcpRetrieveResultBudget)
		require.Positive(t, out.OmittedHits)
		require.Equal(t, 20, len(out.Hits)+out.OmittedHits)
		require.Equal(t, int64(1), out.Hits[0].EventID)
	})
	t.Run("references are cut only when they alone are too large", func(t *testing.T) {
		out := fitRetrieveOutput(mcpRetrieveOutput{
			References: []mcpResolvedReference{
				{Handle: "ENG-1", Kind: ReferenceLinearIssue, Content: "short"},
				{Handle: "ENG-2", Kind: ReferenceLinearIssue, Content: strings.Repeat("\"quoted\" é ", 9000)},
			},
			Hits: []retrieveOutputHit{hit(1)},
		})
		require.LessOrEqual(t, encoded(out), mcpRetrieveResultBudget)
		require.Empty(t, out.Hits)
		require.Equal(t, 1, out.OmittedHits)
		require.Equal(t, "short", out.References[0].Content)
		require.False(t, out.References[0].Truncated)
		require.True(t, out.References[1].Truncated)
		require.True(t, strings.HasPrefix(strings.Repeat("\"quoted\" é ", 9000), out.References[1].Content))
	})
}
