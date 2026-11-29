package retrieve

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/bluesky-social/diderot/internal/events"
)

func sessionStretch(sessionID string, start, end int, scope, body string) events.Event {
	return events.Event{
		Source:      "agent_session",
		ExternalID:  fmt.Sprintf("%s:records:%d:%d", sessionID, start, end),
		SessionID:   sessionID,
		RecordStart: start, RecordEnd: end,
		OccurredAt: time.Unix(1700000000+int64(start), 0),
		Actor:      "owner@example.com", ActorID: "owner@example.com",
		Scope: scope, Body: body, Raw: json.RawMessage(`{}`),
	}
}

// A search within a session ranks that session's stretches and nothing
// else, and a session with nothing readable gives no hits instead of
// widening into a search of the whole corpus.
func TestRetrieveWithinSessions(t *testing.T) {
	pool, store, emb := setupWorld(t)
	r := NewRetriever(pool, emb, store, nil)
	const (
		wanted  = "0e1f0000-0000-4000-8000-000000000001"
		other   = "0e1f0000-0000-4000-8000-000000000002"
		private = "0e1f0000-0000-4000-8000-000000000003"
		empty   = "0e1f0000-0000-4000-8000-000000000004"
		owner   = "owner:someone@example.com"
	)
	const question = "the proposer gets the work assigned instead of a claim"

	match := seedEvent(t, pool, store, emb, sessionStretch(wanted, 0, 10, events.ScopePublic, question))
	elsewhere := seedEvent(t, pool, store, emb, sessionStretch(wanted, 10, 20, events.ScopePublic, "renamed the release workflow"))
	seedEvent(t, pool, store, emb, sessionStretch(other, 0, 10, events.ScopePublic, question))
	seedEvent(t, pool, store, emb, sessionStretch(private, 0, 10, owner, question))
	seedEvent(t, pool, store, emb, events.Event{
		Source: "slack", ExternalID: "C0EXAMPLE1:1700000000.000100", OccurredAt: time.Unix(1700000000, 0),
		Actor: "asker", ActorID: "U0EXAMPLE1", Body: question, Raw: json.RawMessage(`{}`),
	})

	search := func(sessions ...string) []int64 {
		t.Helper()
		res, err := r.Retrieve(context.Background(), Request{
			Question: question, TopK: 10,
			Filters: Filters{AllowedScopes: []string{events.ScopePublic}, WithinSessions: sessions},
		})
		if err != nil {
			t.Fatalf("retrieve within %v: %v", sessions, err)
		}
		ids := make([]int64, len(res.Hits))
		for i, hit := range res.Hits {
			if hit.Source != "agent_session" {
				t.Errorf("hit from %s in a search within sessions %v", hit.Source, sessions)
			}
			ids[i] = hit.EventID
		}
		return ids
	}

	got := search(wanted)
	if len(got) != 2 || got[0] != match || got[1] != elsewhere {
		t.Fatalf("within %s got events %v, want its two stretches best first [%d %d]", wanted, got, match, elsewhere)
	}
	if got := search(empty); len(got) != 0 {
		t.Errorf("a session with nothing indexed returned %v; it must not widen to the corpus", got)
	}
	if got := search(private); len(got) != 0 {
		t.Errorf("a session outside the caller's scopes returned %v", got)
	}
	if got := search(wanted, other); len(got) != 3 {
		t.Errorf("within two sessions got %v, want the three stretches they hold", got)
	}
}
