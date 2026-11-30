package ask

import (
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bluesky-social/diderot/internal/retrieve"
)

// withinSessionReferenceText replaces a session's outline under
// `references` when the question also says what to look for: the hits
// already are the stretches that answer it, so the outline would only crowd
// them out.
const withinSessionReferenceText = "Searched within this session: the hits are its stretches that best match the rest of the question, best first, each with the event_id that expands to its records. Ask with the session id alone for an outline of every stretch."

// withinSessionTopK is how many stretches a search within a session returns
// when the caller asks for no particular number: enough to cover a decision
// and its context without returning most of a session.
const withinSessionTopK = 8

// mcpRetrieveResultBudget bounds the encoded retrieve result. MCP clients
// commonly save a tool result of 50,000 characters or more to a file and
// show the agent only its path, so the result is kept under that with room
// for the protocol's own framing.
const mcpRetrieveResultBudget = 45_000

// handleFillerWords are the words a question that names a session can carry
// without saying what to look for in it: "session <uuid>", "what happened
// in session <uuid>?". A question left with nothing else wants the session
// itself, as an outline.
var handleFillerWords = map[string]bool{
	"a": true, "about": true, "agent": true, "all": true, "an": true, "and": true,
	"at": true, "conversation": true, "did": true, "do": true, "does": true,
	"everything": true, "for": true, "from": true, "happen": true, "happened": true,
	"how": true, "id": true, "in": true, "is": true, "it": true, "look": true,
	"me": true, "of": true, "on": true, "outline": true, "overview": true,
	"please": true, "read": true, "session": true, "sessions": true, "show": true,
	"summarize": true, "summary": true, "tell": true, "that": true, "the": true,
	"this": true, "to": true, "transcript": true, "uuid": true, "was": true,
	"what": true, "whole": true, "with": true, "within": true,
}

// sessionSearchScope reports the sessions an MCP retrieve should search
// within, and the question to rank their stretches by: the question with
// every handle taken out. It returns no sessions when the question names
// none, or names them and asks for nothing else, in which case each
// session's reference keeps its outline.
func sessionSearchScope(question string, refs []mcpResolvedReference) (sessions []string, rest string) {
	seen := map[string]bool{}
	for _, ref := range refs {
		if ref.Kind != ReferenceSessionUUID {
			continue
		}
		id := strings.ToLower(ref.Handle)
		if !seen[id] {
			seen[id] = true
			sessions = append(sessions, id)
		}
	}
	if len(sessions) == 0 {
		return nil, ""
	}
	rest = question
	for _, ref := range refs {
		rest = replaceFold(rest, ref.Handle, " ")
	}
	rest = strings.Join(strings.Fields(rest), " ")
	if !saysWhatToLookFor(rest) {
		return nil, ""
	}
	return sessions, rest
}

// saysWhatToLookFor reports whether text has a word beyond the filler a
// question naming a session may carry.
func saysWhatToLookFor(text string) bool {
	for _, word := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_'
	}) {
		if !handleFillerWords[word] {
			return true
		}
	}
	return false
}

// replaceFold replaces every case-insensitive occurrence of old in s. Session
// handles are matched case-insensitively, so the question may spell one in
// capitals while the reference carries it as written elsewhere.
func replaceFold(s, old, replacement string) string {
	if old == "" {
		return s
	}
	lower, target := strings.ToLower(s), strings.ToLower(old)
	if len(lower) != len(s) {
		// Case folding changed the byte length, so indexes into lower do
		// not line up with s; fall back to an exact-case replace.
		return strings.ReplaceAll(s, old, replacement)
	}
	var out strings.Builder
	for {
		i := strings.Index(lower, target)
		if i < 0 {
			out.WriteString(s)
			return out.String()
		}
		out.WriteString(s[:i])
		out.WriteString(replacement)
		s, lower = s[i+len(old):], lower[i+len(target):]
	}
}

// scopeRetrieveToSessions turns req into a search within sessions, ranked by
// rest, and replaces those sessions' outlines in refs with a note that the
// hits are their matching stretches.
func scopeRetrieveToSessions(req *retrieve.Request, refs []mcpResolvedReference, sessions []string, rest string) {
	req.Question = rest
	req.Filters.WithinSessions = sessions
	req.Filters.Sources = []string{"agent_session"}
	if req.TopK <= 0 {
		req.TopK = withinSessionTopK
	}
	for i := range refs {
		if refs[i].Kind == ReferenceSessionUUID {
			refs[i].Content = withinSessionReferenceText
			refs[i].Truncated = false
		}
	}
}

// fitRetrieveOutput keeps an MCP retrieve result within
// mcpRetrieveResultBudget once encoded: it drops the lowest-ranked hits
// first, since each is one expand away, and cuts reference content only if
// the references alone are still too large. Dropped hits are counted in
// OmittedHits so the caller knows to narrow the question or page with top_k.
func fitRetrieveOutput(out mcpRetrieveOutput) mcpRetrieveOutput {
	size := func() int {
		b, err := json.Marshal(out)
		if err != nil {
			return 0
		}
		return len(b)
	}
	for len(out.Hits) > 0 && size() > mcpRetrieveResultBudget {
		out.Hits = out.Hits[:len(out.Hits)-1]
		out.OmittedHits++
	}
	for over := size() - mcpRetrieveResultBudget; over > 0 && len(out.References) > 0; over = size() - mcpRetrieveResultBudget {
		longest := 0
		for i := range out.References {
			if len(out.References[i].Content) > len(out.References[longest].Content) {
				longest = i
			}
		}
		content := out.References[longest].Content
		if content == "" {
			break
		}
		// JSON escaping can make the encoded cost of a byte more than one,
		// so cut a little past the overshoot and measure again.
		limit := max(len(content)-over-over/8-1, 0)
		for limit > 0 && !utf8.RuneStart(content[limit]) {
			limit--
		}
		out.References[longest].Content = content[:limit]
		out.References[longest].Truncated = true
	}
	return out
}
