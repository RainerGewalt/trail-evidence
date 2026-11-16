package vectors

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/RainerGewalt/trail-evidence/go/evidence"
)

// The fixtures in this file pin null as the value of a member (SPEC.md
// section 3.2). No member of the record other than payload, and no member of
// a typed sub-object, may be null, required or optional: an optional member
// that is null is not absent. payload may be null, and inside payload and
// context null is free. A null member is found at step 4 of SPEC.md section
// 6.3 and the record keeps its position, unless the null is its stream_id or
// seq; a null inside an array of strings, at any depth, is a wrong type found
// at decode level (step 3). Each case is a stream of two records as in
// nestedtypes.go: record 0 carries the null and is sealed over its own bytes,
// record 1 links to it, so the level shows in the state of record 1. The
// negative fixture sets every top-level member except payload and every
// member of every typed sub-object to null, one per case.

// nestedNullPair seals record 0 of stream with every typed member set (a
// restart record when restart is set), attaches the unhashed members (a
// signature when sign is set, correlation_id, job_id, decision_id,
// redaction, anchor and context), applies edit and reseals it, then seals
// record 1 against the result.
func nestedNullPair(stream string, priv ed25519.PrivateKey, sign, restart bool, edit func(string) string) []string {
	r0 := nestedTypeRecord(stream)
	if restart {
		r0.ChainRestart = true
		r0.AnchorHash = evidence.GenesisHash
	}
	seal(&r0, evidence.GenesisHash)
	if sign {
		if err := evidence.Sign(&r0, priv, ""); err != nil {
			panic(err)
		}
	}
	r0.CorrelationID, r0.JobID, r0.DecisionID = "correlation-1", "job-1", "decision-1"
	r0.Redaction = &evidence.Redaction{Fields: []string{"/n"}, Method: "hmac-sha256"}
	r0.Anchor = &evidence.Anchor{Kind: "other", Ref: "anchor-ref-1"}
	r0.Context = json.RawMessage(`{"note":"set"}`)
	l0, h0 := resealRaw(&r0, edit)
	r1 := base(evidence.ProducerTransferWorker, "worker-7", stream, 1, "test.member.typed", "2026-11-02T16:00:01.000Z", `{"n":1}`)
	seal(&r1, h0)
	return []string{l0, encode(&r1)}
}

// swap returns an edit that replaces from with to, exactly once.
func swap(from, to string) func(string) string {
	return func(l string) string { return replaceOnce(l, from, to) }
}

// nullAt returns an edit that sets the value of the member key to null: a
// member of the typed sub-object obj, or of the top-level object when obj is
// empty. key must occur exactly once in that object as written. Its value is
// a string without escapes, true, an array of strings or an object without
// nested objects, which is all a record of this file carries there.
func nullAt(obj, key string) func(string) string {
	return func(line string) string {
		start, end := 0, len(line)
		if obj != "" {
			start, end = objectSpan(line, obj)
		}
		span := line[start:end]
		k := `"` + key + `":`
		if strings.Count(span, k) != 1 {
			panic(fmt.Sprintf("nullAt: %q occurs %d times in %q", k, strings.Count(span, k), obj))
		}
		i := strings.Index(span, k) + len(k)
		var j int
		switch span[i] {
		case '"':
			j = i + 1 + strings.IndexByte(span[i+1:], '"') + 1
			if strings.ContainsRune(span[i:j], '\\') {
				panic("nullAt: escaped string value")
			}
		case '[':
			j = i + strings.IndexByte(span[i:], ']') + 1
		case '{':
			j = i + strings.IndexByte(span[i:], '}') + 1
		case 't':
			j = i + len("true")
		default:
			panic(fmt.Sprintf("nullAt: unexpected value at %q", span[i:]))
		}
		return line[:start] + span[:i] + "null" + span[j:] + line[end:]
	}
}

func buildNestedNullStreams(priv ed25519.PrivateKey) []StreamCase {
	// level: "4" step 4, the record keeps its position (record 1 valid);
	// "p" step 4 without a position (record 1 unknown, seq_gap); "3" decode
	// level (record 1 unknown, seq_gap). states overrides the states of the
	// pair, extra lists findings beyond schema_invalid on record 0 and the
	// seq_gap of levels "p" and "3", by index within the pair, and note
	// replaces the level in the description.
	type rel = ExpectedFinding
	defects := []struct {
		name          string
		level         string
		profile       bool // the null is the profile member: profile state invalid
		sign, restart bool
		restarts      int
		states        string
		extra         []rel
		note          string
		edit          func(string) string
	}{
		// Every top-level member except payload, in the order of the schema.
		{name: "schema null", level: "4", edit: nullAt("", "schema")},
		{name: "profile null", level: "4", profile: true, edit: swap(`"schema":"trail.evidence/1",`, `"schema":"trail.evidence/1","profile":null,`)},
		{name: "producer null", level: "4", edit: nullAt("", "producer")},
		{name: "stream_id null", level: "p", edit: nullAt("", "stream_id")},
		{name: "seq null", level: "p", edit: nullAt("", "seq")},
		{name: "chain_restart null on a restart record", level: "4", restart: true, edit: nullAt("", "chain_restart")},
		{name: "anchor_hash null on a restart record", level: "4", restart: true, restarts: 1, extra: []rel{{Index: 0, Class: evidence.ClassRestart}},
			note: "step 4, record 0 is still a restart, record 1 valid", edit: nullAt("", "anchor_hash")},
		{name: "prev_hash null", level: "4", extra: []rel{{Index: 0, Class: evidence.ClassChainBreak}},
			note: "step 4, record 0 does not link to genesis (chain_break), record 1 valid", edit: nullAt("", "prev_hash")},
		{name: "event_type null", level: "4", edit: nullAt("", "event_type")},
		{name: "time null", level: "4", edit: nullAt("", "time")},
		{name: "actor null", level: "4", edit: nullAt("", "actor")},
		{name: "policy null", level: "4", edit: nullAt("", "policy")},
		{name: "correlation_id null", level: "4", edit: nullAt("", "correlation_id")},
		{name: "job_id null", level: "4", edit: nullAt("", "job_id")},
		{name: "decision_id null", level: "4", edit: nullAt("", "decision_id")},
		{name: "redaction null", level: "4", edit: nullAt("", "redaction")},
		{name: "content_hash null", level: "4", extra: []rel{{Index: 0, Class: evidence.ClassHashMismatch}},
			note: "step 4, record 0 also hash_mismatch, record 1 valid", edit: nullAt("", "content_hash")},
		{name: "chain_hash null", level: "4", states: "ii", extra: []rel{{Index: 0, Class: evidence.ClassHashMismatch}, {Index: 1, Class: evidence.ClassChainBreak}},
			note: "step 4, record 0 also hash_mismatch, record 1 cannot link to a null chain_hash (chain_break)", edit: nullAt("", "chain_hash")},
		{name: "signature null", level: "4", sign: true, edit: nullAt("", "signature")},
		{name: "anchor null", level: "4", edit: nullAt("", "anchor")},
		{name: "context null", level: "4", edit: nullAt("", "context")},
		// Every member of every typed sub-object, required and optional.
		{name: "producer.kind null", level: "4", edit: nullAt("producer", "kind")},
		{name: "producer.id null", level: "4", edit: nullAt("producer", "id")},
		{name: "producer.version null", level: "4", edit: nullAt("producer", "version")},
		{name: "time.recorded_at null", level: "4", edit: nullAt("time", "recorded_at")},
		{name: "time.occurred_at null", level: "4", edit: nullAt("time", "occurred_at")},
		{name: "time.read_at null", level: "4", edit: nullAt("time", "read_at")},
		{name: "time.source null", level: "4", edit: nullAt("time", "source")},
		{name: "actor.auth null", level: "4", edit: nullAt("actor", "auth")},
		{name: "actor.id null", level: "4", edit: nullAt("actor", "id")},
		{name: "actor.roles null", level: "4", edit: nullAt("actor", "roles")},
		{name: "policy.id null", level: "4", edit: nullAt("policy", "id")},
		{name: "policy.version null", level: "4", edit: nullAt("policy", "version")},
		{name: "policy.hash null", level: "4", edit: nullAt("policy", "hash")},
		{name: "policy.status null", level: "4", edit: nullAt("policy", "status")},
		{name: "policy.kind null", level: "4", edit: nullAt("policy", "kind")},
		{name: "redaction.fields null", level: "4", edit: nullAt("redaction", "fields")},
		{name: "redaction.method null", level: "4", edit: nullAt("redaction", "method")},
		{name: "signature.alg null", level: "4", sign: true, edit: nullAt("signature", "alg")},
		{name: "signature.key_id null", level: "4", sign: true, edit: nullAt("signature", "key_id")},
		{name: "signature.sig null", level: "4", sign: true, edit: nullAt("signature", "sig")},
		{name: "anchor.kind null", level: "4", edit: nullAt("anchor", "kind")},
		{name: "anchor.ref null", level: "4", edit: nullAt("anchor", "ref")},
		// null deeper inside an array of strings.
		{name: "actor.roles with an array holding null", level: "3", edit: swap(`"roles":["auditor"]`, `"roles":[[null]]`)},
		{name: "actor.roles with an object holding null", level: "3", edit: swap(`"roles":["auditor"]`, `"roles":[{"role":null}]`)},
	}
	levels := map[string]string{
		"4": "step 4, record 1 valid",
		"p": "step 4 without a position, record 1 unknown",
		"3": "decode level, record 1 unknown",
	}
	var ls []string
	var fs []ExpectedFinding
	st, ps, desc := "", "", ""
	restarts := 0
	for i, d := range defects {
		ls = append(ls, nestedNullPair(fmt.Sprintf("null-%d", i), priv, d.sign, d.restart, d.edit)...)
		pair := []rel{{Index: 0, Class: evidence.ClassSchemaInvalid}}
		pair = append(pair, d.extra...)
		states := "iv"
		if d.level != "4" {
			pair = append(pair, rel{Index: 1, Class: evidence.ClassSeqGap})
			states = "iu"
		}
		if d.states != "" {
			states = d.states
		}
		for _, f := range pair {
			fs = append(fs, ExpectedFinding{Index: 2*i + f.Index, Class: f.Class})
		}
		st += states
		if d.profile {
			ps += "in"
		} else {
			ps += "nn"
		}
		restarts += d.restarts
		level := levels[d.level]
		if d.note != "" {
			level = d.note
		}
		desc += fmt.Sprintf(" Records %d and %d: %s (%s).", 2*i, 2*i+1, d.name, level)
	}
	var cl []string
	for i, c := range []struct{ from, to string }{
		{`"payload":{"n":0}`, `"payload":null`},
		{`"payload":{"n":0}`, `"payload":{"n":null,"list":[null,{"deep":null}]}`},
		{`"context":{"note":"set"}`, `"context":{"note":null,"list":[null,{"deep":null}]}`},
	} {
		cl = append(cl, nestedNullPair(fmt.Sprintf("null-control-%d", i), priv, false, false, swap(c.from, c.to))...)
	}
	return []StreamCase{
		{File: "nested-null.jsonl",
			Description: "null as the value of a member, each in a stream of two records: record 0 carries the null and is sealed over its own bytes, record 1 links to it. Every top-level member except payload and every member of every typed sub-object is set to null once. No member of the record other than payload, and no member of a typed sub-object, may be null, whether it is required or optional; an optional member that is null is not absent (SPEC.md section 3.2). A null member is found at step 4: record 0 keeps its position and record 1 is valid, except for a null stream_id or seq, which leaves record 0 without a position, so record 1 is unknown (seq_gap). A null profile also makes the profile state invalid. A null inside an array of strings, at any depth, is a wrong type found at decode level (step 3): record 0 takes no part in the chain and record 1 is unknown." + desc,
			OK:          false, Records: len(ls), Restarts: restarts, Findings: fs, States: states(st), ProfileStates: profileStates(ps), Lines: ls},
		{File: "nested-null-controls.jsonl",
			Description: "Positive control for nested-null.jsonl, each a stream of two records: payload null (records 0 and 1), null at several depths inside payload (2 and 3) and inside context (4 and 5). payload may be null, and inside payload and context null is free. Record 1 of every pair leaves every optional member absent. Every record is valid.",
			OK:          true, Records: len(cl), Findings: []ExpectedFinding{}, States: states("vvvvvv"), ProfileStates: none(len(cl)), Lines: cl},
	}
}
