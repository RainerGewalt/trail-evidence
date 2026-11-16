package vectors

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"

	"github.com/RainerGewalt/trail-evidence/go/evidence"
)

// The fixtures in this file pin null as the value of a member (SPEC.md
// section 3.2). No member of the record or of a typed sub-object may be
// null, required or optional: an optional member that is null is not
// absent. Only payload may be null, and inside payload and context null is
// free. A null member is found at step 4 of SPEC.md section 6.3 and the
// record keeps its position, unless the null is its seq; a null inside an
// array of strings, at any depth, is a wrong type found at decode level
// (step 3). Each case is a stream of two records as in nestedtypes.go:
// record 0 carries the null and is sealed over its own bytes, record 1 links
// to it, so the level shows in the state of record 1.

// nestedNullPair seals record 0 of stream with every typed member set,
// attaches the unhashed members (a signature when sign is set, redaction,
// anchor and context), applies the edit (from -> to, exactly once) and
// reseals it, then seals record 1 against the result.
func nestedNullPair(stream string, priv ed25519.PrivateKey, sign bool, from, to string) []string {
	r0 := nestedTypeRecord(stream)
	seal(&r0, evidence.GenesisHash)
	if sign {
		if err := evidence.Sign(&r0, priv, ""); err != nil {
			panic(err)
		}
	}
	r0.Redaction = &evidence.Redaction{Fields: []string{"/n"}, Method: "hmac-sha256"}
	r0.Anchor = &evidence.Anchor{Kind: "other", Ref: "anchor-ref-1"}
	r0.Context = json.RawMessage(`{"note":"set"}`)
	l0, h0 := resealRaw(&r0, func(l string) string { return replaceOnce(l, from, to) })
	r1 := base(evidence.ProducerTransferWorker, "worker-7", stream, 1, "test.member.typed", "2026-11-02T16:00:01.000Z", `{"n":1}`)
	seal(&r1, h0)
	return []string{l0, encode(&r1)}
}

func buildNestedNullStreams(priv ed25519.PrivateKey) []StreamCase {
	// level: "4" step 4, the record keeps its position (record 1 valid);
	// "p" step 4 without a position (record 1 unknown); "3" decode level
	// (record 1 unknown).
	defects := []struct {
		name     string
		level    string
		profile  bool // the null is the profile member: profile state invalid
		sign     bool
		from, to string
	}{
		{"producer null", "4", false, false, `"producer":{"kind":"transfer-worker","id":"worker-7","version":"0.1.0"}`, `"producer":null`},
		{"seq null", "p", false, false, `"seq":"0"`, `"seq":null`},
		{"profile null", "4", true, false, `"schema":"trail.evidence/1",`, `"schema":"trail.evidence/1","profile":null,`},
		{"context null", "4", false, false, `"context":{"note":"set"}`, `"context":null`},
		{"producer.kind null", "4", false, false, `"kind":"transfer-worker"`, `"kind":null`},
		{"time.recorded_at null", "4", false, false, `"recorded_at":"2026-11-02T16:00:00.000Z"`, `"recorded_at":null`},
		{"actor.auth null", "4", false, false, `"auth":"self-declared"`, `"auth":null`},
		{"policy.id null", "4", false, false, `"id":"transfer-policy"`, `"id":null`},
		{"signature.alg null", "4", false, true, `"alg":"ed25519"`, `"alg":null`},
		{"redaction.method null", "4", false, false, `"method":"hmac-sha256"`, `"method":null`},
		{"anchor.ref null", "4", false, false, `"ref":"anchor-ref-1"`, `"ref":null`},
		{"time.occurred_at null", "4", false, false, `"occurred_at":"2026-11-02T15:59:59.000Z"`, `"occurred_at":null`},
		{"time.read_at null", "4", false, false, `"read_at":"2026-11-02T15:59:59.500Z"`, `"read_at":null`},
		{"actor.id null", "4", false, false, `"id":"svc-transfer"`, `"id":null`},
		{"actor.roles null", "4", false, false, `"roles":["auditor"]`, `"roles":null`},
		{"policy.status null", "4", false, false, `"status":"active"`, `"status":null`},
		{"policy.kind null", "4", false, false, `"kind":"recipe"`, `"kind":null`},
		{"actor.roles with an array holding null", "3", false, false, `"roles":["auditor"]`, `"roles":[[null]]`},
		{"actor.roles with an object holding null", "3", false, false, `"roles":["auditor"]`, `"roles":[{"role":null}]`},
	}
	levels := map[string]string{
		"4": "step 4, record 1 valid",
		"p": "step 4 without a position, record 1 unknown",
		"3": "decode level, record 1 unknown",
	}
	var ls []string
	var fs []ExpectedFinding
	st, ps, desc := "", "", ""
	for i, d := range defects {
		ls = append(ls, nestedNullPair(fmt.Sprintf("null-%d", i), priv, d.sign, d.from, d.to)...)
		fs = append(fs, ExpectedFinding{Index: 2 * i, Class: evidence.ClassSchemaInvalid})
		if d.level == "4" {
			st += "iv"
		} else {
			fs = append(fs, ExpectedFinding{Index: 2*i + 1, Class: evidence.ClassSeqGap})
			st += "iu"
		}
		if d.profile {
			ps += "in"
		} else {
			ps += "nn"
		}
		desc += fmt.Sprintf(" Records %d and %d: %s (%s).", 2*i, 2*i+1, d.name, levels[d.level])
	}
	var cl []string
	for i, c := range []struct{ from, to string }{
		{`"payload":{"n":0}`, `"payload":null`},
		{`"payload":{"n":0}`, `"payload":{"n":null,"list":[null,{"deep":null}]}`},
		{`"context":{"note":"set"}`, `"context":{"note":null,"list":[null,{"deep":null}]}`},
	} {
		cl = append(cl, nestedNullPair(fmt.Sprintf("null-control-%d", i), priv, false, c.from, c.to)...)
	}
	return []StreamCase{
		{File: "nested-null.jsonl",
			Description: "null as the value of a member, each in a stream of two records: record 0 carries the null and is sealed over its own bytes, record 1 links to it. No member of the record or of a typed sub-object may be null, whether it is required or optional; an optional member that is null is not absent (SPEC.md section 3.2). A null member is found at step 4: record 0 keeps its position and record 1 is valid, except for a null seq, which leaves record 0 without a position, so record 1 is unknown (seq_gap). A null profile also makes the profile state invalid. A null inside an array of strings, at any depth, is a wrong type found at decode level (step 3): record 0 takes no part in the chain and record 1 is unknown." + desc,
			OK:          false, Records: len(ls), Findings: fs, States: states(st), ProfileStates: profileStates(ps), Lines: ls},
		{File: "nested-null-controls.jsonl",
			Description: "Positive control for nested-null.jsonl, each a stream of two records: payload null (records 0 and 1), null at several depths inside payload (2 and 3) and inside context (4 and 5). payload may be null, and inside payload and context null is free. Record 1 of every pair leaves every optional member absent. Every record is valid.",
			OK:          true, Records: len(cl), Findings: []ExpectedFinding{}, States: states("vvvvvv"), ProfileStates: none(len(cl)), Lines: cl},
	}
}
