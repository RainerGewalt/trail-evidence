package vectors

import (
	"fmt"

	"github.com/RainerGewalt/trail-evidence/go/evidence"
)

// The fixtures in this file pin the types of the members inside the typed
// sub-objects, where a typed decoder that maps JSON null to an empty value
// would otherwise accept what SPEC.md section 3.3 forbids. Two levels are
// distinguished (SPEC.md section 6.3): a wrong JSON type is found at decode
// level (step 3) and the record takes no part in the chain; a value of the
// right type that breaks a rule is found at step 4 and the record keeps its
// position. Each case is a stream of two records: record 0 carries the
// defect and is sealed over its own bytes, record 1 links to it. After a
// decode-level defect record 1 has no predecessor in the chain (seq_gap,
// unknown); after a step-4 defect it is valid.

func nestedTypeRecord(stream string) evidence.Record {
	r := base(evidence.ProducerTransferWorker, "worker-7", stream, 0, "test.member.typed", "2026-11-02T16:00:00.000Z", `{"n":0}`)
	r.Time = evidence.Time{RecordedAt: "2026-11-02T16:00:00.000Z", OccurredAt: "2026-11-02T15:59:59.000Z", ReadAt: "2026-11-02T15:59:59.500Z", Source: evidence.TimeSourceNTP}
	r.Actor = evidence.Actor{Auth: evidence.AuthSelfDeclared, ID: "svc-transfer", Roles: []string{"auditor"}}
	r.Policy = evidence.Policy{ID: "transfer-policy", Version: "3", Hash: evidence.HashBytes([]byte("transfer-policy v3")), Status: evidence.PolicyActive, Kind: "recipe"}
	return r
}

// nestedTypePair seals record 0 of stream, applies the edit (from -> to,
// exactly once) and reseals it, then seals record 1 against the result.
// Redaction is unhashed and attached after sealing.
func nestedTypePair(stream string, redaction bool, from, to string) []string {
	r0 := nestedTypeRecord(stream)
	seal(&r0, evidence.GenesisHash)
	if redaction {
		r0.Redaction = &evidence.Redaction{Fields: []string{"/n"}, Method: "hmac-sha256"}
	}
	l0, h0 := encode(&r0), r0.ChainHash
	if from != "" {
		l0, h0 = resealRaw(&r0, func(l string) string { return replaceOnce(l, from, to) })
	}
	r1 := base(evidence.ProducerTransferWorker, "worker-7", stream, 1, "test.member.typed", "2026-11-02T16:00:01.000Z", `{"n":1}`)
	seal(&r1, h0)
	return []string{l0, encode(&r1)}
}

func buildNestedTypeStreams() []StreamCase {
	defects := []struct {
		name      string
		decode    bool
		redaction bool
		from, to  string
	}{
		{"actor.roles with a null element", true, false, `"roles":["auditor"]`, `"roles":[null]`},
		{"actor.roles with a string and a null element", true, false, `"roles":["auditor"]`, `"roles":["auditor",null]`},
		{"redaction.fields with a null element", true, true, `"fields":["/n"]`, `"fields":[null]`},
		{"redaction.fields null", false, true, `"fields":["/n"]`, `"fields":null`},
		{"redaction without fields", false, true, `"fields":["/n"],`, ``},
		{"time.occurred_at empty", false, false, `"occurred_at":"2026-11-02T15:59:59.000Z"`, `"occurred_at":""`},
		{"time.read_at empty", false, false, `"read_at":"2026-11-02T15:59:59.500Z"`, `"read_at":""`},
		{"policy.status empty", false, false, `"status":"active"`, `"status":""`},
	}
	var ls []string
	var fs []ExpectedFinding
	st := ""
	desc := ""
	for i, d := range defects {
		ls = append(ls, nestedTypePair(fmt.Sprintf("typed-%d", i), d.redaction, d.from, d.to)...)
		fs = append(fs, ExpectedFinding{Index: 2 * i, Class: evidence.ClassSchemaInvalid})
		level := "step 4, record 1 valid"
		if d.decode {
			fs = append(fs, ExpectedFinding{Index: 2*i + 1, Class: evidence.ClassSeqGap})
			st += "iu"
			level = "decode level, record 1 unknown"
		} else {
			st += "iv"
		}
		desc += fmt.Sprintf(" Records %d and %d: %s (%s).", 2*i, 2*i+1, d.name, level)
	}
	var cl []string
	for i, c := range []struct {
		redaction bool
		from, to  string
	}{
		{false, "", ""},
		{false, `"roles":["auditor"]`, `"roles":[]`},
		{true, `"fields":["/n"]`, `"fields":[]`},
	} {
		cl = append(cl, nestedTypePair(fmt.Sprintf("typed-control-%d", i), c.redaction, c.from, c.to)...)
	}
	return []StreamCase{
		{File: "nested-types.jsonl",
			Description: "Members of typed sub-objects with a wrong type or an empty value, each in a stream of two records: record 0 carries the defect and is sealed over its own bytes, record 1 links to it. An array of strings must hold strings only, so a null element is a wrong type and found at decode level (SPEC.md section 6.3, step 3): record 0 takes no part in the chain and record 1 is unknown (seq_gap). redaction.fields is required, and time.occurred_at, time.read_at and policy.status, when present, must match their rule; an empty string does not. These are found at step 4: record 0 keeps its position and record 1 is valid." + desc,
			OK:          false, Records: len(ls), Findings: fs, States: states(st), ProfileStates: none(len(ls)), Lines: ls},
		{File: "nested-types-controls.jsonl",
			Description: "Positive control for nested-types.jsonl, each a stream of two records: every typed member set (records 0 and 1), an empty actor.roles (2 and 3) and an empty redaction.fields (4 and 5). Every record is valid.",
			OK:          true, Records: len(cl), Findings: []ExpectedFinding{}, States: states("vvvvvv"), ProfileStates: none(len(cl)), Lines: cl},
	}
}
