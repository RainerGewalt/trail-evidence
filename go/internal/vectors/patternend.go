package vectors

import (
	"github.com/RainerGewalt/trail-evidence/go/evidence"
)

// soloRaw is solo with an edit of the encoded record (from -> to, exactly
// once) that is sealed like a producer writing that form would have sealed
// it.
func soloRaw(i int, mut func(*evidence.Record), from, to string) string {
	line, _ := resealRaw(solo(i, mut), func(s string) string { return replaceOnce(s, from, to) })
	return line
}

// buildPatternEndStreams: a pattern covers the whole string, so a line feed
// at the end of a value (written \n in the record) is part of the value. A
// pattern matcher whose end anchor also matches before a final line feed
// lets such values pass.
func buildPatternEndStreams() []StreamCase {
	zero := `"hash":"sha256:0000000000000000000000000000000000000000000000000000000000000000`
	withProfile := func(r *evidence.Record) { r.Profile = "test.unknown/1" }
	ls := []string{
		encode(solo(0, nil)),
		soloRaw(1, nil, `"seq":"0"`, `"seq":"0\n"`),
		soloRaw(2, nil, `"event_type":"test.string.form"`, `"event_type":"test.string.form\n"`),
		soloRaw(3, nil, `.000Z","source"`, `.000Z\n","source"`),
		soloRaw(4, nil, `"source":"system"`, `"occurred_at":"2026-11-02T14:59:59Z\n","source":"system"`),
		soloRaw(5, nil, zero+`"`, zero+`\n"`),
		soloRaw(6, withProfile, `"profile":"test.unknown/1"`, `"profile":"test.unknown/1\n"`),
		soloRaw(7, nil, `"schema":"trail.evidence/1"`, `"schema":"other.format/2\n"`),
	}
	fs := make([]ExpectedFinding, 0, 7)
	for i := 1; i <= 7; i++ {
		fs = append(fs, ExpectedFinding{Index: i, Class: evidence.ClassSchemaInvalid})
	}
	return []StreamCase{{File: "pattern-trailing-newline.jsonl",
		Description: "The patterns of seq, event_type, timestamps, hashes, profile and schema cover the whole string. Each record is the only one of its stream. Record 0 is valid. Each other record is sealed over its own bytes with a line feed (written \\n) at the end of one value: record 1 seq, record 2 event_type, record 3 time.recorded_at, record 4 time.occurred_at, record 5 policy.hash, record 6 profile, record 7 schema (\"other.format/2\\n\", which is therefore not the name of another format). Each is schema_invalid; record 1 has no usable seq and so no position, and the profile state of record 6 is invalid, because its profile is malformed. A pattern matcher whose end anchor also matches before a final line feed lets these values pass.",
		OK:          false, Records: 8, Findings: fs, States: states("viiiiiii"), ProfileStates: profileStates("nnnnnnin"), Lines: ls}}
}
