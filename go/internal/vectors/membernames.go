package vectors

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/RainerGewalt/trail-evidence/go/evidence"
)

// The fixtures in this file pin that member names are compared exactly
// (SPEC.md section 6.3, step 3): code point for code point after their
// escapes are decoded, without case folding or any other Unicode mapping. A
// name in the top-level object or in a typed sub-object (producer, time,
// actor, policy, signature, redaction, anchor) that is not one of the names
// SPEC.md section 3 defines is an unknown member, even when it differs from
// a defined name only in case ("Kind") or by a folding equivalent such as
// U+212A KELVIN SIGN for "k" or U+017F LATIN SMALL LETTER LONG S for "s".
// Such a record is schema_invalid at decode level and takes no part in the
// chain. A decoder that matches names case-insensitively reads one of the two
// members and drops the other, so two programs would see two different
// records.
//
// Every record in the negative fixtures is sealed over its own bytes,
// including the extra member, so that the member name is the only thing
// wrong with it. The positive fixture carries every defined member of each
// sub-object and names that differ only in case inside payload and context,
// which are free-form.

// kelvin is U+212A KELVIN SIGN, which folds to "k"; longS is U+017F LATIN
// SMALL LETTER LONG S, which folds to "s". backslash starts a JSON escape.
var (
	kelvin    = string(rune(0x212A))
	longS     = string(rune(0x017F))
	backslash = string(rune(0x5C))
)

// typedObjects lists the typed sub-objects in the order of SPEC.md section 3.
var typedObjects = []string{"producer", "time", "actor", "policy", "signature", "redaction", "anchor"}

// memberControl returns a record in its own stream that carries every
// defined member of the typed sub-object name. Records for signature are
// signed with priv.
func memberControl(name, stream string, priv ed25519.PrivateKey) *evidence.Record {
	r := base(evidence.ProducerTransferWorker, "worker-7", stream, 0, "test.member.named", "2026-11-02T15:00:00.000Z", `{"n":0}`)
	switch name {
	case "producer":
		// base already carries kind, id and version.
	case "time":
		r.Time = evidence.Time{RecordedAt: "2026-11-02T15:00:00.000Z", OccurredAt: "2026-11-02T14:59:59.000Z", ReadAt: "2026-11-02T14:59:59.500Z", Source: evidence.TimeSourceNTP}
	case "actor":
		r.Actor = evidence.Actor{Auth: evidence.AuthSelfDeclared, ID: "svc-transfer", Roles: []string{"auditor", "operator"}}
	case "policy":
		r.Policy = evidence.Policy{ID: "transfer-policy", Version: "3", Hash: evidence.HashBytes([]byte("transfer-policy v3")), Status: evidence.PolicyActive, Kind: "recipe"}
	case "signature", "redaction", "anchor":
		// unhashed members, attached after sealing
	default:
		panic("memberControl: unknown sub-object " + name)
	}
	seal(&r, evidence.GenesisHash)
	switch name {
	case "signature":
		if err := evidence.Sign(&r, priv, ""); err != nil {
			panic(err)
		}
	case "redaction":
		r.Redaction = &evidence.Redaction{Fields: []string{"/n"}, Method: "hmac-sha256"}
	case "anchor":
		r.Anchor = &evidence.Anchor{Kind: "tsa", Ref: "tsa-2026-11-02-0001"}
	}
	return &r
}

// objectSpan returns the start and end of the typed sub-object name in line:
// line[start:end] is the object from its opening to its closing brace. Typed
// sub-objects hold no objects, so the first closing brace ends it.
func objectSpan(line, name string) (int, int) {
	key := `"` + name + `":{`
	if strings.Count(line, key) != 1 {
		panic(fmt.Sprintf("objectSpan: %q occurs %d times", key, strings.Count(line, key)))
	}
	start := strings.Index(line, key) + len(key) - 1
	end := start + strings.IndexByte(line[start:], '}') + 1
	return start, end
}

// addMember inserts member ("name":value) into the sub-object obj of line,
// as its first member when first is set, else as its last.
func addMember(line, obj, member string, first bool) string {
	start, end := objectSpan(line, obj)
	if first {
		return line[:start+1] + member + "," + line[start+1:]
	}
	return line[:end-1] + "," + member + line[end-1:]
}

// renameMember renames the member from of the sub-object obj to to.
func renameMember(line, obj, from, to string) string {
	start, end := objectSpan(line, obj)
	return line[:start] + replaceOnce(line[start:end], `"`+from+`":`, `"`+to+`":`) + line[end:]
}

// variantLine builds the control record of obj in stream, applies edit to
// its encoded line and seals it over the edited bytes.
func variantLine(obj, stream string, priv ed25519.PrivateKey, edit func(string) string) string {
	r := memberControl(obj, stream, priv)
	line, _ := resealRaw(r, edit)
	return line
}

// memberVariant is one name that a case-insensitive decoder would match to a
// defined member of a typed sub-object.
type memberVariant struct {
	obj     string // typed sub-object
	member  string // the defined member name
	variant string // the name as written in the line (JSON string contents)
	value   string // raw JSON value of the variant member
}

// isolated returns a case in which every line is a record in its own
// stream that is schema_invalid on its own.
func isolated(file, desc string, ls []string) StreamCase {
	fs := make([]ExpectedFinding, len(ls))
	for i := range ls {
		fs[i] = ExpectedFinding{Index: i, Class: evidence.ClassSchemaInvalid}
	}
	return StreamCase{File: file, Description: desc, OK: false, Records: len(ls), Findings: fs,
		States: states(strings.Repeat("i", len(ls))), ProfileStates: none(len(ls)), Lines: ls}
}

func buildMemberNameStreams(priv ed25519.PrivateKey) []StreamCase {
	var cases []StreamCase
	// A signature over the same chain_hash by another key: well formed and
	// wrong. It goes where a reader that keeps the other name would look.
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, 32))

	// Positive control: every defined member of every typed sub-object, and
	// names that differ only in case or by folding inside payload and
	// context, which are free-form.
	var ctl []string
	for _, obj := range typedObjects {
		ctl = append(ctl, encode(memberControl(obj, "control-"+obj, priv)))
	}
	pc := base(evidence.ProducerTransferWorker, "worker-7", "control-payload", 0, "test.member.named", "2026-11-02T15:00:00.000Z",
		`{"kind":"a","Kind":"b","KIND":"c","`+kelvin+`ind":"d","source":1,"`+longS+`ource":2,"auth":"none","AUTH":"x"}`)
	seal(&pc, evidence.GenesisHash)
	cc := base(evidence.ProducerTransferWorker, "worker-7", "control-context", 0, "test.member.named", "2026-11-02T15:00:00.000Z", `{"n":0}`)
	seal(&cc, evidence.GenesisHash)
	cc.Context = json.RawMessage(`{"auth":"none","AUTH":"broker-authenticated","sig":"a","Sig":"b","` + longS + `ig":"c"}`)
	ctl = append(ctl, encode(&pc), encode(&cc))
	cases = append(cases, StreamCase{File: "member-name-controls.jsonl",
		Description: "Positive control for the member-name fixtures. Records 0 to 6 each carry every defined member of one typed sub-object (producer, time, actor, policy, signature, redaction, anchor), each in its own stream. Record 7 has payload members that differ only in case or by Unicode folding (kind, Kind, KIND, U+212A KELVIN SIGN + \"ind\", source, U+017F LONG S + \"ource\", auth, AUTH), record 8 the same in context. Payload and context are free-form: these are distinct names. Every record is valid.",
		OK:          true, Records: len(ctl), Findings: []ExpectedFinding{}, States: states(strings.Repeat("v", len(ctl))), ProfileStates: none(len(ctl)), Lines: ctl})

	// Case variants in every typed sub-object: after the defined member,
	// before it, and instead of it.
	caseVariants := []memberVariant{
		{"producer", "kind", "Kind", `"broker"`},
		{"time", "source", "Source", `"tsa"`},
		{"actor", "auth", "AUTH", `"broker-authenticated"`},
		{"policy", "id", "ID", `"prod-policy"`},
		{"signature", "sig", "Sig", ""}, // value: a forged signature
		{"redaction", "method", "Method", `"none"`},
		{"anchor", "ref", "Ref", `"forged-ref"`},
	}
	var cl []string
	for _, v := range caseVariants {
		for _, form := range []string{"after", "before", "alone"} {
			stream := "case-" + v.obj + "-" + form
			cl = append(cl, variantLine(v.obj, stream, priv, func(line string) string {
				val := v.value
				if v.obj == "signature" {
					val = `"` + forgedFor(line, other) + `"`
				}
				m := `"` + v.variant + `":` + val
				switch form {
				case "after":
					return addMember(line, v.obj, m, false)
				case "before":
					return addMember(line, v.obj, m, true)
				default:
					return renameMember(line, v.obj, v.member, v.variant)
				}
			}))
		}
	}
	cases = append(cases, isolated("member-name-case.jsonl",
		"Member names that differ from a defined name only in case, in every typed sub-object: producer.Kind, time.Source, actor.AUTH, policy.ID, signature.Sig, redaction.Method, anchor.Ref. Three records per sub-object, each in its own stream and sealed over its own bytes: the variant after the defined member (records 0, 3, ...), before it (1, 4, ...) and instead of it (2, 5, ...). Member names are compared exactly (SPEC.md section 6.3, step 3): every record is schema_invalid and has no position.",
		cl))

	// Unicode folding equivalents: U+212A KELVIN SIGN folds to "k", U+017F
	// LATIN SMALL LETTER LONG S to "s". The variant follows the defined
	// member written as UTF-8 and precedes it written as a \u escape.
	foldVariants := []memberVariant{
		{"producer", "kind", kelvin + "ind", `"broker"`},
		{"time", "source", longS + "ource", `"tsa"`},
		{"actor", "roles", "role" + longS, `["admin"]`},
		{"policy", "status", longS + "tatus", `"retired"`},
		{"policy", "kind", kelvin + "ind", `"forged"`},
		{"signature", "key_id", kelvin + "ey_id", `"ed25519:0000000000000000"`},
		{"signature", "sig", longS + "ig", ""},
		{"redaction", "fields", "field" + longS, `["/n"]`},
		{"anchor", "kind", kelvin + "ind", `"worm"`},
	}
	escaped := strings.NewReplacer(kelvin, backslash+"u212a", longS, backslash+"u017f")
	var fl []string
	for i, v := range foldVariants {
		for _, first := range []bool{false, true} {
			stream := fmt.Sprintf("fold-%d-%s-%s", i, v.obj, map[bool]string{false: "after", true: "before"}[first])
			fl = append(fl, variantLine(v.obj, stream, priv, func(line string) string {
				val := v.value
				if v.member == "sig" {
					val = `"` + forgedFor(line, other) + `"`
				}
				name := v.variant
				if first {
					name = escaped.Replace(name)
				}
				return addMember(line, v.obj, `"`+name+`":`+val, first)
			}))
		}
	}
	cases = append(cases, isolated("member-name-fold.jsonl",
		"Member names that are folding equivalents of a defined name: U+212A KELVIN SIGN for \"k\" (producer.kind, policy.kind, signature.key_id, anchor.kind) and U+017F LATIN SMALL LETTER LONG S for \"s\" (time.source, actor.roles, policy.status, signature.sig, redaction.fields). Two records per name, each in its own stream and sealed over its own bytes: the variant written as UTF-8 after the defined member, and written as a \\u escape before it. Names are compared exactly after their escapes are decoded, without Unicode folding: every record is schema_invalid and has no position.",
		fl))

	// A record with an unknown member is skipped (SPEC.md section 6.3,
	// step 3): the chain goes on without it. Stream s: record 1 has
	// actor.AUTH next to actor.auth; stream t: record 1 has a second member
	// Payload next to payload; stream u: record 1 has U+017F + "eq" next to
	// seq. Each record 1 is sealed over its own bytes and record 2 links to
	// it, so a verifier that keeps record 1 in the chain sees an intact chain.
	ev := "test.member.named"
	var sk []string
	for _, sv := range []struct {
		stream string
		edit   func(string) string
	}{
		{"s", func(l string) string { return addMember(l, "actor", `"AUTH":"broker-authenticated"`, false) }},
		{"t", func(l string) string {
			return replaceOnce(l, `"payload":{"n":1}`, `"payload":{"n":1},"Payload":{"n":100}`)
		}},
		{"u", func(l string) string { return replaceOnce(l, `"seq":"1"`, `"seq":"1","`+longS+`eq":"7"`) }},
	} {
		r0 := base(evidence.ProducerOther, "p", sv.stream, 0, ev, "2026-11-02T15:10:00.000Z", `{"n":0}`)
		seal(&r0, evidence.GenesisHash)
		r1 := base(evidence.ProducerOther, "p", sv.stream, 1, ev, "2026-11-02T15:10:01.000Z", `{"n":1}`)
		seal(&r1, r0.ChainHash)
		l1, h1 := resealRaw(&r1, sv.edit)
		r2 := base(evidence.ProducerOther, "p", sv.stream, 2, ev, "2026-11-02T15:10:02.000Z", `{"n":2}`)
		seal(&r2, h1)
		r3 := base(evidence.ProducerOther, "p", sv.stream, 3, ev, "2026-11-02T15:10:03.000Z", `{"n":3}`)
		seal(&r3, r2.ChainHash)
		sk = append(sk, encode(&r0), l1, encode(&r2), encode(&r3))
	}
	var skf []ExpectedFinding
	for _, at := range []int{0, 4, 8} {
		skf = append(skf, ExpectedFinding{Index: at + 1, Class: evidence.ClassSchemaInvalid},
			ExpectedFinding{Index: at + 2, Class: evidence.ClassSeqGap}, ExpectedFinding{Index: at + 3, Class: evidence.ClassAfterUnknown})
	}
	cases = append(cases, StreamCase{File: "member-name-skip.jsonl",
		Description: "Three streams of four records. Record 1 of each carries a member name that differs from a defined one only in case or by folding: actor.AUTH next to actor.auth (stream s), Payload next to payload at the top level (stream t), U+017F LONG S + \"eq\" next to seq at the top level (stream u). Each is sealed over its own bytes and record 2 links to it. An unknown member makes a record schema_invalid at decode level, and such a record takes no part in the chain (SPEC.md section 6.3, step 3): record 1 is invalid, record 2 links to a record the chain does not have (seq_gap, unknown), record 3 is valid relative to it (after_unknown).",
		OK:          false, Records: len(sk), Findings: skf, States: states("viuvviuvviuv"), ProfileStates: none(len(sk)), Lines: sk})

	// signature.sig and a variant of it, verified with the test key. The
	// defined name carries a signature by another key, the variant the valid
	// one, or the other way round, or the variant stands alone.
	sigLines := []string{encode(memberControl("signature", "sig-control", priv))}
	for _, sv := range []struct {
		stream string
		edit   func(line, valid, forged string) string
	}{
		{"sig-variant-after", func(l, valid, f string) string {
			return replaceOnce(l, `"sig":"`+valid+`"`, `"sig":"`+f+`","Sig":"`+valid+`"`)
		}},
		{"sig-variant-before", func(l, valid, f string) string {
			return replaceOnce(l, `"sig":"`+valid+`"`, `"Sig":"`+valid+`","sig":"`+f+`"`)
		}},
		{"sig-fold-after", func(l, valid, f string) string {
			return replaceOnce(l, `"sig":"`+valid+`"`, `"sig":"`+f+`","`+longS+`ig":"`+valid+`"`)
		}},
		{"sig-variant-alone", func(l, valid, f string) string {
			return replaceOnce(l, `"sig":"`+valid+`"`, `"Sig":"`+valid+`"`)
		}},
	} {
		r := memberControl("signature", sv.stream, priv)
		f := forgedFor(encode(r), other)
		sigLines = append(sigLines, sv.edit(encode(r), r.Signature.Sig, f))
	}
	sigFindings := []ExpectedFinding{}
	for i := 1; i < len(sigLines); i++ {
		sigFindings = append(sigFindings, ExpectedFinding{Index: i, Class: evidence.ClassSchemaInvalid})
	}
	sigStates := states("v" + strings.Repeat("i", len(sigLines)-1))
	cases = append(cases, StreamCase{File: "member-name-signature.jsonl", PublicKey: "../keys/test-ed25519.pub", RequireSignatures: true,
		Description: "Signed records, each in its own stream, verified with the test public key and --require-signatures. Record 0 is correctly signed and valid. Record 1 carries a signature by another key under sig and the valid one under Sig, record 2 the valid one under Sig before the other key's under sig, record 3 the other key's under sig and the valid one under U+017F LONG S + \"ig\", record 4 the valid one under Sig only. A verifier that matches names case-insensitively verifies whichever it keeps. Names are compared exactly: records 1 to 4 are schema_invalid at decode level, take no part in the chain and are not counted as signed or unsigned.",
		OK:          false, Records: len(sigLines), Findings: sigFindings, States: sigStates, ProfileStates: none(len(sigLines)), Lines: sigLines})
	cases = append(cases, StreamCase{File: "member-name-signature.jsonl",
		Description: "The same journal without a key: records 1 to 4 are schema_invalid on their own, whatever their signatures say.",
		OK:          false, Records: len(sigLines), Findings: sigFindings, States: sigStates, ProfileStates: none(len(sigLines)), Lines: sigLines})
	return cases
}

// forgedFor returns a signature by key over the chain_hash of the encoded
// record line.
func forgedFor(line string, key ed25519.PrivateKey) string {
	var obj struct {
		ChainHash string `json:"chain_hash"`
	}
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		panic(err)
	}
	r := evidence.Record{ChainHash: obj.ChainHash}
	if err := evidence.Sign(&r, key, ""); err != nil {
		panic(err)
	}
	return r.Signature.Sig
}
