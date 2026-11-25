package vectors

import (
	"crypto/ed25519"
	"fmt"

	"github.com/RainerGewalt/trail-evidence/go/evidence"
)

// The fixtures in this file and in patternend.go pin string forms on which
// the verifiers once disagreed. Every record is the only one of its stream
// (seq "0", genesis prev_hash), so that one record's verdict does not depend
// on another's, and record 0 of each file is a valid control.

// solo returns record i of such a fixture: the first record of stream
// "s<i>", sealed. mut, when not nil, changes the record before sealing.
func solo(i int, mut func(*evidence.Record)) *evidence.Record {
	r := base(evidence.ProducerOther, "p", fmt.Sprintf("s%d", i), 0, "test.string.form", fmt.Sprintf("2026-11-02T15:00:%02d.000Z", i), fmt.Sprintf(`{"n":%d}`, i))
	if mut != nil {
		mut(&r)
	}
	seal(&r, evidence.GenesisHash)
	return &r
}

// buildSigEncodingStreams: signature.sig is 86 base64url characters and
// nothing else (SPEC.md section 5). A base64 decoder that skips line breaks
// reads the 64 signature bytes from a sig with a line break in it.
func buildSigEncodingStreams(priv ed25519.PrivateKey) []StreamCase {
	var sl []string
	for i, insert := range []string{"", `\n`, `\r`, `\r\n`} {
		r := solo(i, nil)
		if err := evidence.Sign(r, priv, ""); err != nil {
			panic(err)
		}
		line := encode(r)
		if insert != "" {
			sig := r.Signature.Sig
			line = replaceOnce(line, sig, sig[:10]+insert+sig[10:])
		}
		sl = append(sl, line)
	}
	desc := "signature.sig is exactly 86 base64url characters (SPEC.md section 5). All four records are signed with the TEST KEY, each in its own stream. Record 0 is valid. After the tenth character of its sig, record 1 has a line feed (written \\n), record 2 a carriage return (\\r) and record 3 both; a base64 decoder that skips line breaks still reads the 64 signature bytes."
	return []StreamCase{
		{File: "signature-encoding.jsonl", PublicKey: "../keys/test-ed25519.pub", RequireSignatures: true,
			Description: desc + " With the key: records 1 to 3 are schema_invalid and signature_invalid.",
			OK:          false, Records: 4, Findings: []ExpectedFinding{
				{Index: 1, Class: evidence.ClassSchemaInvalid}, {Index: 1, Class: evidence.ClassSignatureInvalid},
				{Index: 2, Class: evidence.ClassSchemaInvalid}, {Index: 2, Class: evidence.ClassSignatureInvalid},
				{Index: 3, Class: evidence.ClassSchemaInvalid}, {Index: 3, Class: evidence.ClassSignatureInvalid}},
			States: states("viii"), ProfileStates: none(4), Lines: sl},
		{File: "signature-encoding.jsonl",
			Description: "The same journal without a key: signatures are not checked, records 1 to 3 are schema_invalid.",
			OK:          false, Records: 4, Findings: []ExpectedFinding{{Index: 1, Class: evidence.ClassSchemaInvalid}, {Index: 2, Class: evidence.ClassSchemaInvalid}, {Index: 3, Class: evidence.ClassSchemaInvalid}},
			States: states("viii"), ProfileStates: none(4), Lines: sl},
	}
}
