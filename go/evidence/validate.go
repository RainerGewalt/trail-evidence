package evidence

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	// seqPattern is the canonical decimal form of seq: no sign, no leading
	// zeros, no fraction or exponent. The value must also fit uint64.
	seqPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	// profilePattern is <name>/<major>: a dotted lowercase name with at
	// least two segments and a major version >= 1 without leading zeros.
	profilePattern = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z][a-z0-9_]*)+/[1-9][0-9]*$`)
	// schemaIDPattern recognises a schema member that names another format
	// or another major version (<name>/<major>). A record whose schema
	// matches it and is not Schema is outside the scope of this verifier.
	schemaIDPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)*/(0|[1-9][0-9]*)$`)

	hashPattern       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	recordedAtPattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3,9}Z$`)
	timestampPattern  = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)
	eventTypePattern  = regexp.MustCompile(`^[a-z][a-z0-9_-]*\.[a-z][a-z0-9_-]*\.[a-z][a-z0-9_-]*$`)
	jsonPointer       = regexp.MustCompile(`^(/([^/~]|~0|~1)*)*$`)
)

var (
	producerKinds = enum(ProducerBroker, ProducerTransferWorker, ProducerSourceBridge, ProducerMLPipeline, ProducerPersistence, ProducerOther)
	timeSources   = enum(TimeSourceSystem, TimeSourceNTP, TimeSourceTSA, TimeSourceSeqReconstructed, TimeSourceUnknown)
	actorAuths    = enum(AuthBrokerAuthenticated, AuthSelfDeclared, AuthOperatorToken, AuthNone)
	policyStates  = enum(PolicyDraft, PolicyValidated, PolicyApproved, PolicyActive, PolicyRetired)
	anchorKinds   = enum("trailmq", "tsa", "worm", "other")
)

var requiredMembers = []string{
	"schema", "producer", "stream_id", "seq", "prev_hash", "event_type",
	"time", "actor", "policy", "payload", "content_hash", "chain_hash",
}

var knownMembers = enum(
	"schema", "producer", "stream_id", "seq", "prev_hash", "event_type",
	"time", "actor", "policy", "payload", "content_hash", "chain_hash",
	"chain_restart", "anchor_hash", "signature", "correlation_id", "job_id",
	"decision_id", "context", "redaction", "anchor", "profile",
)

// typedObjects lists the typed sub-objects and their member names (SPEC.md
// section 3.3), in the order of the specification. The names must match the
// json tags of Producer, Time, Actor, Policy, Signature, Redaction and Anchor.
var typedObjects = []struct {
	name    string
	members map[string]bool
}{
	{"producer", enum("kind", "id", "version")},
	{"time", enum("recorded_at", "occurred_at", "read_at", "source")},
	{"actor", enum("auth", "id", "roles")},
	{"policy", enum("id", "version", "hash", "status", "kind")},
	{"signature", enum("alg", "key_id", "sig")},
	{"redaction", enum("fields", "method")},
	{"anchor", enum("kind", "ref")},
}

func enum(vals ...string) map[string]bool {
	m := make(map[string]bool, len(vals))
	for _, v := range vals {
		m[v] = true
	}
	return m
}

// seqInfo is what a verifier knows about the seq member of a record.
type seqInfo struct {
	present bool   // the member exists (it may be null or malformed)
	ok      bool   // usable: canonical decimal string or legacy integer, <= MaxSeq
	legacy  bool   // usable, but written as a JSON number (0.1 form)
	value   uint64 // the value when ok
}

// parseSeq reads seq from the raw member. A JSON string must match
// seqPattern; a JSON number is the legacy form and must be an integer
// literal of the same shape. Both must not exceed MaxSeq. Values are parsed
// from the literal text, never through a float.
func parseSeq(obj map[string]json.RawMessage) seqInfo {
	raw, ok := obj["seq"]
	if !ok {
		return seqInfo{}
	}
	info := seqInfo{present: true}
	t := bytes.TrimSpace(raw)
	text := string(t)
	if len(t) > 0 && t[0] == '"' {
		var s string
		if err := json.Unmarshal(t, &s); err != nil {
			return info
		}
		text = s
	} else {
		info.legacy = true
	}
	if !seqPattern.MatchString(text) {
		return seqInfo{present: true}
	}
	v, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return seqInfo{present: true}
	}
	info.ok = true
	info.value = v
	return info
}

// foreignSchema reports whether the record names another format or another
// major version in its schema member, and returns that name.
func foreignSchema(obj map[string]json.RawMessage) (string, bool) {
	raw, ok := obj["schema"]
	if !ok {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	if s == Schema || !schemaIDPattern.MatchString(s) {
		return "", false
	}
	return s, true
}

// stringLists names the members of typed sub-objects that are arrays of
// strings (SPEC.md section 3.3).
var stringLists = map[string][]string{"actor": {"roles"}, "redaction": {"fields"}}

// isNull reports whether the raw JSON value is null.
func isNull(v json.RawMessage) bool {
	return string(bytes.TrimSpace(v)) == "null"
}

// isStringArray reports whether the raw JSON value is an array whose
// elements are all strings.
func isStringArray(v json.RawMessage) bool {
	var items []json.RawMessage
	if err := json.Unmarshal(v, &items); err != nil || items == nil {
		return false
	}
	for _, it := range items {
		if t := bytes.TrimSpace(it); len(t) == 0 || t[0] != '"' {
			return false
		}
	}
	return true
}

// hasMember reports whether the typed sub-object name of obj has the member
// key with a value other than null. A typed decoder cannot tell a missing
// member from an empty string, so presence is read from the raw member.
func hasMember(obj map[string]json.RawMessage, name, key string) bool {
	var sub map[string]json.RawMessage
	if err := json.Unmarshal(obj[name], &sub); err != nil {
		return false
	}
	v, ok := sub[key]
	return ok && !isNull(v)
}

// memberNameError lists the member names of a record that SPEC.md section 3
// does not define, as "unknown member" problems.
type memberNameError struct {
	problems []string
}

func (e *memberNameError) Error() string {
	return strings.Join(e.problems, "; ")
}

// checkMemberNames compares the member names of the record (obj, as read by
// decodeObject) and of its typed sub-objects exactly with the defined names
// (SPEC.md section 6.3, step 3): code point for code point, after escape
// decoding, without case folding. encoding/json matches struct fields
// case-insensitively and with Unicode folding, so without this check
// "Kind" or U+212A KELVIN SIGN + "ind" would decode into producer.kind, and
// of two such members the last would win. payload and context are
// free-form and not checked. A typed member that is not an object is left
// to the typed decoder, which reports its type.
func checkMemberNames(obj map[string]json.RawMessage) error {
	var problems []string
	var top []string
	for k := range obj {
		if !knownMembers[k] {
			top = append(top, k)
		}
	}
	sort.Strings(top)
	for _, k := range top {
		problems = append(problems, fmt.Sprintf("unknown member %q", k))
	}
	for _, t := range typedObjects {
		raw, ok := obj[t.name]
		if !ok {
			continue
		}
		var sub map[string]json.RawMessage
		if err := json.Unmarshal(raw, &sub); err != nil {
			continue
		}
		var unknown []string
		for k := range sub {
			if !t.members[k] {
				unknown = append(unknown, k)
			}
		}
		sort.Strings(unknown)
		for _, k := range unknown {
			problems = append(problems, fmt.Sprintf("unknown member %q", t.name+"."+k))
		}
		// An array of strings must hold strings only. encoding/json
		// decodes a null element into "", so it is checked here, as
		// the Python and JavaScript decode gates do. null for the
		// whole array passes this gate.
		for _, k := range stringLists[t.name] {
			if v, ok := sub[k]; ok && !isNull(v) && !isStringArray(v) {
				problems = append(problems, fmt.Sprintf("%s.%s must be an array of strings", t.name, k))
			}
		}
	}
	if len(problems) > 0 {
		return &memberNameError{problems: problems}
	}
	return nil
}

// decodeRecord parses raw strictly into a Record; obj holds the top-level
// members of raw as read by decodeObject. A member name that is not defined
// anywhere in the typed part of the record is an error (checkMemberNames),
// as are type mismatches. seq is not decoded here: parseSeq reads it from
// the raw member, so that a malformed seq is a structural problem of an
// otherwise readable record.
func decodeRecord(raw []byte, obj map[string]json.RawMessage) (*Record, error) {
	if err := checkMemberNames(obj); err != nil {
		return nil, err
	}
	type plain Record
	var r Record
	aux := struct {
		*plain
		Seq json.RawMessage `json:"seq"`
	}{plain: (*plain)(&r)}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&aux); err != nil {
		return nil, err
	}
	return &r, nil
}

// validateStructure performs the schema checks that do not need the JSON
// Schema file: required members, enumerations, patterns and the restart
// invariants. It returns one message per problem, sorted for stable output.
func validateStructure(obj map[string]json.RawMessage, r *Record, seq seqInfo) []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}
	for _, k := range requiredMembers {
		if _, ok := obj[k]; !ok {
			add("missing required member %q", k)
		}
	}
	var unknown []string
	for k := range obj {
		if !knownMembers[k] {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	for _, k := range unknown {
		add("unknown member %q", k)
	}
	if r == nil {
		return problems
	}
	var nulls []string
	for k, v := range obj {
		if k != "payload" && string(bytes.TrimSpace(v)) == "null" {
			nulls = append(nulls, k)
		}
	}
	sort.Strings(nulls)
	for _, k := range nulls {
		add("member %q must not be null", k)
	}
	// The members of the typed sub-objects must not be null either,
	// required or optional (SPEC.md section 3.2). encoding/json decodes a
	// null member into its zero value, which the checks below would take
	// for an absent optional member.
	for _, t := range typedObjects {
		var sub map[string]json.RawMessage
		if err := json.Unmarshal(obj[t.name], &sub); err != nil {
			continue
		}
		var subNulls []string
		for k, v := range sub {
			if isNull(v) {
				subNulls = append(subNulls, k)
			}
		}
		sort.Strings(subNulls)
		for _, k := range subNulls {
			add("member %q must not be null", t.name+"."+k)
		}
	}
	if _, ok := obj["schema"]; ok && r.Schema != Schema {
		add("schema must be %q, got %q", Schema, r.Schema)
	}
	if _, ok := obj["producer"]; ok {
		if !producerKinds[r.Producer.Kind] {
			add("producer.kind %q is not a known kind", r.Producer.Kind)
		}
		if r.Producer.ID == "" {
			add("producer.id must not be empty")
		}
		if r.Producer.Version == "" {
			add("producer.version must not be empty")
		}
	}
	if _, ok := obj["stream_id"]; ok && r.StreamID == "" {
		add("stream_id must not be empty")
	}
	if seq.present && !seq.ok && strings.TrimSpace(string(obj["seq"])) != "null" {
		add("seq must be a decimal string from \"0\" to \"18446744073709551615\" without sign, leading zeros or fraction, got %s", strings.TrimSpace(string(obj["seq"])))
	}
	if p, ok := obj["profile"]; ok && strings.TrimSpace(string(p)) != "null" && !profilePattern.MatchString(r.Profile) {
		add("profile %q is not of the form <name>/<major>", r.Profile)
	}
	if _, ok := obj["prev_hash"]; ok && !hashPattern.MatchString(r.PrevHash) {
		add("prev_hash does not match sha256:<64 hex>")
	}
	if _, ok := obj["event_type"]; ok && !eventTypePattern.MatchString(r.EventType) {
		add("event_type %q is not of the form <domain>.<noun>.<verb>", r.EventType)
	}
	if _, ok := obj["time"]; ok {
		if !recordedAtPattern.MatchString(r.Time.RecordedAt) {
			add("time.recorded_at must be RFC 3339 UTC with at least millisecond precision and a Z suffix")
		}
		if hasMember(obj, "time", "occurred_at") && !timestampPattern.MatchString(r.Time.OccurredAt) {
			add("time.occurred_at must be RFC 3339 UTC with a Z suffix")
		}
		if hasMember(obj, "time", "read_at") && !timestampPattern.MatchString(r.Time.ReadAt) {
			add("time.read_at must be RFC 3339 UTC with a Z suffix")
		}
		if !timeSources[r.Time.Source] {
			add("time.source %q is not a known source", r.Time.Source)
		}
	}
	if _, ok := obj["actor"]; ok && !actorAuths[r.Actor.Auth] {
		add("actor.auth %q is not a known value", r.Actor.Auth)
	}
	if _, ok := obj["policy"]; ok {
		if r.Policy.ID == "" {
			add("policy.id must not be empty")
		}
		if r.Policy.Version == "" {
			add("policy.version must not be empty")
		}
		if !hashPattern.MatchString(r.Policy.Hash) {
			add("policy.hash does not match sha256:<64 hex>")
		}
		if hasMember(obj, "policy", "status") && !policyStates[r.Policy.Status] {
			add("policy.status %q is not a known state", r.Policy.Status)
		}
	}
	if _, ok := obj["content_hash"]; ok && !hashPattern.MatchString(r.ContentHash) {
		add("content_hash does not match sha256:<64 hex>")
	}
	if _, ok := obj["chain_hash"]; ok && !hashPattern.MatchString(r.ChainHash) {
		add("chain_hash does not match sha256:<64 hex>")
	}
	restartRaw, hasRestart := obj["chain_restart"]
	_, hasAnchor := obj["anchor_hash"]
	if hasRestart && string(bytes.TrimSpace(restartRaw)) != "true" {
		add("chain_restart, when present, must be true")
	}
	if hasRestart && !hasAnchor {
		add("chain_restart requires anchor_hash")
	}
	if hasAnchor && !hasRestart {
		add("anchor_hash is only allowed together with chain_restart")
	}
	if hasAnchor {
		if !hashPattern.MatchString(r.AnchorHash) {
			add("anchor_hash does not match sha256:<64 hex>")
		} else if hasRestart && r.PrevHash != r.AnchorHash {
			add("restart record must carry anchor_hash as prev_hash")
		}
	}
	if r.Signature != nil {
		if r.Signature.Alg != "ed25519" {
			add("signature.alg must be \"ed25519\"")
		}
		if r.Signature.KeyID == "" {
			add("signature.key_id must not be empty")
		}
		if sig, err := base64.RawURLEncoding.DecodeString(r.Signature.Sig); err != nil || len(sig) != 64 {
			add("signature.sig must be base64url without padding of a 64-byte Ed25519 signature")
		}
	}
	if r.Redaction != nil {
		if r.Redaction.Method == "" {
			add("redaction.method must not be empty")
		}
		if r.Redaction.Fields == nil {
			add("redaction.fields must be an array")
		}
		for _, f := range r.Redaction.Fields {
			if !jsonPointer.MatchString(f) {
				add("redaction.fields entry %q is not a JSON pointer", f)
			}
		}
	}
	if r.Anchor != nil {
		if !anchorKinds[r.Anchor.Kind] {
			add("anchor.kind %q is not a known kind", r.Anchor.Kind)
		}
		if r.Anchor.Ref == "" {
			add("anchor.ref must not be empty")
		}
	}
	if ctx, ok := obj["context"]; ok && !bytes.HasPrefix(bytes.TrimSpace(ctx), []byte("{")) {
		add("context must be an object")
	}
	for _, k := range []string{"correlation_id", "job_id", "decision_id"} {
		if v, ok := obj[k]; ok && strings.TrimSpace(string(v)) == `""` {
			add("%s must not be empty when present", k)
		}
	}
	return problems
}
