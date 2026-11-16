package evidence

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// jsonNames returns the json names of the fields of t, sorted.
func jsonNames(t reflect.Type) []string {
	var names []string
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func setNames(m map[string]bool) []string {
	var names []string
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// memberNameDrift compares the exact-name lists that checkMemberNames uses
// with the record type rec: knownMembers with the json names of rec, and
// typedObjects with every field of rec whose type is a struct or a pointer
// to one, member by member. It returns one message per difference.
func memberNameDrift(rec reflect.Type) []string {
	var problems []string
	if got, want := setNames(knownMembers), jsonNames(rec); !reflect.DeepEqual(got, want) {
		problems = append(problems, fmt.Sprintf("knownMembers %v, record fields %v", got, want))
	}
	typed := map[string]reflect.Type{}
	for i := 0; i < rec.NumField(); i++ {
		f := rec.Field(i)
		t := f.Type
		if t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		if t.Kind() == reflect.Struct {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			typed[name] = t
		}
	}
	listed := map[string]bool{}
	for _, o := range typedObjects {
		listed[o.name] = true
		t, ok := typed[o.name]
		if !ok {
			problems = append(problems, fmt.Sprintf("typedObjects names %q, which is not a typed field of the record", o.name))
			continue
		}
		if got, want := setNames(o.members), jsonNames(t); !reflect.DeepEqual(got, want) {
			problems = append(problems, fmt.Sprintf("%s: member names %v, struct fields %v", o.name, got, want))
		}
	}
	for name := range typed {
		if !listed[name] {
			problems = append(problems, fmt.Sprintf("typed field %q is missing from typedObjects", name))
		}
	}
	sort.Strings(problems)
	return problems
}

// TestMemberNamesMatchStructTags keeps the exact-name lists in step with the
// types the record decodes into.
func TestMemberNamesMatchStructTags(t *testing.T) {
	if problems := memberNameDrift(reflect.TypeOf(Record{})); len(problems) > 0 {
		t.Errorf("member name lists drifted from Record:\n%s", strings.Join(problems, "\n"))
	}
}

// recordFields returns the fields of Record, with the field named replace
// given a new type when replace is set.
func recordFields(replace string, typ reflect.Type) []reflect.StructField {
	rt := reflect.TypeOf(Record{})
	fields := make([]reflect.StructField, rt.NumField())
	for i := range fields {
		fields[i] = rt.Field(i)
		fields[i].Index = nil
		fields[i].Offset = 0
		if fields[i].Name == replace {
			fields[i].Type = typ
		}
	}
	return fields
}

// TestMemberNameDriftIsDetected is the negative control of the test above:
// a record type with one more typed sub-object, and one whose producer has
// one more member, must each be reported.
func TestMemberNameDriftIsDetected(t *testing.T) {
	extra := append(recordFields("", nil), reflect.StructField{Name: "Extra", Type: reflect.TypeOf(&Anchor{}), Tag: `json:"extra,omitempty"`})
	problems := memberNameDrift(reflect.StructOf(extra))
	if !strings.Contains(strings.Join(problems, "\n"), `typed field "extra" is missing from typedObjects`) {
		t.Errorf("a new typed field Extra *Anchor was not reported: %q", problems)
	}

	pt := reflect.TypeOf(Producer{})
	pf := make([]reflect.StructField, pt.NumField())
	for i := range pf {
		pf[i] = pt.Field(i)
		pf[i].Index = nil
		pf[i].Offset = 0
	}
	pf = append(pf, reflect.StructField{Name: "Region", Type: reflect.TypeOf(""), Tag: `json:"region"`})
	problems = memberNameDrift(reflect.StructOf(recordFields("Producer", reflect.StructOf(pf))))
	if !strings.Contains(strings.Join(problems, "\n"), "producer: member names") {
		t.Errorf("a new producer member was not reported: %q", problems)
	}
}
