package evidence

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

// jsonNames returns the json names of the fields of t.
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

// TestMemberNamesMatchStructTags keeps the exact-name lists that
// checkMemberNames uses in step with the types the record decodes into.
func TestMemberNamesMatchStructTags(t *testing.T) {
	types := map[string]reflect.Type{
		"producer":  reflect.TypeOf(Producer{}),
		"time":      reflect.TypeOf(Time{}),
		"actor":     reflect.TypeOf(Actor{}),
		"policy":    reflect.TypeOf(Policy{}),
		"signature": reflect.TypeOf(Signature{}),
		"redaction": reflect.TypeOf(Redaction{}),
		"anchor":    reflect.TypeOf(Anchor{}),
	}
	if len(typedObjects) != len(types) {
		t.Fatalf("typedObjects has %d entries, want %d", len(typedObjects), len(types))
	}
	for _, o := range typedObjects {
		typ, ok := types[o.name]
		if !ok {
			t.Fatalf("typedObjects names %q, which is not a typed sub-object", o.name)
		}
		if got, want := setNames(o.members), jsonNames(typ); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: member names %v, struct tags %v", o.name, got, want)
		}
	}
	if got, want := setNames(knownMembers), jsonNames(reflect.TypeOf(Record{})); !reflect.DeepEqual(got, want) {
		t.Errorf("knownMembers %v, Record struct tags %v", got, want)
	}
}
