package jcs

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"math/bits"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	upstream "github.com/gowebpki/jcs"
)

const repoRoot = "../../.."

// same requires Transform and the upstream library to agree on in: the same
// bytes, or both an error.
func same(t *testing.T, what string, in []byte) {
	t.Helper()
	got, gerr := Transform(in)
	want, werr := upstream.Transform(in)
	if (gerr == nil) != (werr == nil) {
		t.Fatalf("%s: error %v, library error %v", what, gerr, werr)
	}
	if gerr == nil && !bytes.Equal(got, want) {
		t.Fatalf("%s: output differs\n got:  %.200s\n want: %.200s", what, got, want)
	}
}

// TestMatchesLibraryOnRepositoryData: every vector record, payload and core
// input, and every line of every journal in the repository canonicalise to
// the same bytes as with the library, or fail in both.
func TestMatchesLibraryOnRepositoryData(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, "testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vf struct {
		Vectors []struct {
			Name   string          `json:"name"`
			Record json.RawMessage `json:"record"`
			Core   string          `json:"expected_core_jcs"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	inputs := 0
	for _, v := range vf.Vectors {
		same(t, v.Name+" record", v.Record)
		same(t, v.Name+" core", []byte(v.Core))
		var obj map[string]json.RawMessage
		if json.Unmarshal(v.Record, &obj) == nil && obj["payload"] != nil {
			same(t, v.Name+" payload", obj["payload"])
			inputs++
		}
		inputs += 2
	}
	var files []string
	for _, g := range []string{"testdata/streams/*.jsonl", "examples/*.jsonl", "examples/tampered/*.jsonl", "profiles/*/*.journal.jsonl"} {
		m, err := filepath.Glob(filepath.Join(repoRoot, g))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(nil, 1<<24)
		for n := 1; sc.Scan(); n++ {
			if line := bytes.TrimSpace(sc.Bytes()); len(line) > 0 {
				same(t, fmt.Sprintf("%s:%d", filepath.Base(f), n), line)
				inputs++
			}
		}
		fh.Close()
		if err := sc.Err(); err != nil {
			t.Fatal(err)
		}
	}
	if len(vf.Vectors) < 20 || len(files) < 50 {
		t.Fatalf("only %d vectors and %d journals found", len(vf.Vectors), len(files))
	}
	t.Logf("%d inputs from %d vectors and %d journals", inputs, len(vf.Vectors), len(files))
}

// corpus generates random JSON text with a fixed seed: member names with
// ASCII, Latin-1, BMP and non-BMP characters (whose UTF-16 order differs from
// their code point order), escapes, common prefixes and occasional
// duplicates; numbers of every form; random white space.
type corpus struct{ r *rand.Rand }

var (
	backslash = string(rune(0x5C))
	space     = string([]byte{0x20, 0x09, 0x0A, 0x0D})
	nameRunes = []rune{'a', 'b', 'z', 'A', 'Z', '0', '_', 0xE9, 0xFF, 0x20AC, 0x4E2D, 0xFF01, 0xFFFD, 0x0301, 0x1F600, 0x1F680, 0x10000, 0x7F, 0x01}
	numbers   = []string{"0", "-0", "1", "-1", "7", "10", "1.5", "-2.25", "0.1", "1e21", "1E-7", "1e+2", "123456789012345678901234", "9007199254740993", "4.5e-320", "1.7976931348623157e308", "0.000001", "100", "-0.0"}
)

func (c corpus) ws() string {
	var b strings.Builder
	for c.r.Intn(3) == 0 {
		b.WriteByte(space[c.r.Intn(len(space))])
	}
	return b.String()
}

func (c corpus) str() string {
	var b strings.Builder
	b.WriteByte('"')
	for n := 1 + c.r.Intn(6); n > 0; n-- {
		r := nameRunes[c.r.Intn(len(nameRunes))]
		switch {
		case r < 0x20 || c.r.Intn(4) == 0:
			for _, u := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&b, "%su%04x", backslash, u)
			}
		case c.r.Intn(10) == 0:
			b.WriteString(backslash + string("nrt/"[c.r.Intn(4)]))
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func (c corpus) value(depth int) string {
	k := c.r.Intn(10)
	if depth == 0 {
		k = c.r.Intn(5) // a document is an object or an array, as a record line is
	}
	if depth > 4 {
		k = 5 + c.r.Intn(5)
	}
	switch {
	case k < 3:
		var names []string
		var b strings.Builder
		b.WriteString("{" + c.ws())
		for n := c.r.Intn(8); n > 0; n-- {
			name := c.str()
			if len(names) > 0 && c.r.Intn(400) == 0 {
				name = names[c.r.Intn(len(names))]
			}
			if len(names) > 0 {
				b.WriteString("," + c.ws())
			}
			names = append(names, name)
			b.WriteString(name + c.ws() + ":" + c.ws() + c.value(depth+1) + c.ws())
		}
		return b.String() + "}"
	case k < 5:
		var parts []string
		for n := c.r.Intn(5); n > 0; n-- {
			parts = append(parts, c.ws()+c.value(depth+1)+c.ws())
		}
		return "[" + strings.Join(parts, ",") + "]"
	case k < 7:
		return c.str()
	case k < 9:
		if c.r.Intn(400) == 0 {
			return "1e400" // out of range for a double: an error in both
		}
		return numbers[c.r.Intn(len(numbers))]
	default:
		return []string{"true", "false", "null"}[c.r.Intn(3)]
	}
}

// TestMatchesLibraryOnRandomCorpus compares 20000 generated documents.
func TestMatchesLibraryOnRandomCorpus(t *testing.T) {
	c := corpus{rand.New(rand.NewSource(20261116))}
	errs := map[string]int{}
	failed := 0
	for i := 0; i < 20000; i++ {
		doc := c.ws() + c.value(0) + c.ws()
		if _, err := upstream.Transform([]byte(doc)); err != nil {
			failed++
			msg, _, _ := strings.Cut(err.Error(), ":")
			errs[msg]++
		}
		same(t, fmt.Sprintf("document %d %.80q", i, doc), []byte(doc))
	}
	// The corpus must exercise the error paths too (duplicates, 1e400).
	if failed == 0 || failed > 5000 {
		t.Fatalf("%d of 20000 documents fail in the library; the corpus does not cover both paths: %v", failed, errs)
	}
	t.Logf("20000 documents, %d rejected by both: %v", failed, errs)
}

// keysDoc returns an object with n members whose names are in ascending,
// descending or shuffled (fixed seed) UTF-16 order.
func keysDoc(n int, order string) ([]byte, [][]uint16) {
	var b strings.Builder
	keys := make([][]uint16, n)
	perm := rand.New(rand.NewSource(int64(n))).Perm(n)
	b.WriteByte('{')
	for i := 0; i < n; i++ {
		k := i
		switch order {
		case "descending":
			k = n - 1 - i
		case "shuffled":
			k = perm[i]
		}
		name := fmt.Sprintf("k%07d", k)
		keys[i] = utf16.Encode([]rune(name))
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%q:%d", name, k)
	}
	b.WriteByte('}')
	return []byte(b.String()), keys
}

// libraryComparisons counts the comparisons of the library's insertion into
// a sorted list (jcs v1.0.1, parseObject): each new name is compared with
// the list from the front until it sorts before an element.
func libraryComparisons(keys [][]uint16) int {
	var list [][]uint16
	count := 0
	for _, k := range keys {
		pos := len(list)
		for i, e := range list {
			count++
			if compareUTF16(k, e) < 0 {
				pos = i
				break
			}
		}
		list = append(list[:pos], append([][]uint16{k}, list[pos:]...)...)
	}
	return count
}

// TestObjectSortComparisons proves the cost of ordering members with a
// comparison counter instead of a clock: Transform needs O(n log n)
// comparisons for an object of n members in any order, the library's
// insertion n(n-1)/2 for names in ascending order and about n^2/4 for
// shuffled names.
func TestObjectSortComparisons(t *testing.T) {
	defer func() { countCompare = nil }()
	for _, n := range []int{1000, 4000, 16000} {
		for _, order := range []string{"ascending", "descending", "shuffled"} {
			doc, keys := keysDoc(n, order)
			count := 0
			countCompare = func() { count++ }
			if _, err := Transform(doc); err != nil {
				t.Fatal(err)
			}
			countCompare = nil
			bound := 2*n*bits.Len(uint(n)) + n
			lib := libraryComparisons(keys)
			t.Logf("n=%d %s: %d comparisons (bound %d), library insertion %d", n, order, count, bound, lib)
			if count > bound {
				t.Errorf("n=%d %s: %d comparisons, more than %d", n, order, count, bound)
			}
			if order == "ascending" && lib != n*(n-1)/2 {
				t.Errorf("n=%d: library insertion %d comparisons, expected %d", n, lib, n*(n-1)/2)
			}
		}
	}
}
