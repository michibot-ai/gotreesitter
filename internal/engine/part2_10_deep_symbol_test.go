package engine_test

import (
	"strings"
	"testing"

	gts "github.com/odvcencio/gotreesitter"
)

// TestPart2TenDeepWildcardSymbolIdentity is the P1-04 regression: calling the
// ordinary Node API (Symbol/Type/Parent) on every capture of a 30,000-deep
// wildcard query must promote each lazy view via the trie reverse mapping, not
// descend from the root again per capture. It also verifies symbol contents,
// pointer identity, byte ranges, order and match count.
func TestPart2TenDeepWildcardSymbolIdentity(t *testing.T) {
	defer ccoreCertifyAll()()
	lang := ccoreRouteLang(t, "json")
	const depth = 30000
	src := []byte(strings.Repeat("[", depth) + "1" + strings.Repeat("]", depth) + "\n")
	defer CcoreTestViewsOn(true)()
	CcoreTestReset()
	tree, ok := CcoreTestFullParse(ccoreRouteParser(lang), src)
	if !ok || tree == nil {
		t.Fatal("deep chain parse declined")
	}
	defer tree.Release()
	q, err := gts.NewQuery("(_) @node", lang)
	if err != nil {
		t.Fatalf("compile wildcard query: %v", err)
	}
	collect := func() []gts.QueryMatch {
		cur := q.Exec(tree.RootNode(), lang, src)
		out := make([]gts.QueryMatch, 0, depth+2)
		for {
			m, ok := cur.NextMatch()
			if !ok {
				break
			}
			out = append(out, m)
		}
		return out
	}
	wantCount := depth + 2
	wantRange := func(i int) (uint32, uint32) {
		total := uint32(len(src))
		switch {
		case i == 0:
			return 0, total
		case i <= depth:
			return uint32(i - 1), total - uint32(i)
		default:
			return depth, depth + 1
		}
	}
	wantType := func(i int) string {
		switch {
		case i == 0:
			return "document"
		case i <= depth:
			return "array"
		default:
			return "number"
		}
	}
	first := collect()
	if len(first) != wantCount {
		t.Fatalf("got %d matches, want %d", len(first), wantCount)
	}
	symByType := make(map[string]gts.Symbol, 3)
	seen := make(map[*gts.Node]uint32, wantCount)
	for i, m := range first {
		if len(m.Captures) != 1 {
			t.Fatalf("match %d has %d captures, want 1", i, len(m.Captures))
		}
		n := m.Captures[0].Node
		if n == nil {
			t.Fatalf("match %d nil node", i)
		}
		start, end := wantRange(i)
		if n.StartByte() != start || n.EndByte() != end {
			t.Fatalf("match %d range %d..%d, want %d..%d", i, n.StartByte(), n.EndByte(), start, end)
		}
		typ := wantType(i)
		if got := n.Type(lang); got != typ {
			t.Fatalf("match %d Type=%q, want %q", i, got, typ)
		}
		sym := n.Symbol()
		if sym == 0 {
			t.Fatalf("match %d Symbol=0, want %q symbol", i, typ)
		}
		if prev, ok := symByType[typ]; ok && prev != sym {
			t.Fatalf("match %d type %q symbol %d differs from earlier %d", i, typ, sym, prev)
		}
		symByType[typ] = sym
		if _, dup := seen[n]; dup {
			t.Fatalf("match %d duplicate *Node pointer", i)
		}
		seen[n] = uint32(i)
		if i == 0 {
			if n.Parent() != nil {
				t.Fatalf("document parent=%p, want nil", n.Parent())
			}
		} else {
			wantParent := first[i-1].Captures[0].Node
			if got := n.Parent(); got != wantParent {
				t.Fatalf("match %d Parent=%p, want previous capture %p", i, got, wantParent)
			}
		}
	}
	if len(symByType) != 3 {
		t.Fatalf("got %d distinct symbol types, want 3 (document/array/number)", len(symByType))
	}
	if len(seen) != wantCount {
		t.Fatalf("unique pointers %d, want %d", len(seen), wantCount)
	}

	// Calling the API must not change identity, ranges or order for a second
	// cursor, and canonical traversal must still see the same pointers.
	second := collect()
	if len(second) != wantCount {
		t.Fatalf("second cursor: got %d matches, want %d", len(second), wantCount)
	}
	for i := range first {
		a, b := first[i].Captures[0].Node, second[i].Captures[0].Node
		if a != b {
			t.Fatalf("match %d pointer differs across cursors: %p vs %p", i, a, b)
		}
		if b.Type(lang) != wantType(i) || b.Symbol() != symByType[wantType(i)] {
			t.Fatalf("match %d symbol/type changed after promotion", i)
		}
	}
	walked := make(map[*gts.Node]bool, wantCount*2)
	stack := []*gts.Node{tree.RootNode()}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == nil || walked[n] {
			continue
		}
		walked[n] = true
		for i := n.ChildCount() - 1; i >= 0; i-- {
			stack = append(stack, n.Child(i))
		}
	}
	for i := range first {
		n := first[i].Captures[0].Node
		if !walked[n] {
			t.Fatalf("match %d promoted pointer %p not found in canonical traversal", i, n)
		}
	}
}
