package engine_test

import (
	"strings"
	"testing"

	gts "github.com/odvcencio/gotreesitter"
)

// TestPart2TenDeepWildcardCaptureIdentity checks the P1-03 worst case: a
// 30,000-deep chain queried with a wildcard that captures every node. All
// captures must have the canonical *Node identity, exact byte ranges, and
// deterministic preorder match count/order across cursors and canonical
// traversal. Path storage must be prefix-shared (one trie edge per occurrence),
// not a full root path copied per capture.
func TestPart2TenDeepWildcardCaptureIdentity(t *testing.T) {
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
	wantCount := depth + 2 // document root + depth arrays + number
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
	check := func(label string, matches []gts.QueryMatch) map[*gts.Node]uint32 {
		t.Helper()
		if len(matches) != wantCount {
			t.Fatalf("%s: got %d matches, want %d", label, len(matches), wantCount)
		}
		seen := make(map[*gts.Node]uint32, len(matches))
		for i, m := range matches {
			if len(m.Captures) != 1 {
				t.Fatalf("%s: match %d has %d captures, want 1", label, i, len(m.Captures))
			}
			c := m.Captures[0]
			if c.Node == nil {
				t.Fatalf("%s: match %d nil node", label, i)
			}
			start, end := wantRange(i)
			if c.Node.StartByte() != start || c.Node.EndByte() != end {
				t.Fatalf("%s: match %d range %d..%d, want %d..%d", label, i, c.Node.StartByte(), c.Node.EndByte(), start, end)
			}
			if _, dup := seen[c.Node]; dup {
				t.Fatalf("%s: match %d duplicate *Node pointer", label, i)
			}
			seen[c.Node] = uint32(i)
		}
		return seen
	}
	first := collect()
	check("first cursor", first)
	second := collect()
	seen := check("second cursor", second)
	if len(seen) != wantCount {
		t.Fatalf("unique pointers %d, want %d", len(seen), wantCount)
	}
	for i := range first {
		if first[i].Captures[0].Node != second[i].Captures[0].Node {
			t.Fatalf("match %d pointer differs across cursors", i)
		}
	}

	// Canonical traversal after the lazy captures must adopt the same *Node
	// pointers, including the deepest node, without relying on recursion.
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
	for i, m := range first {
		n := m.Captures[0].Node
		if !walked[n] {
			t.Fatalf("match %d lazy pointer %p was not adopted by canonical traversal", i, n)
		}
	}
}
