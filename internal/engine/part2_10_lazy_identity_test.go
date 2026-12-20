package engine_test

import (
	"testing"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"
)

// TestPart2TenLazyCaptureIdentity covers the S-E range-only capture identity
// contract: one *Node per visible occurrence across cold->warm interleavings,
// multiple cursors, and repeated capture acquisition.
func TestPart2TenLazyCaptureIdentity(t *testing.T) {
	defer ccoreCertifyAll()()
	samples := ccoreOracleSamples(t)
	entry := grammars.DetectLanguageByName("nushell")
	src := samples["nushell"]
	if entry == nil || len(src) == 0 || entry.Language() == nil {
		t.Fatal("nushell sample or grammar unavailable")
	}
	lang := entry.Language()
	q, err := gts.NewQuery("(_) @node", lang)
	if err != nil {
		t.Fatalf("compile wildcard query: %v", err)
	}
	newView := func(t *testing.T) *gts.Tree {
		t.Helper()
		view, err := ccoreRouteParser(lang).Parse(src)
		if err != nil || view == nil || !CcoreTestFromCore(view) {
			t.Fatalf("nushell route declined: err=%v", err)
		}
		return view
	}
	collect := func(root *gts.Node, start, end uint32) []gts.QueryMatch {
		cur := q.Exec(root, lang, src)
		cur.SetByteRange(start, end)
		var out []gts.QueryMatch
		for {
			m, ok := cur.NextMatch()
			if !ok {
				break
			}
			out = append(out, m)
		}
		return out
	}
	walkSet := func(root *gts.Node) map[*gts.Node]bool {
		set := make(map[*gts.Node]bool)
		var walk func(*gts.Node)
		walk = func(n *gts.Node) {
			if n == nil || set[n] {
				return
			}
			set[n] = true
			for i := 0; i < n.ChildCount(); i++ {
				walk(n.Child(i))
			}
		}
		walk(root)
		return set
	}
	checkInSet := func(t *testing.T, label string, matches []gts.QueryMatch, set map[*gts.Node]bool) {
		t.Helper()
		for _, m := range matches {
			for _, cap := range m.Captures {
				if cap.Node == nil {
					t.Fatalf("%s: nil capture", label)
				}
				if !set[cap.Node] {
					t.Fatalf("%s: captured node %p is not the canonical occurrence pointer", label, cap.Node)
				}
			}
		}
	}
	start, end := uint32(len(src)/3), uint32(2*len(src)/3)

	t.Run("cursor_init_then_intern", func(t *testing.T) {
		view := newView(t)
		defer view.Release()
		before := collect(view.RootNode(), start, end)
		if len(before) == 0 {
			t.Fatal("expected captures")
		}
		set := walkSet(view.RootNode())
		checkInSet(t, "captures before traversal", before, set)
		// Existing lazy pointers must survive canonical traversal and re-query.
		after := collect(view.RootNode(), start, end)
		if len(after) != len(before) {
			t.Fatalf("match count changed: %d -> %d", len(before), len(after))
		}
		for i := range before {
			if len(before[i].Captures) != len(after[i].Captures) {
				t.Fatalf("match %d capture count changed", i)
			}
			for j := range before[i].Captures {
				a, b := before[i].Captures[j], after[i].Captures[j]
				if a.Node != b.Node {
					t.Fatalf("match %d capture %d pointer changed after intern: %p -> %p", i, j, a.Node, b.Node)
				}
				if a.Node.StartByte() != b.Node.StartByte() || a.Node.EndByte() != b.Node.EndByte() {
					t.Fatalf("match %d capture %d range changed", i, j)
				}
			}
		}
	})

	t.Run("multiple_cursors", func(t *testing.T) {
		view := newView(t)
		defer view.Release()
		root := view.RootNode()
		m1 := collect(root, start, end)
		m2 := collect(root, start, end)
		if len(m1) != len(m2) || len(m1) == 0 {
			t.Fatalf("cursor match counts differ: %d vs %d", len(m1), len(m2))
		}
		for i := range m1 {
			if len(m1[i].Captures) != len(m2[i].Captures) {
				t.Fatalf("match %d capture count differs between cursors", i)
			}
			for j := range m1[i].Captures {
				a, b := m1[i].Captures[j], m2[i].Captures[j]
				if a.Node != b.Node {
					t.Fatalf("match %d capture %d differs across cursors: %p vs %p", i, j, a.Node, b.Node)
				}
			}
		}
		set := walkSet(root)
		checkInSet(t, "multiple cursors", m1, set)
		checkInSet(t, "multiple cursors re-query", m2, set)
	})

	t.Run("canonical_first_then_lazy", func(t *testing.T) {
		view := newView(t)
		defer view.Release()
		root := view.RootNode()
		set := walkSet(root)
		matches := collect(root, start, end)
		if len(matches) == 0 {
			t.Fatal("expected captures")
		}
		checkInSet(t, "canonical first", matches, set)
	})

	t.Run("live_cursor_interleaving", func(t *testing.T) {
		view := newView(t)
		defer view.Release()
		root := view.RootNode()
		curA := q.Exec(root, lang, src)
		curA.SetByteRange(start, end)
		first, ok := curA.NextMatch()
		if !ok {
			t.Fatal("cursor A produced no first match")
		}
		aMatches := []gts.QueryMatch{first}
		curB := q.Exec(root, lang, src)
		curB.SetByteRange(start, end)
		var bMatches []gts.QueryMatch
		for {
			m, ok := curB.NextMatch()
			if !ok {
				break
			}
			bMatches = append(bMatches, m)
		}
		if len(bMatches) < 2 {
			t.Fatalf("cursor B matches = %d, need at least 2", len(bMatches))
		}
		// While A is paused mid-stream, B has materialized every occurrence and
		// the canonical traversal interns them. A must resume with the same
		// pointers, not a second set of lazy views.
		set := walkSet(root)
		for {
			m, ok := curA.NextMatch()
			if !ok {
				break
			}
			aMatches = append(aMatches, m)
		}
		if len(aMatches) != len(bMatches) {
			t.Fatalf("cursor A matches %d, cursor B %d", len(aMatches), len(bMatches))
		}
		checkInSet(t, "cursor A", aMatches, set)
		checkInSet(t, "cursor B", bMatches, set)
		for i := range aMatches {
			if len(aMatches[i].Captures) != len(bMatches[i].Captures) {
				t.Fatalf("match %d capture count differs", i)
			}
			for j := range aMatches[i].Captures {
				a, b := aMatches[i].Captures[j], bMatches[i].Captures[j]
				if a.Node != b.Node {
					t.Fatalf("match %d capture %d pointer differs across interleaved cursors: %p vs %p", i, j, a.Node, b.Node)
				}
				if a.Node.StartByte() != b.Node.StartByte() || a.Node.EndByte() != b.Node.EndByte() {
					t.Fatalf("match %d capture %d range differs across interleaved cursors", i, j)
				}
			}
		}
	})

	t.Run("same_capture_reacquisition", func(t *testing.T) {
		view := newView(t)
		defer view.Release()
		root := view.RootNode()
		a := collect(root, start, end)
		b := collect(root, start, end)
		c := collect(root, start, end)
		if len(a) == 0 {
			t.Fatal("expected captures")
		}
		for _, other := range [][]gts.QueryMatch{b, c} {
			if len(other) != len(a) {
				t.Fatalf("re-acquisition match count differs: %d vs %d", len(a), len(other))
			}
			for i := range a {
				for j := range a[i].Captures {
					if a[i].Captures[j].Node != other[i].Captures[j].Node {
						t.Fatalf("match %d capture %d pointer changed on re-acquisition", i, j)
					}
				}
			}
		}
	})
}
