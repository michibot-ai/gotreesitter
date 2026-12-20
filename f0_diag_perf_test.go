//go:build perf

package gotreesitter_test

// F0 candidate-level diagnostic driver (workorder part2-10 §4). Build with
// -tags perf; the recorder is inert unless F0Enable(true) is called, and this
// file is a test only, so it is never part of a product build.

import (
	"fmt"
	"os"
	"testing"

	gt "github.com/odvcencio/gotreesitter"
	gtpy "github.com/odvcencio/gotreesitter/grammars/python"
	"github.com/odvcencio/gotreesitter/internal/ccore"
	"github.com/odvcencio/gotreesitter/internal/scanner"
)

func f0ReadFixture(t *testing.T) []byte {
	t.Helper()
	src, err := os.ReadFile("/usr/lib/python3.13/typing.py")
	if err != nil {
		t.Skipf("fixture: %v", err)
	}
	return src
}

func f0Write(t *testing.T, fn func(w *os.File)) {
	t.Helper()
	out := os.Getenv("F0_OUT")
	if out == "" {
		fn(os.Stdout)
		return
	}
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fn(f)
}

func TestF0Site0(t *testing.T) {
	src := f0ReadFixture(t)
	scanner.ReadProbeEnabled = true
	ccore.F0Reset()
	p := gt.NewParser(gtpy.Language())
	old, err := p.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	next := append([]byte(nil), src...)
	next[0] = 'X'
	old.Edit(gt.InputEdit{
		StartByte: 0, OldEndByte: 1, NewEndByte: 1,
		StartPoint: gt.Point{Row: 0, Column: 0},
		OldEndPoint: gt.Point{Row: 0, Column: 1},
		NewEndPoint: gt.Point{Row: 0, Column: 1},
	})
	ccore.F0SetRunLabel("site0-incremental")
	ccore.F0Enable(true)
	inc, _, err := p.ParseIncrementalProfiled(next, old)
	ccore.F0Enable(false)
	if err != nil {
		t.Fatal(err)
	}
	f0Write(t, func(f *os.File) { ccore.F0Dump(f) })
	fmt.Fprintf(os.Stderr, "F0 site0 done incRoot=%v\n", inc != nil)
	inc.Release()
	old.Release()
}

func TestF0Sequence(t *testing.T) {
	src := f0ReadFixture(t)
	sites := []int{0, 24825, 64184, 99321, 131268}
	cur := append([]byte(nil), src...)
	scanner.ReadProbeEnabled = true
	ccore.F0Reset()
	p := gt.NewParser(gtpy.Language())
	tree, err := p.Parse(cur)
	if err != nil {
		t.Fatal(err)
	}
	pointAt := func(b []byte, off int) gt.Point {
		var r, c uint32
		for i := 0; i < off; i++ {
			if b[i] == '\n' {
				r++
				c = 0
			} else {
				c++
			}
		}
		return gt.Point{Row: r, Column: c}
	}
	for _, at := range sites {
		sp := pointAt(cur, at)
		op := pointAt(cur, at+1)
		tree.Edit(gt.InputEdit{StartByte: uint32(at), OldEndByte: uint32(at + 1), NewEndByte: uint32(at + 1),
			StartPoint: sp, OldEndPoint: op, NewEndPoint: op})
		cur[at] = 'X'
		ccore.F0SetRunLabel(fmt.Sprintf("sequence-site%d", at))
		ccore.F0Enable(true)
		inc, _, err := p.ParseIncrementalProfiled(cur, tree)
		ccore.F0Enable(false)
		if err != nil {
			t.Fatal(err)
		}
		tree.Release()
		tree = inc
	}
	f0Write(t, func(f *os.File) { ccore.F0Dump(f) })
	fmt.Fprintln(os.Stderr, "F0 sequence done")
	tree.Release()
}
