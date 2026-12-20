//go:build perf

package gotreesitter_test

// part2-11 S-B capture-only diagnostic driver. Test-only (-tags perf).
//
// SB_MODE:
//   capture      probe on, initial parse + the five F0 sequence edits, dump
//                origins/candidates/relations/reuse-attempts/summary
//   parity-off   probe off, dump canonical tree/query output for parity
//   parity-on    probe on, same canonical output
//   timing       5 repetitions, probe OFF, per-edit acceptance-side timing
//   timing-on    1 repetition, probe ON, diagnostic overhead timing + summary

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	gt "github.com/odvcencio/gotreesitter"
	gtpy "github.com/odvcencio/gotreesitter/grammars/python"
	"github.com/odvcencio/gotreesitter/internal/ccore"
	"github.com/odvcencio/gotreesitter/internal/scanner"
)

var sbSites = []int{0, 24825, 64184, 99321, 131268}

func sbFixture(t *testing.T) []byte {
	t.Helper()
	src, err := os.ReadFile("/usr/lib/python3.13/typing.py")
	if err != nil {
		t.Skipf("fixture: %v", err)
	}
	return src
}

func sbPointAt(b []byte, off int) gt.Point {
	var r, c uint32
	for i := 0; i < off && i < len(b); i++ {
		if b[i] == '\n' {
			r++
			c = 0
		} else {
			c++
		}
	}
	return gt.Point{Row: r, Column: c}
}

func sbDumpTree(w *strings.Builder, label string, tree *gt.Tree, lang *gt.Language, src []byte) {
	w.WriteString("== " + label + " ==\n")
	root := tree.RootNode()
	w.WriteString("ROOT_HAS_ERROR " + fmt.Sprint(root.HasError()) + "\n")
	w.WriteString("ROOT_HAS_ERROR_OR_MISSING " + fmt.Sprint(root.HasErrorOrMissing()) + "\n")
	sexpr := root.SExpr(lang)
	h := sha256.Sum256([]byte(sexpr))
	fmt.Fprintf(w, "SEXPR_SHA256 %s\nSEXPR_LEN %d\nSEXPR_BEGIN\n%s\nSEXPR_END\n", hex.EncodeToString(h[:]), len(sexpr), sexpr)
	// Every node (including extras and anonymous nodes), DFS order.
	var walk func(n *gt.Node)
	walk = func(n *gt.Node) {
		r := n.Range()
		fmt.Fprintf(w, "NODE %s %d %d %d %d %d %d named=%t extra=%t missing=%t error=%t changes=%t\n",
			n.Type(lang), n.Symbol(), n.StartByte(), n.EndByte(), r.StartPoint.Row, r.StartPoint.Column, r.EndPoint.Column,
			n.IsNamed(), n.IsExtra(), n.IsMissing(), n.IsError(), n.HasChanges())
		for i := 0; i < n.ChildCount(); i++ {
			walk(n.Child(i))
		}
	}
	walk(root)
	// ERROR / MISSING explicitly, and all changed nodes.
	var walk2 func(n *gt.Node)
	walk2 = func(n *gt.Node) {
		if n.IsError() || n.IsMissing() {
			fmt.Fprintf(w, "ERRMISS %s %d %d %d %d missing=%t\n", n.Type(lang), n.StartByte(), n.EndByte(),
				n.StartPoint().Row, n.StartPoint().Column, n.IsMissing())
		}
		if n.HasChanges() {
			fmt.Fprintf(w, "CHANGED %s %d %d\n", n.Type(lang), n.StartByte(), n.EndByte())
		}
		for i := 0; i < n.ChildCount(); i++ {
			walk2(n.Child(i))
		}
	}
	walk2(root)
	q, err := gt.NewQuery("(identifier) @id", lang)
	if err != nil {
		fmt.Fprintf(w, "QUERY_ERROR %v\n", err)
		return
	}
	matches := q.Execute(tree)
	var qlines []string
	for _, m := range matches {
		for _, c := range m.Captures {
			n := c.Node
			qlines = append(qlines, fmt.Sprintf("QUERY %s %s %d %d %d %d %d", c.Name, n.Type(lang), n.StartByte(), n.EndByte(), n.StartPoint().Row, n.StartPoint().Column, n.EndPoint().Column))
		}
	}
	sort.Strings(qlines)
	for _, line := range qlines {
		w.WriteString(line + "\n")
	}
	_ = src
}

func sbRunSequence(t *testing.T, src []byte, probe bool, label string, dump *strings.Builder, timings *[]string, capture bool) {
	lang := gtpy.Language()
	cur := append([]byte(nil), src...)
	p := gt.NewParser(lang)
	if probe {
		ccore.SBReset()
		ccore.SBEnable(true)
		sbWriteProvenance(t)
		ccore.SBSetRunLabel(label + "-initial")
	}
	t0 := time.Now()
	tree, err := p.Parse(cur)
	if err != nil {
		t.Fatal(err)
	}
	if dump != nil {
		sbDumpTree(dump, label+"-initial", tree, lang, cur)
	}
	if timings != nil {
		*timings = append(*timings, fmt.Sprintf("%s\tparse\t%d\t%d", label, 0, time.Since(t0).Nanoseconds()))
	}
	sites := sbSites
	if v := os.Getenv("SB_SINGLE_SITE"); v != "" {
		if idx, err := strconv.Atoi(v); err == nil && idx >= 0 && idx < len(sites) {
			sites = []int{sites[idx]}
		}
	}
	for si, at := range sites {
		sp := sbPointAt(cur, at)
		op := sbPointAt(cur, at+1)
		tree.Edit(gt.InputEdit{StartByte: uint32(at), OldEndByte: uint32(at + 1), NewEndByte: uint32(at + 1),
			StartPoint: sp, OldEndPoint: op, NewEndPoint: op})
		cur[at] = 'X'
		if probe {
			ccore.SBSetRunLabel(fmt.Sprintf("%s-site%d-%d", label, si, at))
		}
		t1 := time.Now()
		inc, _, err := p.ParseIncrementalProfiled(cur, tree)
		ns := time.Since(t1).Nanoseconds()
		if err != nil {
			t.Fatal(err)
		}
		if timings != nil {
			*timings = append(*timings, fmt.Sprintf("%s\tsite%d\t%d\t%d", label, si, at, ns))
		}
		if dump != nil {
			sbDumpTree(dump, fmt.Sprintf("%s-site%d-%d", label, si, at), inc, lang, cur)
		}
		tree.Release()
		tree = inc
	}
	if dump != nil {
		sbDumpTree(dump, label+"-final", tree, lang, cur)
	}
	tree.Release()
	if probe {
		ccore.SBEnable(false)
	}
}

func sbWriteFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func sbWriteProvenance(t *testing.T) {
	fork := os.Getenv("SB_FORK_SHA")
	if fork == "" {
		fork = "unknown"
	}
	fx := sha256.Sum256(sbFixture(t))
	ccore.SBSetProvenance(fork, hex.EncodeToString(fx[:]), runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

func TestSBDiagnostic(t *testing.T) {
	mode := os.Getenv("SB_MODE")
	if mode == "" {
		t.Skip("SB_MODE not set")
	}
	out := os.Getenv("SB_OUT")
	if out == "" {
		t.Fatal("SB_OUT not set")
	}
	src := sbFixture(t)
	sbWriteProvenance(t)
	scanner.ReadProbeEnabled = true
	sum := sha256.Sum256(src)
	header := fmt.Sprintf("MODE %s\nFIXTURE /usr/lib/python3.13/typing.py\nFIXTURE_SHA256 %s\nFIXTURE_LEN %d\nGO %s\nGOMAXPROCS %d\n",
		mode, hex.EncodeToString(sum[:]), len(src), runtime.Version(), runtime.GOMAXPROCS(0))

	switch mode {
	case "capture":
		var ms0, ms1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&ms0)
		start := time.Now()
		ccore.SBEnable(true)
		ccore.SBReset()
		// Re-enable after Reset (Reset does not change the flag).
		ccore.SBEnable(true)
		sbWriteProvenance(t)
		sbRunSequence(t, src, true, "capture", nil, nil, true)
		elapsed := time.Since(start)
		ccore.SBEnable(false)
		runtime.GC()
		runtime.ReadMemStats(&ms1)
		for _, item := range []struct {
			name string
			dump func(*os.File)
		}{
			{"origins.tsv", func(f *os.File) { ccore.SBDumpOrigins(f) }},
			{"candidates.tsv", func(f *os.File) { ccore.SBDumpCandidates(f) }},
			{"relations.tsv", func(f *os.File) { ccore.SBDumpRelations(f) }},
			{"reuse-attempts.tsv", func(f *os.File) { ccore.SBDumpReuseAttempts(f) }},
			{"strict-association.tsv", func(f *os.File) { ccore.SBDumpStrictAssociation(f) }},
			{"position-exact-relations.tsv", func(f *os.File) { ccore.SBDumpPositionExactRelations(f) }},
			{"summary.txt", func(f *os.File) { ccore.SBDumpSummary(f) }},
			{"config-diff.txt", func(f *os.File) { ccore.SBDumpDebug(f) }},
		} {
			f, err := os.Create(filepath.Join(out, item.name))
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprint(f, header)
			item.dump(f)
			f.Close()
		}
		mem := fmt.Sprintf("%sCAPTURE_WALL_NS %d\nHEAP_ALLOC_BEFORE %d\nHEAP_ALLOC_AFTER %d\nHEAP_INUSE_BEFORE %d\nHEAP_INUSE_AFTER %d\nTOTAL_ALLOC_DELTA %d\nSB_RETAINED_ESTIMATE %d\n",
			header, elapsed.Nanoseconds(), ms0.HeapAlloc, ms1.HeapAlloc, ms0.HeapInuse, ms1.HeapInuse, ms1.TotalAlloc-ms0.TotalAlloc, ccore.SBMemoryEstimate())
		sbWriteFile(t, filepath.Join(out, "memory.txt"), mem)
	case "parity-off", "parity-on":
		var b strings.Builder
		b.WriteString(header)
		sbRunSequence(t, src, mode == "parity-on", "parity", &b, nil, false)
		sbWriteFile(t, out, b.String())
	case "timing", "timing-on":
		probe := mode == "timing-on"
		nrep := 5
		if probe {
			nrep = 1
		}
		var b strings.Builder
		b.WriteString(header)
		var timings []string
		for rep := 0; rep < nrep; rep++ {
			sbRunSequence(t, src, probe, fmt.Sprintf("rep%d", rep), nil, &timings, false)
		}
		for _, line := range timings {
			b.WriteString("TIMING " + line + "\n")
		}
		if probe {
			b.WriteString("== probe summary ==\n")
			var sb strings.Builder
			ccore.SBDumpSummary(&sb)
			b.WriteString(sb.String())
			b.WriteString(fmt.Sprintf("SB_RETAINED_ESTIMATE %d\n", ccore.SBMemoryEstimate()))
		}
		sbWriteFile(t, out, b.String())
	default:
		t.Fatalf("unknown SB_MODE %q", mode)
	}
}
