package engine_test

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	gts "github.com/odvcencio/gotreesitter"
)

// TestPart2TenDeepWildcardSymbolScaling measures P1-04: wildcard capture plus
// Symbol()/Type(lang) on every capture of deep chains. Run with
// PART2_10_DEEP_SCALING=1 go test ./internal/engine -run
// '^TestPart2TenDeepWildcardSymbolScaling$' -count=1 -v.
func TestPart2TenDeepWildcardSymbolScaling(t *testing.T) {
	if os.Getenv("PART2_10_DEEP_SCALING") != "1" {
		t.Skip("set PART2_10_DEEP_SCALING=1 to run deep symbol scaling measurement")
	}
	defer ccoreCertifyAll()()
	lang := ccoreRouteLang(t, "json")
	q, err := gts.NewQuery("(_) @node", lang)
	if err != nil {
		t.Fatalf("compile wildcard query: %v", err)
	}
	defer CcoreTestViewsOn(true)()
	depths := []int{1500, 3000, 6000, 12000, 24000, 30000}
	const iterations = 7
	type result struct {
		depth      int
		matches    int
		peakHeap   uint64
		retained   uint64
		totalAlloc uint64
		mallocs    uint64
		p50ns      int64
		p95ns      int64
	}
	results := make([]result, 0, len(depths))
	for _, depth := range depths {
		src := []byte(strings.Repeat("[", depth) + "1" + strings.Repeat("]", depth) + "\n")
		var durs []time.Duration
		var peakHeap, retained, totalAlloc, mallocs uint64
		matches := 0
		for iter := 0; iter < iterations; iter++ {
			CcoreTestReset()
			tree, ok := CcoreTestFullParse(ccoreRouteParser(lang), src)
			if !ok || tree == nil {
				t.Fatalf("depth %d parse declined", depth)
			}
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			cur := q.Exec(tree.RootNode(), lang, src)
			nodes := make([]*gts.Node, 0, depth+2)
			for {
				m, ok := cur.NextMatch()
				if !ok {
					break
				}
				for _, c := range m.Captures {
					n := c.Node
					_ = n.Symbol()
					_ = n.Type(lang)
					_ = n.Parent()
					nodes = append(nodes, n)
				}
			}
			dur := time.Since(start)
			durs = append(durs, dur)
			var peak runtime.MemStats
			runtime.ReadMemStats(&peak)
			runtime.GC()
			runtime.ReadMemStats(&after)
			runtime.KeepAlive(cur)
			runtime.KeepAlive(nodes)
			runtime.KeepAlive(tree)
			matches = len(nodes)
			if peak.HeapAlloc > before.HeapAlloc {
				peakHeap += peak.HeapAlloc - before.HeapAlloc
			}
			if after.HeapAlloc > before.HeapAlloc {
				retained += after.HeapAlloc - before.HeapAlloc
			}
			totalAlloc += after.TotalAlloc - before.TotalAlloc
			mallocs += after.Mallocs - before.Mallocs
			tree.Release()
			runtime.GC()
		}
		sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
		p50 := durs[(len(durs)-1)/2]
		p95idx := (len(durs)*95+99)/100 - 1
		if p95idx < 0 {
			p95idx = 0
		}
		if p95idx >= len(durs) {
			p95idx = len(durs) - 1
		}
		r := result{
			depth:      depth,
			matches:    matches,
			peakHeap:   peakHeap / iterations,
			retained:   retained / iterations,
			totalAlloc: totalAlloc / iterations,
			mallocs:    mallocs / iterations,
			p50ns:      p50.Nanoseconds(),
			p95ns:      durs[p95idx].Nanoseconds(),
		}
		results = append(results, r)
		fmt.Printf("DEEPSYMBOL depth=%d matches=%d peak_heap_bytes=%d retained_bytes=%d total_alloc=%d mallocs=%d bytes_per_capture=%.1f allocs_per_capture=%.2f p50_us=%.1f p95_us=%.1f\n",
			r.depth, r.matches, r.peakHeap, r.retained, r.totalAlloc, r.mallocs,
			float64(r.totalAlloc)/float64(r.matches), float64(r.mallocs)/float64(r.matches),
			float64(r.p50ns)/1000, float64(r.p95ns)/1000)
	}
	for i := 1; i < len(results); i++ {
		prev, cur := results[i-1], results[i]
		if cur.depth == prev.depth*2 {
			ratio := float64(cur.totalAlloc) / float64(prev.totalAlloc)
			if ratio > 2.8 {
				t.Fatalf("symbol total_alloc scaled %.2fx from depth %d to %d (quadratic would be ~4x)", ratio, prev.depth, cur.depth)
			}
		}
		if cur.matches > 0 {
			perCap := float64(cur.totalAlloc) / float64(cur.matches)
			if perCap > 4096 {
				t.Fatalf("symbol depth %d allocates %.1f B per capture, exceeds linear bound 4096", cur.depth, perCap)
			}
		}
	}
}
