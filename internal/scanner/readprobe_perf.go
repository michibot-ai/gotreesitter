//go:build perf

package scanner

// ReadProbeEnabled turns on per-attempt actual source-read range recording.
// Test-only diagnostic (part2-10 F0, P2-01); disabled by default.
var ReadProbeEnabled bool

const readProbeOn = true

type readProbeRange struct {
	min int
	max int
}

func probeNoteRead(l *Lexer, lo, hi int) {
	if l == nil || !ReadProbeEnabled {
		return
	}
	if lo < 0 {
		lo = 0
	}
	if hi < lo {
		hi = lo
	}
	if l.probeMin < 0 || lo < l.probeMin {
		l.probeMin = lo
	}
	if hi > l.probeMax {
		l.probeMax = hi
	}
}

func (l *Lexer) ReadProbe() (min, max int, valid bool) {
	if l == nil || l.probeMin < 0 || l.probeMax < 0 {
		return 0, 0, false
	}
	return l.probeMin, l.probeMax, true
}
