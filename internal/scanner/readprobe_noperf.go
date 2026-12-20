//go:build !perf

package scanner

// Read-range probe is a //go:build perf diagnostic used by the part2-10 F0
// dependency measurement. Ordinary builds carry no bookkeeping.
const readProbeOn = false

func probeNoteRead(l *Lexer, lo, hi int) {}

func (l *Lexer) ReadProbe() (min, max int, valid bool) { return 0, 0, false }
