//go:build perf

package ccore

// F0 candidate-level diagnostics (workorder part2-10 §4). Test-only: this
// file is compiled only with -tags perf, and records nothing until F0Enable is
// called. It never changes a parse decision, the tree, or the timing boundary;
// the driver runs it outside the acceptance timing.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

var f0On bool

type f0Scan struct {
	id            int
	version       int
	parseState    uint16
	lexState      uint16
	extLexState   uint16
	errorMode     bool
	included      bool
	startByte     uint32
	startRow      uint32
	startCol      uint32
	prevHex       string
	prevLen       int
	found         bool
	stop          string
	sym           int
	tokStart      uint32
	tokEnd        uint32
	lookaheadEnd  uint32
	outHex        string
	outLen        int
	cpIncomplete  bool
	durNs         int64
	readMin       int
	readMax       int
	readValid     bool
}

type f0Cand struct {
	id            int
	parseID       int
	label         string
	byteOffset    uint32
	position      uint32
	totalBytes    uint32
	endByteOffset uint32
	sym           Symbol
	symName       string
	oldHex        string
	oldLen        int
	liveHex       string
	liveLen       int
	oldFlag       int
	liveFlag      int
	oldDelims     []string
	liveDelims    []string
	oldIndents    []uint16
	liveIndents   []uint16
	class         string
	classEvidence string
	scan          f0Scan
	lrState       uint16
	lexState      uint16
	extLexState   uint16
	extActive     bool
	errorCost     uint32
	recovery      bool
	heads         int
	allowReuse    bool
	guards        string
	nodeLookahead uint32
	oldStartState uint16
	oldLeafState  uint16
	depProvider   string
	depMechanism  string
	depExplicit   string
	depCoord      string
	depSourceRev  string
	depComplete   string
	depFailClosed string
	depLookahead  uint32
	depObsStart   uint32
	depObsEnd     uint32
	depUnion      string
	depOverlap    uint32
	depAdditional uint32
	depExtra      uint32
	valAttempted  bool
	valBytes      uint32
	valLeaves     int
	valLexCalls   int
	valResult     string
	converged     bool
	convOffset    uint32
	convDist      uint32
	convGuardOK   bool
	replayTried   bool
	replayResult  string
}

type f0ParseStat struct {
	parseID       int
	old           bool
	label         string
	sourceRev     string
	srcLen        int
	advTotal      int
	multiHeads    int
	multiSamePos  int
	multiExtEq    int
	multiExtBytes uint64
	scans         int
	skipTokens    int
	reuseOK       int
	reuseBytes    uint64
	mismatches    int
	cpIncomplete  int
	scanFails     int
	scanStops     int
	probeValid    int
	readOverLA    int
	readOverBytes int64
	readBefore    int
	readBeforeBytes int64
}

type f0KeyStat struct {
	firstID   int
	count     int
	totalDur  int64
	firstDur  int64
	cpIncompl int
}

var f0 = struct {
	on         bool
	runLabel   string
	parseID    int
	scanID     int
	candidates []f0Cand
	candAt     map[uint32][]int
	scans      []f0Scan
	lastScan   *f0Scan
	stats      map[int]*f0ParseStat
	keys       map[string]*f0KeyStat
	keyOrder   []string
	keyBytes   int64
}{}

// F0Reset clears every recorded diagnostic. Call before a diagnostic run.
func F0Reset() {
	f0.on = false
	f0.runLabel = ""
	f0.parseID = 0
	f0.scanID = 0
	f0.candidates = nil
	f0.candAt = map[uint32][]int{}
	f0.scans = nil
	f0.lastScan = nil
	f0.stats = map[int]*f0ParseStat{}
	f0.keys = map[string]*f0KeyStat{}
	f0.keyOrder = nil
	f0.keyBytes = 0
}

// F0Enable turns recording on or off.
func F0Enable(on bool) { f0.on = on; f0On = on }

// F0SetRunLabel names the run (for example "site0-incremental").
func F0SetRunLabel(label string) { f0.runLabel = label }

func f0Now() int64 { return time.Now().UnixNano() }

func f0SrcRev(src []byte) string {
	h := sha256.Sum256(src)
	return hex.EncodeToString(h[:8])
}

func (p *Parser) f0ParseBegin(old Handle) {
	if !f0.on {
		return
	}
	f0.parseID++
	ps := &f0ParseStat{parseID: f0.parseID, old: old != 0, label: f0.runLabel, sourceRev: f0SrcRev(p.src), srcLen: len(p.src)}
	f0.stats[f0.parseID] = ps
	f0.lastScan = nil
}

func (p *Parser) f0ParseEnd() {}

func f0HandleBytes(p *Parser, h Handle) uint32 {
	if h == 0 {
		return 0
	}
	if h&1 == 0 {
		r := p.rec(h)
		return r.padding.bytes + r.size.bytes
	}
	return (uint32(h>>48) & 0xff) + (uint32(h>>56) & 0xff)
}

func (p *Parser) f0Advance(version int, allowReuse bool, state uint16, position uint32, lastExternal Handle) {
	if !f0.on {
		return
	}
	ps := f0.stats[f0.parseID]
	if ps == nil {
		return
	}
	if p.reuseActive {
		ps.advTotal++
		if len(p.heads) > 1 {
			ps.multiHeads++
			if len(p.rn) > 0 && p.rn[len(p.rn)-1].byteOffset == position {
				ps.multiSamePos++
				if p.extStateEq(p.rnLastExt, lastExternal) {
					ps.multiExtEq++
					ps.multiExtBytes += uint64(f0HandleBytes(p, p.rn[len(p.rn)-1].tree))
				}
			}
		}
	}
	// S-H convergence probe: after a mismatch was discarded, does the live head
	// later reach the same byte offset with the candidate's old start state and
	// external state bytes?
	if len(f0.candAt[position]) > 0 {
		live := p.extState(lastExternal)
		for _, ci := range f0.candAt[position] {
			c := &f0.candidates[ci]
			if c.converged || c.parseID != f0.parseID {
				continue
			}
			if state == c.oldStartState && bytesEqualHex(live, c.oldHex) {
				c.converged = true
				c.convOffset = position
				if position >= c.position {
					c.convDist = position - c.position
				}
				// Would the existing guards pass here? Evaluate flags and first leaf.
				c.convGuardOK = f0GuardsPass(p, c, state)
			}
		}
	}
}

func bytesEqualHex(b []byte, h string) bool {
	if len(b)*2 != len(h) {
		return false
	}
	const hexdigits = "0123456789abcdef"
	for i, v := range b {
		if h[2*i] != hexdigits[v>>4] || h[2*i+1] != hexdigits[v&0xf] {
			return false
		}
	}
	return true
}

func f0GuardsPass(_ *Parser, c *f0Cand, _ uint16) bool {
	g := c.guards
	return !strings.Contains(g, "has_changes") && !strings.Contains(g, "missing") &&
		!strings.Contains(g, "fragile") && !strings.Contains(g, "is_error")
}

func (p *Parser) f0Mismatch(version int, sym Symbol, byteOffset, position, totalBytes, endByteOffset uint32, r *rec, result Handle, state uint16, lastExternal Handle) {
	if !f0.on {
		return
	}
	ps := f0.stats[f0.parseID]
	if ps == nil {
		return
	}
	c := f0Cand{
		id:            len(f0.candidates) + 1,
		parseID:       f0.parseID,
		label:         f0.runLabel,
		byteOffset:    byteOffset,
		position:      position,
		totalBytes:    totalBytes,
		endByteOffset: endByteOffset,
		sym:           sym,
		symName:       p.symName(sym),
		heads:         len(p.heads),
		allowReuse:    true,
	}
	if ps.sourceRev != "" {
		c.depSourceRev = ps.sourceRev
	}
	oldState := p.extState(p.rnLastExt)
	liveState := p.extState(lastExternal)
	c.oldHex, c.oldLen = hex.EncodeToString(oldState), len(oldState)
	c.liveHex, c.liveLen = hex.EncodeToString(liveState), len(liveState)
	c.oldFlag, c.oldDelims, c.oldIndents = f0DecodePythonState(oldState)
	c.liveFlag, c.liveDelims, c.liveIndents = f0DecodePythonState(liveState)
	c.class, c.classEvidence = f0Classify(c)
	if len(p.heads) > 0 && version >= 0 && version < len(p.heads) {
		h := &p.heads[version]
		if h.node >= 0 && int(h.node) < len(p.nodes) {
			n := &p.nodes[h.node]
			c.errorCost = n.errorCost
			c.recovery = n.errorCost > 0
		}
	}
	c.lrState = state
	if int(state) < len(p.t.LexModes) {
		m := p.t.LexModes[state]
		c.lexState, c.extLexState = m.LexState, m.ExternalLexState
	}
	c.extActive = p.ext.active
	c.guards = f0GuardString(p, &c, r, result, state)
	if p.hasExternalTokens(result) {
		c.guards += ";has_external_tokens=true(rejected)"
	} else {
		c.guards += ";has_external_tokens=false(B-resync allowed)"
	}
	if r != nil {
		c.nodeLookahead = r.lookaheadBytes
		c.oldStartState = r.parseState
		if r.childCount == 0 {
			c.oldLeafState = r.parseState
		} else {
			c.oldLeafState = p.recMeta(result).firstLeafState
		}
	} else {
		c.oldStartState = uint16(result >> 16)
		c.oldLeafState = c.oldStartState
		c.nodeLookahead = uint32(result>>44) & 0xf
	}
	// Last scanner callback and dependency columns (P2-01).
	c.depProvider = "ExtScan.LookaheadEnd"
	c.depMechanism = "observed-lexer (engine ccoreExtScanner -> scanner.Lexer; python scanner uses Lookahead/Advance/AdvanceSpaces/MarkEnd/SetResultSymbol only)"
	c.depExplicit = "[]"
	c.depCoord = "absolute-source-bytes [start,end)"
	c.depComplete = "complete-observed"
	c.depFailClosed = "none"
	if f0.lastScan != nil {
		c.scan = *f0.lastScan
		c.depLookahead = f0.lastScan.lookaheadEnd
		c.depObsStart = f0.lastScan.startByte
		c.depObsEnd = f0.lastScan.lookaheadEnd
		if f0.lastScan.cpIncomplete {
			c.depComplete = "incomplete-checkpoint"
			c.depFailClosed = "CheckpointIncomplete on last scanner callback"
		}
		if f0.lastScan.stop != "" {
			c.depComplete = "incomplete-stop"
			c.depFailClosed = "stop=" + f0.lastScan.stop
		}
		c.depUnion = fmt.Sprintf("[[%d,%d)]", c.depObsStart, c.depObsEnd)
	} else {
		c.depComplete = "unknown-no-scanner-callback"
		c.depFailClosed = "no scanner callback recorded"
		c.depUnion = "[]"
	}
	c.depOverlap = 0
	c.depAdditional = 0
	c.depExtra = 0
	if c.scan.readValid && c.scan.readMax > int(c.depLookahead) {
		c.depExtra = uint32(c.scan.readMax) - c.depLookahead
		c.depAdditional = c.depExtra
		c.depUnion = fmt.Sprintf("[[%d,%d),[%d,%d)]", c.depObsStart, c.depLookahead, c.depLookahead, c.scan.readMax)
		c.depComplete = "complete-observed+actual-reads"
	}
	c.valResult = "not-attempted"
	c.replayResult = "not-attempted"
	f0.candidates = append(f0.candidates, c)
	idx := len(f0.candidates) - 1
	f0.candAt[byteOffset] = append(f0.candAt[byteOffset], idx)
	ps.mismatches++
}

func f0GuardString(_ *Parser, c *f0Cand, r *rec, result Handle, state uint16) string {
	var flags []string
	if r != nil {
		if r.flags&heapHasChanges != 0 {
			flags = append(flags, "has_changes")
		}
		if r.flags&heapMissing != 0 {
			flags = append(flags, "missing")
		}
		if r.flags&(heapFragileLeft|heapFragileRight) != 0 {
			flags = append(flags, "fragile")
		}
		if r.flags&heapHasExternalTokens != 0 {
			flags = append(flags, "has_external_tokens")
		}
		if r.childCount == 0 && r.flags&heapKeyword != 0 {
			flags = append(flags, "keyword")
		}
	} else {
		if uint64(result)&inlHasChanges != 0 {
			flags = append(flags, "has_changes")
		}
		if uint64(result)&inlMissing != 0 {
			flags = append(flags, "missing")
		}
	}
	if c.sym == symError {
		flags = append(flags, "is_error")
	}
	if len(flags) == 0 {
		flags = append(flags, "none")
	}
	return fmt.Sprintf("position=equal;scanner_state_mismatch;flags=[%s]", strings.Join(flags, ","))
}

func f0DecodePythonState(b []byte) (flag int, delims []string, indents []uint16) {
	if len(b) == 0 {
		return 0, nil, nil
	}
	flag = int(b[0])
	if len(b) < 2 {
		return flag, nil, nil
	}
	n := int(b[1])
	if n > len(b)-2 {
		n = len(b) - 2
	}
	for i := 0; i < n; i++ {
		delims = append(delims, f0DelimString(b[2+i]))
	}
	off := 2 + n
	for off+2 <= len(b) {
		indents = append(indents, binary.LittleEndian.Uint16(b[off:off+2]))
		off += 2
	}
	return flag, delims, indents
}

func f0DelimString(d byte) string {
	// pythonruntime delimiter bits: single=1<<0, double=1<<1, back=1<<2,
	// raw=1<<3, format=1<<4, triple=1<<5, bytes=1<<6.
	var pre strings.Builder
	if d&(1<<4) != 0 {
		pre.WriteByte('f')
	}
	if d&(1<<3) != 0 {
		pre.WriteByte('r')
	}
	if d&(1<<6) != 0 {
		pre.WriteByte('b')
	}
	q := "?"
	switch {
	case d&1 != 0:
		q = "'"
	case d&2 != 0:
		q = "\""
	case d&4 != 0:
		q = "`"
	}
	if d&(1<<5) != 0 {
		q = q + q + q
	}
	return pre.String() + q
}

func f0Classify(c f0Cand) (string, string) {
	var parts []string
	var ev []string
	if c.oldFlag != c.liveFlag {
		parts = append(parts, "interpolated-string-flag")
		ev = append(ev, fmt.Sprintf("flag old=%d live=%d", c.oldFlag, c.liveFlag))
	}
	if strings.Join(c.oldDelims, ",") != strings.Join(c.liveDelims, ",") {
		parts = append(parts, "delimiter-stack")
		ev = append(ev, fmt.Sprintf("delims old=[%s] live=[%s]", strings.Join(c.oldDelims, " "), strings.Join(c.liveDelims, " ")))
	}
	if !f0IndentsEq(c.oldIndents, c.liveIndents) {
		parts = append(parts, "indent-stack")
		ev = append(ev, fmt.Sprintf("indents old=%v live=%v", c.oldIndents, c.liveIndents))
	}
	if len(parts) == 0 {
		return "other", fmt.Sprintf("states differ in bytes but decoded components equal old=%s live=%s", c.oldHex, c.liveHex)
	}
	if len(parts) > 1 {
		return "compound:" + strings.Join(parts, "+"), strings.Join(ev, "; ")
	}
	return parts[0], strings.Join(ev, "; ")
}

func f0IndentsEq(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (p *Parser) f0ScanCall(version int, parseState uint16, mode LexMode, cur Length, scanStart Length, prev []byte, found bool, res *ExtScan, buf []byte, errorMode bool, durNs int64) {
	if !f0.on {
		return
	}
	ps := f0.stats[f0.parseID]
	if ps == nil {
		return
	}
	f0.scanID++
	sc := f0Scan{
		id:           f0.scanID,
		version:      version,
		parseState:   parseState,
		lexState:     mode.LexState,
		extLexState:  mode.ExternalLexState,
		errorMode:    errorMode,
		included:     p.includedRanges != nil,
		startByte:    scanStart.bytes,
		startRow:     scanStart.row,
		startCol:     scanStart.col,
		prevHex:      hex.EncodeToString(prev),
		prevLen:      len(prev),
		found:        found,
		lookaheadEnd: res.LookaheadEnd,
		durNs:        durNs,
	}
	if !found {
		ps.scanFails++
	}
	if found {
		sc.sym = int(res.Token.Symbol)
		sc.tokStart, sc.tokEnd = res.Token.StartByte, res.Token.EndByte
		n := res.StateLen
		if n >= 0 && n <= len(buf) {
			sc.outHex = hex.EncodeToString(buf[:n])
			sc.outLen = n
		}
		sc.cpIncomplete = res.CheckpointIncomplete
		if res.CheckpointIncomplete {
			ps.cpIncomplete++
		}
	}
	sc.readMin, sc.readMax, sc.readValid = res.ReadMin, res.ReadMax, res.ReadValid
	if res.ReadValid {
		ps.probeValid++
		if over := sc.readMax - int(sc.lookaheadEnd); over > 0 {
			ps.readOverLA++
			ps.readOverBytes += int64(over)
		}
		if before := int(scanStart.bytes) - sc.readMin; before > 0 {
			ps.readBefore++
			ps.readBeforeBytes += int64(before)
		}
	}
	if p.stop != "" {
		sc.stop = p.stop
		ps.scanStops++
	}
	ps.scans++
	f0.scans = append(f0.scans, sc)
	f0.lastScan = &f0.scans[len(f0.scans)-1]

	// S-C complete-key duplicate probe.
	var kb []byte
	kb = binary.LittleEndian.AppendUint32(kb, cur.bytes)
	kb = binary.LittleEndian.AppendUint32(kb, cur.row)
	kb = binary.LittleEndian.AppendUint32(kb, cur.col)
	kb = binary.LittleEndian.AppendUint16(kb, parseState)
	kb = binary.LittleEndian.AppendUint16(kb, mode.LexState)
	kb = binary.LittleEndian.AppendUint16(kb, mode.ExternalLexState)
	if errorMode {
		kb = append(kb, 1)
	} else {
		kb = append(kb, 0)
	}
	kb = binary.LittleEndian.AppendUint32(kb, uint32(len(prev)))
	kb = append(kb, prev...)
	kb = binary.LittleEndian.AppendUint32(kb, uint32(len(p.includedRanges)))
	kb = binary.LittleEndian.AppendUint32(kb, uint32(len(p.src)))
	kb = append(kb, f0.stats[f0.parseID].sourceRev...)
	key := string(kb)
	ks := f0.keys[key]
	if ks == nil {
		ks = &f0KeyStat{firstID: sc.id, firstDur: durNs}
		f0.keys[key] = ks
		f0.keyOrder = append(f0.keyOrder, key)
		f0.keyBytes += int64(len(key))
	}
	ks.count++
	ks.totalDur += durNs
	if sc.cpIncomplete {
		ks.cpIncompl++
	}
}

func (p *Parser) f0SkipToken(version int, parseState uint16, mode LexMode, cur Length) {
	if !f0.on {
		return
	}
	if ps := f0.stats[f0.parseID]; ps != nil {
		ps.skipTokens++
	}
}

func (p *Parser) f0ReuseSuccess(version int, sym Symbol, byteOffset, totalBytes uint32) {
	if !f0.on {
		return
	}
	if ps := f0.stats[f0.parseID]; ps != nil {
		ps.reuseOK++
		ps.reuseBytes += uint64(totalBytes)
	}
}

// F0Dump writes the candidate table (one row per candidate) and the probe
// summaries as TSV/KEY=VALUE lines.
func F0Dump(w io.Writer) {
	cols := []string{
		"id", "parse_id", "run", "byte_offset", "position", "symbol", "symbol_id", "total_bytes", "span_end",
		"old_state_hex", "old_state_len", "live_state_hex", "live_state_len",
		"old_flag", "live_flag", "old_delims", "live_delims", "old_indents", "live_indents",
		"class", "class_evidence",
		"scan_id", "scan_version", "scan_start_byte", "scan_start_row", "scan_start_col", "scan_parse_state", "scan_lex_state", "scan_ext_lex_state", "scan_error_mode", "scan_included", "scan_prev_hex", "scan_prev_len", "scan_found", "scan_stop", "scan_sym", "scan_tok_start", "scan_tok_end", "scan_lookahead_end", "scan_out_hex", "scan_out_len", "scan_cp_incomplete", "scan_dur_ns", "scan_read_min", "scan_read_max", "scan_read_valid",
		"lr_state", "lex_state", "ext_lex_state", "ext_active", "error_cost", "recovery", "heads", "allow_reuse", "node_lookahead", "old_start_state", "old_leaf_state",
		"guards",
		"dep_provider", "dep_mechanism", "dep_explicit_intervals", "dep_coord", "dep_source_rev", "dep_lookahead_end", "dep_observed_interval", "dep_union_intervals", "dep_overlap_bytes", "dep_additional_bytes", "dep_read_dependency_extra", "dep_completeness", "dep_fail_closed_reason",
		"val_attempted", "val_bytes", "val_leaves", "val_lex_calls", "val_result",
		"conv_converged", "conv_offset", "conv_distance", "conv_guard_ok",
		"replay_attempted", "replay_result",
	}
	fmt.Fprintln(w, "F0CAND\t"+strings.Join(cols, "\t"))
	for _, c := range f0.candidates {
		s := c.scan
		row := []string{
			fmt.Sprint(c.id), fmt.Sprint(c.parseID), c.label, fmt.Sprint(c.byteOffset), fmt.Sprint(c.position),
			c.symName, fmt.Sprint(c.sym), fmt.Sprint(c.totalBytes), fmt.Sprint(c.endByteOffset),
			c.oldHex, fmt.Sprint(c.oldLen), c.liveHex, fmt.Sprint(c.liveLen),
			fmt.Sprint(c.oldFlag), fmt.Sprint(c.liveFlag),
			"[" + strings.Join(c.oldDelims, " ") + "]", "[" + strings.Join(c.liveDelims, " ") + "]",
			fmt.Sprint(c.oldIndents), fmt.Sprint(c.liveIndents),
			c.class, c.classEvidence,
			fmt.Sprint(s.id), fmt.Sprint(s.version), fmt.Sprint(s.startByte), fmt.Sprint(s.startRow), fmt.Sprint(s.startCol),
			fmt.Sprint(s.parseState), fmt.Sprint(s.lexState), fmt.Sprint(s.extLexState), fmt.Sprint(s.errorMode), fmt.Sprint(s.included),
			s.prevHex, fmt.Sprint(s.prevLen), fmt.Sprint(s.found), s.stop, fmt.Sprint(s.sym), fmt.Sprint(s.tokStart), fmt.Sprint(s.tokEnd), fmt.Sprint(s.lookaheadEnd), s.outHex, fmt.Sprint(s.outLen), fmt.Sprint(s.cpIncomplete), fmt.Sprint(s.durNs), fmt.Sprint(s.readMin), fmt.Sprint(s.readMax), fmt.Sprint(s.readValid),
			fmt.Sprint(c.lrState), fmt.Sprint(c.lexState), fmt.Sprint(c.extLexState), fmt.Sprint(c.extActive), fmt.Sprint(c.errorCost), fmt.Sprint(c.recovery), fmt.Sprint(c.heads), fmt.Sprint(c.allowReuse), fmt.Sprint(c.nodeLookahead), fmt.Sprint(c.oldStartState), fmt.Sprint(c.oldLeafState),
			c.guards,
			c.depProvider, c.depMechanism, c.depExplicit, c.depCoord, c.depSourceRev, fmt.Sprint(c.depLookahead),
			fmt.Sprintf("[%d,%d)", c.depObsStart, c.depObsEnd), c.depUnion, fmt.Sprint(c.depOverlap), fmt.Sprint(c.depAdditional), fmt.Sprint(c.depExtra), c.depComplete, c.depFailClosed,
			fmt.Sprint(c.valAttempted), fmt.Sprint(c.valBytes), fmt.Sprint(c.valLeaves), fmt.Sprint(c.valLexCalls), c.valResult,
			fmt.Sprint(c.converged), fmt.Sprint(c.convOffset), fmt.Sprint(c.convDist), fmt.Sprint(c.convGuardOK),
			fmt.Sprint(c.replayTried), c.replayResult,
		}
		fmt.Fprintln(w, "F0CAND\t"+strings.Join(row, "\t"))
	}
	// Per-parse summary.
	var ids []int
	for id := range f0.stats {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	for _, id := range ids {
		ps := f0.stats[id]
		fmt.Fprintf(w, "F0PARSE parse_id=%d run=%s old=%v src_len=%d source_rev=%s adv_total=%d multi_head_adv=%d multi_same_pos=%d multi_ext_eq=%d multi_ext_eq_bytes=%d scans=%d scan_fails=%d scan_stops=%d cp_incomplete=%d skip_tokens=%d reuse_ok=%d reuse_bytes=%d mismatches=%d probe_valid=%d read_over_lookahead=%d read_over_bytes=%d read_before_start=%d read_before_bytes=%d\n",
			ps.parseID, ps.label, ps.old, ps.srcLen, ps.sourceRev, ps.advTotal, ps.multiHeads, ps.multiSamePos, ps.multiExtEq, ps.multiExtBytes,
			ps.scans, ps.scanFails, ps.scanStops, ps.cpIncomplete, ps.skipTokens, ps.reuseOK, ps.reuseBytes, ps.mismatches,
			ps.probeValid, ps.readOverLA, ps.readOverBytes, ps.readBefore, ps.readBeforeBytes)
	}
	// Candidate classification summary.
	classCount := map[string]int{}
	unclassified := 0
	for _, c := range f0.candidates {
		classCount[c.class]++
		if c.class == "other" {
			unclassified++
		}
	}
	var classes []string
	for k := range classCount {
		classes = append(classes, k)
	}
	sort.Strings(classes)
	fmt.Fprintf(w, "F0SUMMARY candidates=%d classified=%d unclassified=%d\n", len(f0.candidates), len(f0.candidates)-unclassified, unclassified)
	for _, k := range classes {
		fmt.Fprintf(w, "F0CLASS class=%s count=%d\n", k, classCount[k])
	}
	// S-C key summary.
	total := 0
	dups := 0
	var dupDur, totalDur int64
	for _, key := range f0.keyOrder {
		ks := f0.keys[key]
		total += ks.count
		if ks.count > 1 {
			dups += ks.count - 1
			dupDur += ks.totalDur - ks.firstDur
		}
		totalDur += ks.totalDur
	}
	fmt.Fprintf(w, "F0SC queries=%d unique_keys=%d duplicate_calls=%d hit_rate=%.6f dup_dur_ns=%d total_dur_ns=%d key_map_bytes=%d peak_entries=%d\n",
		total, len(f0.keys), dups, func() float64 {
			if total == 0 {
				return 0
			}
			return float64(dups) / float64(total)
		}(), dupDur, totalDur, f0.keyBytes, len(f0.keys))
	// S-H convergence summary.
	var conv, convGuard uint32
	var dists []uint32
	var distSum uint32
	for _, c := range f0.candidates {
		if c.converged {
			conv++
			dists = append(dists, c.convDist)
			distSum += c.convDist
			if c.convGuardOK {
				convGuard++
			}
		}
	}
	sort.Slice(dists, func(i, j int) bool { return dists[i] < dists[j] })
	med, mx := uint32(0), uint32(0)
	if len(dists) > 0 {
		med = dists[len(dists)/2]
		mx = dists[len(dists)-1]
	}
	fmt.Fprintf(w, "F0SH mismatch=%d converged=%d converged_guard_ok=%d dist_total=%d dist_median=%d dist_max=%d\n", len(f0.candidates), conv, convGuard, distSum, med, mx)
}
