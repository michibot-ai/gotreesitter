//go:build perf

package ccore

// S-B capture-only checkpoint probe (part2-11). Test-only: compiled only with
// -tags perf. It observes parser checkpoints and relations; it never changes a
// parse decision, reuseNode guard, tree, stack, scanner state or timing
// boundary. The driver enables it explicitly and aggregates outside the
// acceptance timing.

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"io"
	"reflect"
	"sort"
	"strings"
	"time"
)

var sbOn bool

type sbOriginSnap struct {
	gss, lex, cfg, glob, cache string
	bytes                      int
}

type sbOrigin struct {
	id            int
	parseID       int
	run           string
	capturePoint  string
	version       int
	state         uint16
	position      Length
	lastPosition  uint32
	heads         int
	links         int
	uniquePaths   uint64
	summaryCount  int
	stackHash     uint64
	stackHashHex  string
	extActive     bool
	extLen        int
	extHash       string
	lexState      uint16
	extLexState   uint16
	lookaheadHash string
	lookaheadPres bool
	hasError      bool
	finished      bool
	srcRev        string
	cpIncomplete  int
	snap          sbOriginSnap
	captureNs     int64
	storedBytes   int
}

type sbCand struct {
	id               int
	parseID          int
	run              string
	oldHandle        Handle
	symbol           Symbol
	symName          string
	start            uint32
	end              uint32
	totalBytes       uint32
	paddingBytes     uint32
	sizeBytes        uint32
	lookaheadBytes   uint32
	readExtra        uint32
	protectedEnd     uint32
	flags            uint32
	childCount       int
	parseState       uint16
	errorCost        uint32
	hasError         bool
	classes          string
	originID         int
	originValid      bool
	originReason     string
	originPos        uint32
	originState      uint16
	originParseID    int
	originSrcRev     string
	newSrcRev        string
	protectedEqual   bool
	protectedDiff    uint32
	sourceMap        string
	lookupCount      int
	gssMatch         bool
	lexMatch         bool
	cfgMatch         bool
	globMatch        bool
	cacheMatch       bool
	exactMatch       bool
	eligible         bool
	bestStage        string
	compareNs        int64
	reuseAttempts    int
	reuseLastReason  string
	originGSSBytes   int
	originLexBytes   int
	originCfgBytes   int
	originGlobBytes  int
	originCacheBytes int
	originGzipBytes  int
}

type sbRelation struct {
	id           int
	parseID      int
	run          string
	originID     int
	handle       Handle
	kind         string
	symbol       Symbol
	symName      string
	paddingBytes uint32
	sizeBytes    uint32
	lookahead    uint32
	state        uint16
	flags        uint32
	childCount   int
	start        uint32
	adopted      bool
}

type sbReuseObs struct {
	parseID    int
	run        string
	handle     Handle
	byteOffset uint32
	totalBytes uint32
	symbol     Symbol
	symName    string
	reason     string
}

type sbParse struct {
	id            int
	run           string
	old           bool
	src           []byte
	srcRev        string
	srcLen        int
	nodesVisited  int
	candsSelected int
	candsSkipped  int
	inlineSkipped int
	origins       int
	relations     int
	captureCount  int
	captureNs     int64
	compareCount  int
	compareNs     int64
	sourceCheckNs int64
	lookups       int
	cpIncomplete  int
	scanStops     int
	finished      bool
	hasError      bool
	reusedNodes   int
	reusedBytes   uint64
	shifts        int
	reductions    int
	lexCalls      int
}

type sbState struct {
	on               bool
	runLabel         string
	parseID          int
	parses           []*sbParse
	parseByID        map[int]*sbParse
	originSeq        int
	origins          []*sbOrigin
	originByID       map[int]*sbOrigin
	handleOrigin     map[Handle]int
	handleExtra      map[Handle]uint32
	subMemo          map[Handle]int
	interner         map[string]int
	nextSubID        int
	kind             string
	pendingOrigin    int
	lastState        uint16
	lastVersion      int
	lastPosition     Length
	lastLastPosition uint32
	lastAdvancePos   uint32
	lastLexPos       uint32
	lastReadExtra    uint32
	curOriginAtPos   map[uint32]int
	originAtPosAll   map[uint32]int
	cands            []*sbCand
	candAtPos        map[uint32][]int
	candsByHandle    map[Handle][]int
	candParse        int
	relations        []sbRelation
	reuseObs         []sbReuseObs
	storedBytes      int
	debugCfg         string
	forkSHA          string
	fixtureSHA       string
	goVersion        string
	goos             string
	goarch           string
	handledAdopted   map[int]map[Handle]bool
}

var sb = sbState{
	parseByID:      map[int]*sbParse{},
	originByID:     map[int]*sbOrigin{},
	handleOrigin:   map[Handle]int{},
	handleExtra:    map[Handle]uint32{},
	subMemo:        map[Handle]int{},
	interner:       map[string]int{},
	candAtPos:      map[uint32][]int{},
	candsByHandle:  map[Handle][]int{},
	curOriginAtPos: map[uint32]int{},
	originAtPosAll: map[uint32]int{},
	handledAdopted: map[int]map[Handle]bool{},
}

// SBReset clears every recorded diagnostic. Call before a diagnostic run.
func SBReset() {
	sb = sbState{
		parseByID:      map[int]*sbParse{},
		originByID:     map[int]*sbOrigin{},
		handleOrigin:   map[Handle]int{},
		handleExtra:    map[Handle]uint32{},
		subMemo:        map[Handle]int{},
		interner:       map[string]int{},
		candAtPos:      map[uint32][]int{},
		candsByHandle:  map[Handle][]int{},
		curOriginAtPos: map[uint32]int{},
		originAtPosAll: map[uint32]int{},
		handledAdopted: map[int]map[Handle]bool{},
	}
}

func SBEnable(on bool)           { sb.on = on; sbOn = on }
func SBSetRunLabel(label string) { sb.runLabel = label }
func SBSetProvenance(fork, fixture, goVersion, goos, goarch string) {
	sb.forkSHA, sb.fixtureSHA, sb.goVersion, sb.goos, sb.goarch = fork, fixture, goVersion, goos, goarch
}
func sbSiteOf(run string) string {
	if i := strings.Index(run, "site"); i >= 0 {
		j := strings.IndexByte(run[i:], '-')
		if j < 0 {
			return run[i:]
		}
		return run[i : i+j]
	}
	if strings.Contains(run, "initial") {
		return "initial"
	}
	return run
}
func sbSetKind(k string)    { sb.kind = k }
func SBMemoryEstimate() int { return sb.storedBytes }

func sbNow() int64 { return time.Now().UnixNano() }

func sbIdent(v any) string {
	if v == nil {
		return "nil"
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Ptr, reflect.Map, reflect.Slice, reflect.Func, reflect.UnsafePointer:
		if rv.IsNil() {
			return "nil:" + rv.Type().String()
		}
		return fmt.Sprintf("%s:%x", rv.Type().String(), rv.Pointer())
	}
	return fmt.Sprintf("%T:%v", v, v)
}

func sbRev(src []byte) string {
	h := sha256.Sum256(src)
	return hex.EncodeToString(h[:8])
}

func sbFnv(s string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(s))
	return h.Sum64()
}

func sbExtBytes(p *Parser, h Handle) []byte {
	if h == 0 {
		return nil
	}
	return p.extState(h)
}

func sbHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return hex.EncodeToString(b)
}

// sbSubID returns an exact structural ID for a subtree using content-addressed
// interning: the key contains every record field and the IDs of all children.
// Equal IDs mean structurally identical subtrees (no hash is used as identity).
func (p *Parser) sbSubID(h Handle) int {
	if h == 0 {
		return 0
	}
	if id, ok := sb.subMemo[h]; ok {
		return id
	}
	var b strings.Builder
	if h&1 != 0 {
		u := uint64(h)
		sym := Symbol((u >> 8) & 0xff)
		st := uint16((u >> 16) & 0xffff)
		padCol := uint32((u >> 32) & 0xff)
		padRow := uint32((u >> 40) & 0xf)
		look := uint32((u >> 44) & 0xf)
		padB := uint32((u >> 48) & 0xff)
		sizeB := uint32((u >> 56) & 0xff)
		var fl uint64
		for _, pair := range []struct{ m, out uint64 }{
			{inlVisible, 1}, {inlNamed, 2}, {inlExtra, 4}, {inlKeyword, 8},
			{inlMissing, 16}, {inlHasChanges, 32}, {inlDependsOnColumn, 64},
		} {
			if u&pair.m != 0 {
				fl |= pair.out
			}
		}
		fmt.Fprintf(&b, "I|s=%d|st=%d|fl=%d|p=%d,%d,%d|z=%d|la=%d", sym, st, fl, padB, padRow, padCol, sizeB, look)
	} else {
		r := p.rec(h)
		fl := uint32(r.flags &^ heapNew)
		var extHex string
		var leafVD, leafNC uint32
		if r.childCount == 0 {
			if r.flags&heapHasExternalTokens != 0 {
				extHex = sbHex(p.extState(h))
			}
		} else {
			leafVD, leafNC = r.visibleDescendantCount, r.namedChildCount
		}
		m := p.recMeta(h)
		fmt.Fprintf(&b, "H|s=%d|st=%d|fl=%d|p=%d,%d,%d|z=%d,%d,%d|la=%d|ec=%d|dp=%d|rd=%d|vc=%d|nc=%d|vd=%d|nvd=%d|nnc=%d|ext=%s|m=%d,%d,%d|k=",
			r.symbol, r.parseState, fl,
			r.padding.bytes, r.padding.row, r.padding.col,
			r.size.bytes, r.size.row, r.size.col,
			r.lookaheadBytes, r.errorCost, r.dynamicPrecedence, r.repeatDepth,
			r.visibleChildCount, r.namedChildCount, leafVD, leafNC, r.namedChildCount,
			extHex, m.productionID, m.firstLeafSymbol, m.firstLeafState)
		if r.childCount > 0 {
			kids := p.children(h)
			for _, c := range kids {
				fmt.Fprintf(&b, "%d,", p.sbSubID(c))
			}
		}
	}
	key := b.String()
	id, ok := sb.interner[key]
	if !ok {
		id = sb.nextSubID + 1
		sb.nextSubID = id
		sb.interner[key] = id
		sb.storedBytes += len(key) + 32
	}
	sb.subMemo[h] = id
	return id
}

func (p *Parser) sbHeadGraph(heads []stackHead) (graph string, links int, paths uint64, summaryCount int) {
	// Assign local node IDs in deterministic DFS order from each head.
	assign := map[int32]int{}
	var order []int32
	var visit func(id int32) int
	visit = func(id int32) int {
		if id < 0 {
			return -1
		}
		if idx, ok := assign[id]; ok {
			return idx
		}
		idx := len(order)
		order = append(order, id)
		assign[id] = idx
		n := &p.nodes[id]
		for i := 0; i < int(n.linkCount); i++ {
			visit(p.nodeLink(id, i).node)
		}
		return idx
	}
	var b strings.Builder
	for i, h := range heads {
		if h.summary != nil {
			summaryCount += len(h.summary)
		}
		fmt.Fprintf(&b, "HEAD%d|st=%d|nd=%d|le=%d|lw=%d|sc=%d|ncl=%d|sum=", i, h.status, int(h.node), h.lastExternal, h.lookaheadWhenPaused, h.streamCursor, h.nodeCountAtLastError)
		for _, e := range h.summary {
			fmt.Fprintf(&b, "%d,%d,%d;", e.position.bytes, e.depth, e.state)
		}
		b.WriteByte('|')
		if h.node >= 0 {
			visit(h.node)
		}
	}
	fmt.Fprintf(&b, "G|n=%d|", len(order))
	for _, id := range order {
		n := &p.nodes[id]
		fmt.Fprintf(&b, "N|st=%d|p=%d,%d,%d|ec=%d|dp=%d|nc=%d|lc=%d|l=", n.state, n.position.bytes, n.position.row, n.position.col, n.errorCost, n.dynPrec, n.nodeCount, n.linkCount)
		links += int(n.linkCount)
		for i := 0; i < int(n.linkCount); i++ {
			l := p.nodeLink(id, i)
			subID := 0
			if l.sub != 0 {
				subID = p.sbSubID(l.sub)
			}
			nextID := -1
			if l.node >= 0 {
				if idx, ok := assign[l.node]; ok {
					nextID = idx
				} else {
					// Should have been visited above; keep deterministic fallback.
					nextID = visit(l.node)
				}
			}
			fmt.Fprintf(&b, "L|sub=%d|pend=%t|next=%d|", subID, l.pending, nextID)
		}
		b.WriteByte(';')
	}
	// Count unique derivation paths per head (memoized over the local graph).
	pm := map[int32]uint64{}
	var countPaths func(id int32) uint64
	countPaths = func(id int32) uint64 {
		if id < 0 {
			return 0
		}
		if v, ok := pm[id]; ok {
			return v
		}
		n := &p.nodes[id]
		if n.linkCount == 0 {
			pm[id] = 1
			return 1
		}
		var sum uint64
		for i := 0; i < int(n.linkCount); i++ {
			sum += countPaths(p.nodeLink(id, i).node)
			if sum > 1_000_000_000 {
				sum = 1_000_000_000
				break
			}
		}
		if sum == 0 {
			sum = 1
		}
		pm[id] = sum
		return sum
	}
	for _, h := range heads {
		if h.node >= 0 {
			paths += countPaths(h.node)
		}
	}
	return b.String(), links, paths, summaryCount
}

func (p *Parser) sbBuildSnap(version int, state uint16, position uint32, lastExternal Handle, lastPosition uint32, capturePoint string) sbOriginSnap {
	var gss, lex, cfg, glob, cache strings.Builder
	headsCopy := p.heads
	g, links, paths, sumCount := p.sbHeadGraph(headsCopy)
	_ = links
	_ = paths
	_ = sumCount
	gss.WriteString(g)

	// lexer / scanner section
	fmt.Fprintf(&lex, "ext=%t|init=%t|stop=%q|sbe=%t|cpi=%d|", p.ext.active, p.ext.inited, p.stop, p.scannedBuiltinEnd, sbCurParseCPI())
	for i := range p.heads {
		h := &p.heads[i]
		ext := sbExtBytes(p, h.lastExternal)
		modeOK := int(p.nodes[h.node].state) < len(p.t.LexModes)
		var ls, els uint16
		if modeOK {
			m := p.t.LexModes[p.nodes[h.node].state]
			ls, els = m.LexState, m.ExternalLexState
		} else {
			ls, els = 0xFFFF, 0xFFFF
		}
		fmt.Fprintf(&lex, "H%d|ext=%s|elen=%d|ls=%d|els=%d|le=%d|lw=%d|", i, sbHex(ext), len(ext), ls, els, h.lastExternal, h.lookaheadWhenPaused)
		if h.lookaheadWhenPaused != 0 {
			fmt.Fprintf(&lex, "lwsub=%d|", p.sbSubID(h.lookaheadWhenPaused))
		}
	}

	// config section
	fmt.Fprintf(&cfg, "tables=%s|scannerType=%T|scannerSet=%t|nodes=%s|scanProvType=%T|streamProvType=%T|",
		sbIdent(p.t), p.scanner, p.scanner != nil, sbIdent(p.nodeTables), p.scanProv, p.streamProv)
	fmt.Fprintf(&cfg, "norm=%t|forceRows=%t|noLinear=%t|shortcut=%t|lenShortcut=%t|reduceCheck=%t|reuseCheck=%t|",
		p.NormNames, p.forceRows, p.noLinear, p.shortcutOn, p.lengthShortcutOn, p.reduceCheck, p.reuseCheck)
	fmt.Fprintf(&cfg, "incRanges=%d[", len(p.includedRanges))
	for _, r := range p.includedRanges {
		fmt.Fprintf(&cfg, "%d,%d,%d,%d,%d,%d;", r.StartByte, r.EndByte, r.StartRow, r.StartCol, r.EndRow, r.EndCol)
	}
	fmt.Fprintf(&cfg, "]|incDiff=%d[", len(p.includedDifferences))
	for _, r := range p.includedDifferences {
		fmt.Fprintf(&cfg, "%d,%d;", r.StartByte, r.EndByte)
	}
	fmt.Fprintf(&cfg, "]|incDiffIdx=%d", p.includedDifferenceIndex)
	if p.includedRanges != nil {
		fmt.Fprintf(&cfg, "|incLexPos=%d,%d,%d|incLexIdx=%d|incLexValid=%t",
			p.includedLexPos.bytes, p.includedLexPos.row, p.includedLexPos.col, p.includedLexIndex, p.includedLexValid)
	} else {
		cfg.WriteString("|incLex=none")
	}

	// global parse-loop section
	fmt.Fprintf(&glob, "finished=%d|hasError=%t|accepts=%d|lastPos=%d|curByte=%d",
		sbFinishedID(p), p.hasError, p.accepts, lastPosition, p.curByte)

	// cache section (pure memoization; diagnostic)
	fmt.Fprintf(&cache, "tok=%d|sym=%d|at=%d|streamCur=%d|extLast=%d|extHex=%s|",
		sbCacheTokID(p), sbCacheTokSym(p), p.cacheAt, p.cacheStreamCursor, p.ext.cacheLast, sbHex(sbExtBytes(p, p.ext.cacheLast)))
	_ = version
	_ = state
	_ = position
	_ = lastExternal
	_ = capturePoint

	gssStr, lexStr, cfgStr, globStr, cacheStr := gss.String(), lex.String(), cfg.String(), glob.String(), cache.String()
	total := len(gssStr) + len(lexStr) + len(cfgStr) + len(globStr) + len(cacheStr)
	return sbOriginSnap{gss: gssStr, lex: lexStr, cfg: cfgStr, glob: globStr, cache: cacheStr, bytes: total}
}

func sbCurParseCPI() int {
	if p := sb.parseByID[sb.parseID]; p != nil {
		return p.cpIncomplete
	}
	return 0
}

func sbFinishedID(p *Parser) int {
	if p.finished == 0 {
		return 0
	}
	return p.sbSubID(p.finished)
}

func sbCacheTokID(p *Parser) int {
	if p.cacheTok == 0 {
		return 0
	}
	return p.sbSubID(p.cacheTok)
}

func sbCacheTokSym(p *Parser) int {
	if p.cacheTok == 0 {
		return 0
	}
	return int(p.symbol(p.cacheTok))
}

func (p *Parser) sbCaptureOrigin(version int, state uint16, position uint32, lastExternal Handle, lastPosition uint32, capturePoint string) int {
	t0 := sbNow()
	snap := p.sbBuildSnap(version, state, position, lastExternal, lastPosition, capturePoint)
	ns := sbNow() - t0
	o := &sbOrigin{
		id:           len(sb.origins) + 1,
		parseID:      sb.parseID,
		run:          sb.runLabel,
		capturePoint: capturePoint,
		version:      version,
		state:        state,
		position:     p.nodes[p.heads[version].node].position,
		lastPosition: lastPosition,
		heads:        len(p.heads),
		extActive:    p.ext.active,
		hasError:     p.hasError,
		srcRev:       sb.parseByID[sb.parseID].srcRev,
		cpIncomplete: sbCurParseCPI(),
		snap:         snap,
		captureNs:    ns,
		storedBytes:  snap.bytes + 256,
	}
	o.position.bytes = position
	// Link/path/summary metrics are expensive to keep separately; extract light counts.
	o.links, o.uniquePaths, o.summaryCount = p.sbQuickMetrics()
	o.stackHash = sbFnv(snap.gss)
	o.stackHashHex = fmt.Sprintf("%016x", o.stackHash)
	var extBytes []byte
	var lookHash string
	if version >= 0 && version < len(p.heads) {
		h := &p.heads[version]
		extBytes = sbExtBytes(p, h.lastExternal)
		if h.lookaheadWhenPaused != 0 {
			o.lookaheadPres = true
			lookHash = fmt.Sprintf("%016x", sbFnv(snap.gss))
		}
		if int(p.nodes[h.node].state) < len(p.t.LexModes) {
			m := p.t.LexModes[p.nodes[h.node].state]
			o.lexState, o.extLexState = m.LexState, m.ExternalLexState
		}
	}
	o.extLen = len(extBytes)
	o.extHash = sbHex(extBytes)
	if len(o.extHash) > 32 {
		o.extHash = o.extHash[:32]
	}
	o.lookaheadHash = lookHash
	o.finished = p.finished != 0
	sb.origins = append(sb.origins, o)
	sb.originByID[o.id] = o
	sb.originAtPosAll[position] = o.id
	if capturePoint == "lex" || capturePoint == "missing" || capturePoint == "error_node_eof" {
		sb.curOriginAtPos[position] = o.id
	}
	sb.storedBytes += o.storedBytes
	if ps := sb.parseByID[sb.parseID]; ps != nil {
		ps.origins++
		ps.captureCount++
		ps.captureNs += ns
	}
	return o.id
}

func (p *Parser) sbQuickMetrics() (links int, paths uint64, sumCount int) {
	for i := range p.heads {
		h := &p.heads[i]
		if h.summary != nil {
			sumCount += len(h.summary)
		}
		if h.node < 0 {
			continue
		}
		seen := map[int32]bool{}
		stack := []int32{h.node}
		for len(stack) > 0 {
			id := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if seen[id] {
				continue
			}
			seen[id] = true
			n := &p.nodes[id]
			links += int(n.linkCount)
			for j := 0; j < int(n.linkCount); j++ {
				stack = append(stack, p.nodeLink(id, j).node)
			}
		}
		paths += uint64(len(seen))
	}
	return
}

func (p *Parser) sbParseBegin(old Handle, src []byte) {
	if !sb.on {
		return
	}
	sb.parseID++
	ps := &sbParse{
		id:     sb.parseID,
		run:    sb.runLabel,
		old:    old != 0,
		src:    append([]byte(nil), src...),
		srcRev: sbRev(src),
		srcLen: len(src),
	}
	sb.parses = append(sb.parses, ps)
	sb.parseByID[ps.id] = ps
	sb.pendingOrigin = 0
	sb.kind = ""
	sb.lastReadExtra = 0
	sb.lastLastPosition = 0
	sb.subMemo = map[Handle]int{}
	sb.candAtPos = map[uint32][]int{}
	sb.candParse = ps.id
	sb.curOriginAtPos = map[uint32]int{}
	sb.handledAdopted[ps.id] = map[Handle]bool{}
	if old != 0 {
		p.sbEnumerateOldTree(old)
	}
}

func (p *Parser) sbParseEnd() {
	if !sb.on {
		return
	}
	ps := sb.parseByID[sb.parseID]
	if ps == nil {
		return
	}
	ps.finished = p.finished != 0
	ps.hasError = p.hasError
	ps.reusedNodes = p.reusedNodes
	ps.reusedBytes = p.reusedBytes
	ps.shifts = p.shifts
	ps.reductions = p.reductions
	ps.lexCalls = p.lexCalls
	// Mark adopted handles of this parse for relation rows.
	if p.finished != 0 {
		seen := sb.handledAdopted[ps.id]
		stack := []Handle{p.finished}
		for len(stack) > 0 {
			h := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if h == 0 || seen[h] {
				continue
			}
			seen[h] = true
			if h&1 == 0 && p.childCount(h) > 0 {
				for _, c := range p.children(h) {
					stack = append(stack, c)
				}
			}
		}
		for i := range sb.relations {
			r := &sb.relations[i]
			if r.parseID == ps.id {
				r.adopted = seen[r.handle]
			}
		}
	}
}

type sbNodeMeta struct {
	sym       Symbol
	padding   uint32
	size      uint32
	total     uint32
	look      uint32
	state     uint16
	flags     uint32
	errorCost uint32
	childCnt  int
	missing   bool
	fragile   bool
	extTok    bool
	hasChg    bool
}

func sbNodeMetaOf(p *Parser, h Handle) sbNodeMeta {
	if h&1 != 0 {
		u := uint64(h)
		m := sbNodeMeta{
			sym:     Symbol((u >> 8) & 0xff),
			state:   uint16((u >> 16) & 0xffff),
			look:    uint32((u >> 44) & 0xf),
			missing: u&inlMissing != 0,
			hasChg:  u&inlHasChanges != 0,
		}
		m.padding = uint32((u >> 48) & 0xff)
		m.size = uint32((u >> 56) & 0xff)
		m.total = m.padding + m.size
		return m
	}
	r := p.rec(h)
	m := sbNodeMeta{
		sym:       r.symbol,
		padding:   r.padding.bytes,
		size:      r.size.bytes,
		look:      r.lookaheadBytes,
		state:     r.parseState,
		flags:     uint32(r.flags &^ heapNew),
		errorCost: r.errorCost,
		childCnt:  int(r.childCount),
		missing:   r.flags&heapMissing != 0,
		fragile:   r.flags&(heapFragileLeft|heapFragileRight) != 0,
		extTok:    r.flags&heapHasExternalTokens != 0,
		hasChg:    r.flags&heapHasChanges != 0,
	}
	m.total = m.padding + m.size
	return m
}

func sbClassList(m sbNodeMeta, top bool, errChildOfTop bool) (string, bool, bool) {
	var parts []string
	var selected bool
	if m.sym == symError {
		parts = append(parts, "error")
		selected = true
	}
	if m.sym == symErrorRepeat {
		parts = append(parts, "error_repeat")
		selected = true
	}
	if m.missing {
		parts = append(parts, "missing")
		selected = true
	}
	if m.fragile {
		parts = append(parts, "fragile")
		selected = true
	}
	if m.extTok {
		parts = append(parts, "external")
		selected = true
	}
	if m.hasChg {
		parts = append(parts, "has_changes")
		selected = true
	}
	if top {
		parts = append(parts, "top_child")
		selected = true
	}
	if errChildOfTop {
		parts = append(parts, "error_child_of_top")
		selected = true
	}
	large := ""
	switch {
	case m.total >= 65536:
		large = "large_64k"
	case m.total >= 16384:
		large = "large_16k"
	case m.total >= 4096:
		large = "large_4k"
	case m.total >= 1024:
		large = "large_1k"
	}
	if large != "" {
		parts = append(parts, large)
		selected = true
	}
	clean := m.sym != symError && m.sym != symErrorRepeat && !m.missing && !m.fragile && !m.hasChg && !m.extTok
	if clean {
		parts = append(parts, "clean")
		if top || m.total >= 1024 {
			selected = true
		}
	}
	return strings.Join(parts, ","), selected, clean
}

func (p *Parser) sbEnumerateOldTree(root Handle) {
	t0 := sbNow()
	ps := sb.parseByID[sb.parseID]
	type item struct {
		h             Handle
		start         uint32
		depth         int
		topChild      bool
		errChildOfTop bool
	}
	stack := []item{{h: root, start: 0, depth: 0}}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if it.h == 0 {
			continue
		}
		ps.nodesVisited++
		if it.h&1 != 0 {
			// Inline subtrees are values, not identities: the same handle occurs
			// at many offsets, so an inline node cannot carry a unique origin.
			// They are not reuse candidates here; internal/ERROR subtrees are heap.
			ps.candsSkipped++
			ps.inlineSkipped++
			continue
		}
		m := sbNodeMetaOf(p, it.h)
		classes, selected, _ := sbClassList(m, it.topChild, it.errChildOfTop)
		if selected {
			ps.candsSelected++
			oID := sb.originAtPosAll[it.start]
			if oID == 0 {
				oID = sb.handleOrigin[it.h]
			}
			o := sb.originByID[oID]
			extra := sb.handleExtra[it.h]
			end := it.start + m.total
			prot := end + m.look + extra
			c := &sbCand{
				id:             len(sb.cands) + 1,
				parseID:        ps.id,
				run:            ps.run,
				oldHandle:      it.h,
				symbol:         m.sym,
				symName:        p.symName(m.sym),
				start:          it.start,
				end:            end,
				totalBytes:     m.total,
				paddingBytes:   m.padding,
				sizeBytes:      m.size,
				lookaheadBytes: m.look,
				readExtra:      extra,
				protectedEnd:   prot,
				flags:          m.flags,
				childCount:     m.childCnt,
				parseState:     m.state,
				errorCost:      m.errorCost,
				hasError:       m.errorCost > 0 || m.sym == symError || m.missing,
				classes:        classes,
			}
			if o != nil {
				c.originID = o.id
				c.originPos = o.position.bytes
				c.originState = o.state
				c.originParseID = o.parseID
				c.originSrcRev = o.srcRev
				c.originGSSBytes = len(o.snap.gss)
				c.originLexBytes = len(o.snap.lex)
				c.originCfgBytes = len(o.snap.cfg)
				c.originGlobBytes = len(o.snap.glob)
				c.originCacheBytes = len(o.snap.cache)
				if o.position.bytes == it.start {
					c.originValid = true
				} else {
					c.originReason = fmt.Sprintf("origin-pos-mismatch:%d!=%d", o.position.bytes, it.start)
				}
			} else {
				c.originReason = "no-origin-record"
			}
			c.newSrcRev = ps.srcRev
			// Protected bytes old vs new source check (same-length coordinates only).
			var oldSrc []byte
			if o != nil {
				if op := sb.parseByID[o.parseID]; op != nil {
					oldSrc = op.src
				}
			}
			if oldSrc == nil || c.originParseID == 0 {
				c.sourceMap = "unknown-old-source"
			} else if len(oldSrc) != len(ps.src) {
				c.sourceMap = "length-diff-unsupported"
			} else if int(prot) > len(ps.src) || int(it.start) > len(ps.src) {
				c.sourceMap = "range-out-of-bounds"
			} else {
				c.sourceMap = "same-length-offset-identity"
				var diff uint32
				a := oldSrc[it.start:prot]
				b := ps.src[it.start:prot]
				for i := range a {
					if a[i] != b[i] {
						diff++
					}
				}
				c.protectedDiff = diff
				c.protectedEqual = diff == 0
			}
			sb.cands = append(sb.cands, c)
			ci := len(sb.cands) - 1
			sb.candAtPos[it.start] = append(sb.candAtPos[it.start], ci)
			sb.candsByHandle[it.h] = append(sb.candsByHandle[it.h], ci)
			sb.storedBytes += 512
		} else {
			ps.candsSkipped++
		}
		if m.childCnt > 0 {
			kids := p.children(it.h)
			// Push children in reverse so traversal order is stable.
			offs := it.start
			childStarts := make([]uint32, len(kids))
			for i, k := range kids {
				childStarts[i] = offs
				km := sbNodeMetaOf(p, k)
				offs += km.total
			}
			for i := len(kids) - 1; i >= 0; i-- {
				k := kids[i]
				if k == 0 {
					continue
				}
				km := sbNodeMetaOf(p, k)
				isTop := it.depth == 0
				isErrChild := it.topChild && km.sym == symError
				stack = append(stack, item{h: k, start: childStarts[i], depth: it.depth + 1, topChild: isTop, errChildOfTop: isErrChild})
			}
		}
	}
	if ps != nil {
		ps.sourceCheckNs += sbNow() - t0
	}
}

func (p *Parser) sbAdvance(version int, allowReuse bool, state uint16, position uint32, lastExternal Handle, lastPosition uint32) {
	if !sb.on {
		return
	}
	sb.lastState, sb.lastVersion = state, version
	if version >= 0 && version < len(p.heads) {
		sb.lastPosition = p.nodes[p.heads[version].node].position
	}
	sb.lastLastPosition = lastPosition
	sb.lastAdvancePos = position
	_ = allowReuse
	_ = lastExternal
	if len(sb.candAtPos[position]) == 0 {
		return
	}
	// Only compare if at least one candidate at this position has no exact match yet.
	need := false
	for _, ci := range sb.candAtPos[position] {
		if ci < len(sb.cands) && !sb.cands[ci].exactMatch {
			need = true
			break
		}
	}
	if !need {
		return
	}
	t0 := sbNow()
	snap := p.sbBuildSnap(version, state, position, lastExternal, lastPosition, "live")
	buildNs := sbNow() - t0
	ps := sb.parseByID[sb.parseID]
	if ps != nil {
		ps.captureCount++
		ps.captureNs += buildNs
	}
	// Group unique origins among unmatched candidates at this position.
	originSeen := map[int]bool{}
	for _, ci := range sb.candAtPos[position] {
		if ci >= len(sb.cands) {
			continue
		}
		c := sb.cands[ci]
		if c.exactMatch || !c.originValid {
			continue
		}
		if originSeen[c.originID] {
			continue
		}
		originSeen[c.originID] = true
		o := sb.originByID[c.originID]
		if o == nil {
			continue
		}
		ct0 := sbNow()
		gssEq := o.snap.gss == snap.gss
		lexEq := o.snap.lex == snap.lex
		cfgEq := o.snap.cfg == snap.cfg
		globEq := o.snap.glob == snap.glob
		cacheEq := o.snap.cache == snap.cache
		if !cfgEq && sb.debugCfg == "" {
			i := 0
			for i < len(o.snap.cfg) && i < len(snap.cfg) && o.snap.cfg[i] == snap.cfg[i] {
				i++
			}
			lo := i - 80
			if lo < 0 {
				lo = 0
			}
			hiOld, hiNew := i+160, i+160
			if hiOld > len(o.snap.cfg) {
				hiOld = len(o.snap.cfg)
			}
			if hiNew > len(snap.cfg) {
				hiNew = len(snap.cfg)
			}
			sb.debugCfg = fmt.Sprintf("origin=%d parse=%d pos=%d state=%d first_diff=%d\nOLD[%d:%d]=%q\nNEW[%d:%d]=%q\nOLD_FULL=%s\nNEW_FULL=%s\n",
				o.id, o.parseID, o.position.bytes, o.state, i, lo, hiOld, o.snap.cfg[lo:hiOld], lo, hiNew, snap.cfg[lo:hiNew], o.snap.cfg, snap.cfg)
		}
		cmpNs := sbNow() - ct0
		if ps != nil {
			ps.compareCount++
			ps.compareNs += cmpNs
			ps.lookups++
		}
		for _, cj := range sb.candAtPos[position] {
			if cj >= len(sb.cands) {
				continue
			}
			cc := sb.cands[cj]
			if cc.originID != c.originID || cc.exactMatch {
				continue
			}
			cc.lookupCount++
			cc.compareNs += cmpNs
			if gssEq {
				cc.gssMatch = true
			}
			if lexEq {
				cc.lexMatch = true
			}
			if cfgEq {
				cc.cfgMatch = true
			}
			if globEq {
				cc.globMatch = true
			}
			if cacheEq {
				cc.cacheMatch = true
			}
			if gssEq && lexEq && cfgEq && globEq && cc.protectedEqual {
				cc.exactMatch = true
				cc.eligible = true
			}
			cc.bestStage = sbBestStage(cc)
		}
	}
}

func sbBestStage(c *sbCand) string {
	switch {
	case !c.originValid:
		return "origin_invalid"
	case c.exactMatch:
		return "eligible"
	case c.gssMatch && c.lexMatch && c.cfgMatch && c.globMatch && !c.protectedEqual:
		return "protected_bytes_differ"
	case c.gssMatch && c.lexMatch && c.cfgMatch && !c.globMatch:
		return "global_diff"
	case c.gssMatch && c.lexMatch && !c.cfgMatch:
		return "config_diff"
	case c.gssMatch && !c.lexMatch:
		return "lexer_scanner_diff"
	case c.lookupCount == 0:
		return "not_reached"
	default:
		return "gss_diff"
	}
}

func (p *Parser) sbBeforeLex(version int, state uint16, position uint32, lastExternal Handle, lastPosition uint32) {
	if !sb.on {
		return
	}
	sbSetKind("lex")
	sb.lastReadExtra = 0
	sb.lastLexPos = position
	// The origin checkpoint is at the parser position before consuming the token.
	// p.nodes[p.heads[version].node].position carries row/col; the previous
	// advance snapshot already has the same state.
	id := p.sbCaptureOrigin(version, state, position, lastExternal, lastPosition, "lex")
	sb.pendingOrigin = id
}

func (p *Parser) sbAfterLex(lookahead Handle) {
	if !sb.on {
		return
	}
	if lookahead == 0 {
		sb.pendingOrigin = 0
	}
}

func (p *Parser) sbPendingOriginFromHead(version int, state uint16, position Length, capturePoint string) {
	if !sb.on {
		return
	}
	if version < 0 || version >= len(p.heads) {
		return
	}
	lastExt := p.heads[version].lastExternal
	id := p.sbCaptureOrigin(version, state, position.bytes, lastExt, sb.lastLastPosition, capturePoint)
	sb.pendingOrigin = id
	sbSetKind(capturePoint)
}

func (p *Parser) sbLeafCreated(h Handle, sym Symbol, padding, size Length, lookahead uint32, state uint16, keyword, external, dependsOnColumn bool) {
	if !sb.on {
		return
	}
	kind := sb.kind
	if kind == "" {
		switch {
		case sym == symError:
			kind = "error_leaf"
		case p.missing(h):
			kind = "missing"
		default:
			kind = "leaf"
		}
	}
	sb.kind = ""
	oID := sb.pendingOrigin
	if oID == 0 {
		version := sb.lastVersion
		if version < 0 || version >= len(p.heads) {
			version = 0
		}
		if len(p.heads) > 0 {
			oID = p.sbCaptureOrigin(version, state, sb.lastPosition.bytes, p.heads[version].lastExternal, sb.lastLastPosition, "leaf_fallback")
		}
	}
	sb.pendingOrigin = 0
	if oID != 0 {
		sb.handleOrigin[h] = oID
	}
	extra := sb.lastReadExtra
	sb.handleExtra[h] = extra
	_ = padding
	_ = size
	_ = lookahead
	_ = keyword
	_ = external
	_ = dependsOnColumn
	start := sb.lastLexPos
	if o := sb.originByID[oID]; o != nil {
		start = o.position.bytes
	}
	var relFlags uint32
	if h&1 != 0 {
		relFlags = uint32(uint64(h) & 0x3f)
	} else {
		relFlags = uint32(p.rec(h).flags &^ heapNew)
	}
	r := sbRelation{
		id:           len(sb.relations) + 1,
		parseID:      sb.parseID,
		run:          sb.runLabel,
		originID:     oID,
		handle:       h,
		kind:         kind,
		symbol:       sym,
		symName:      p.symName(sym),
		paddingBytes: padding.bytes,
		sizeBytes:    size.bytes,
		lookahead:    lookahead,
		state:        state,
		flags:        relFlags,
		start:        start,
	}
	sb.relations = append(sb.relations, r)
	sb.storedBytes += 96
	if ps := sb.parseByID[sb.parseID]; ps != nil {
		ps.relations++
	}
}

func (p *Parser) sbNodeCreated(h Handle, sym Symbol, children []Handle, productionID uint16) {
	if !sb.on {
		return
	}
	kind := sb.kind
	if kind == "" {
		switch {
		case sym == symError:
			kind = "error_node"
		case sym == symErrorRepeat:
			kind = "error_repeat"
		default:
			kind = "node"
		}
	}
	sb.kind = ""
	oID := 0
	var sum uint32
	for _, c := range children {
		sum += p.totalSize(c).bytes
	}
	start := sb.lastAdvancePos
	if sum <= start {
		start -= sum
	} else {
		start = 0
	}
	if len(children) == 0 && sb.pendingOrigin != 0 {
		oID = sb.pendingOrigin
		sb.pendingOrigin = 0
	}
	if oID == 0 {
		oID = sb.curOriginAtPos[start]
	}
	if oID == 0 && len(children) > 0 && children[0]&1 == 0 {
		oID = sb.handleOrigin[children[0]]
	}
	if oID == 0 {
		oID = sb.originAtPosAll[start]
	}
	if oID == 0 {
		version := sb.lastVersion
		if version < 0 || version >= len(p.heads) {
			version = 0
		}
		if len(p.heads) > 0 {
			oID = p.sbCaptureOrigin(version, p.nodes[p.heads[version].node].state, p.nodes[p.heads[version].node].position.bytes, p.heads[version].lastExternal, sb.lastLastPosition, "node_empty_current")
		}
	}
	if oID != 0 {
		sb.handleOrigin[h] = oID
	}
	var extra uint32
	for _, c := range children {
		if e := sb.handleExtra[c]; e > extra {
			extra = e
		}
	}
	sb.handleExtra[h] = extra
	m := sbNodeMetaOf(p, h)
	r := sbRelation{
		id:           len(sb.relations) + 1,
		parseID:      sb.parseID,
		run:          sb.runLabel,
		originID:     oID,
		handle:       h,
		kind:         kind,
		symbol:       sym,
		symName:      p.symName(sym),
		paddingBytes: m.padding,
		sizeBytes:    m.size,
		lookahead:    m.look,
		state:        m.state,
		flags:        m.flags,
		childCount:   len(children),
	}
	if o := sb.originByID[oID]; o != nil {
		r.start = start
	} else {
		r.start = start
	}
	sb.relations = append(sb.relations, r)
	sb.storedBytes += 96
	if ps := sb.parseByID[sb.parseID]; ps != nil {
		ps.relations++
	}
	_ = productionID
}

func (p *Parser) sbReuseObserve(version int, h Handle, sym Symbol, byteOffset, totalBytes uint32, reason string) {
	if !sb.on {
		return
	}
	obs := sbReuseObs{
		parseID:    sb.parseID,
		run:        sb.runLabel,
		handle:     h,
		byteOffset: byteOffset,
		totalBytes: totalBytes,
		symbol:     sym,
		symName:    p.symName(sym),
		reason:     reason,
	}
	sb.reuseObs = append(sb.reuseObs, obs)
	sb.storedBytes += 64
	if idxs := sb.candsByHandle[h]; len(idxs) > 0 {
		for _, ci := range idxs {
			c := sb.cands[ci]
			if c.parseID == sb.parseID {
				c.reuseAttempts++
				c.reuseLastReason = reason
			}
		}
	}
	_ = version
}

func (p *Parser) sbScanResult(cpIncomplete bool, stop string) {
	if !sb.on {
		return
	}
	ps := sb.parseByID[sb.parseID]
	if ps == nil {
		return
	}
	if cpIncomplete {
		ps.cpIncomplete++
	}
	if stop != "" {
		ps.scanStops++
	}
}

func (p *Parser) sbSetReadExtra(extra uint32) {
	if sb.on {
		sb.lastReadExtra = extra
	}
}

func sbGzipLen(s string) int {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Len()
}

func sbProvPrefix(run string) []string {
	return []string{sb.forkSHA, sb.fixtureSHA, sb.goVersion, sb.goos, sb.goarch, sbSiteOf(run)}
}
func sbProvHeader() []string {
	return []string{"fork_sha", "fixture_sha", "go_version", "goos", "goarch", "site"}
}

func SBDumpOrigins(w io.Writer) {
	cols := append(sbProvHeader(), []string{
		"origin_id", "parse_id", "run", "capture_point", "version", "lr_state", "pos_bytes", "pos_row", "pos_col", "last_position",
		"heads", "links", "unique_paths", "summary_count", "stack_hash", "ext_active", "ext_len", "ext_hash",
		"lex_state", "ext_lex_state", "lookahead_present", "has_error", "finished", "src_rev", "cp_incomplete",
		"gss_bytes", "lex_bytes", "cfg_bytes", "glob_bytes", "cache_bytes", "stored_bytes", "capture_ns",
	}...)
	fmt.Fprintln(w, strings.Join(cols, "	"))
	for _, o := range sb.origins {
		row := append(sbProvPrefix(o.run), []string{
			fmt.Sprint(o.id), fmt.Sprint(o.parseID), o.run, o.capturePoint, fmt.Sprint(o.version), fmt.Sprint(o.state),
			fmt.Sprint(o.position.bytes), fmt.Sprint(o.position.row), fmt.Sprint(o.position.col), fmt.Sprint(o.lastPosition),
			fmt.Sprint(o.heads), fmt.Sprint(o.links), fmt.Sprint(o.uniquePaths), fmt.Sprint(o.summaryCount), o.stackHashHex,
			fmt.Sprint(o.extActive), fmt.Sprint(o.extLen), o.extHash, fmt.Sprint(o.lexState), fmt.Sprint(o.extLexState),
			fmt.Sprint(o.lookaheadPres), fmt.Sprint(o.hasError), fmt.Sprint(o.finished), o.srcRev, fmt.Sprint(o.cpIncomplete),
			fmt.Sprint(len(o.snap.gss)), fmt.Sprint(len(o.snap.lex)), fmt.Sprint(len(o.snap.cfg)), fmt.Sprint(len(o.snap.glob)), fmt.Sprint(len(o.snap.cache)),
			fmt.Sprint(o.storedBytes), fmt.Sprint(o.captureNs),
		}...)
		fmt.Fprintln(w, strings.Join(row, "	"))
	}
}

func SBDumpCandidates(w io.Writer) {
	cols := append(sbProvHeader(), []string{
		"candidate_id", "parse_id", "run", "handle", "symbol", "symbol_id", "start", "end", "total_bytes", "padding_bytes", "size_bytes",
		"lookahead_bytes", "read_dependency_extra", "protected_end", "flags", "child_count", "parse_state", "error_cost", "has_error", "classes",
		"origin_id", "origin_valid", "origin_reason", "origin_pos", "origin_state", "origin_parse_id", "origin_capture_point",
		"old_source_rev", "new_source_rev", "source_map", "protected_bytes_equal", "protected_diff_bytes",
		"lookup_count", "gss_exact_match", "lexer_scanner_exact_match", "config_exact_match", "global_exact_match", "cache_exact_match",
		"exact_match", "eligible", "best_stage", "compare_ns", "reuse_attempts", "reuse_last_reason",
		"origin_gss_bytes", "origin_lex_bytes", "origin_cfg_bytes", "origin_glob_bytes", "origin_cache_bytes", "origin_bytes_total", "origin_gzip_bytes",
		"origin_stack_hash", "origin_heads", "origin_links", "origin_unique_paths", "origin_summary_count", "origin_ext_len", "origin_ext_hash",
		"origin_lex_state", "origin_ext_lex_state", "origin_lookahead_present", "origin_cp_incomplete", "origin_capture_ns",
	}...)
	fmt.Fprintln(w, strings.Join(cols, "	"))
	gzipCache := map[int]int{}
	for _, c := range sb.cands {
		o := sb.originByID[c.originID]
		var stackHash string
		var oHeads, oLinks int
		var oPaths uint64
		var oSum, oExtLen, oLexState, oExtLexState, oCP, oCapNs int
		var oExtHash string
		var oLook bool
		if o != nil {
			stackHash = o.stackHashHex
			oHeads, oLinks, oPaths, oSum = o.heads, o.links, o.uniquePaths, o.summaryCount
			oExtLen, oExtHash = o.extLen, o.extHash
			oLexState, oExtLexState = int(o.lexState), int(o.extLexState)
			oLook = o.lookaheadPres
			oCP = o.cpIncomplete
			oCapNs = int(o.captureNs)
			if c.exactMatch {
				if _, ok := gzipCache[c.originID]; !ok {
					all := o.snap.gss + "\x00" + o.snap.lex + "\x00" + o.snap.cfg + "\x00" + o.snap.glob + "\x00" + o.snap.cache
					gzipCache[c.originID] = sbGzipLen(all)
				}
				c.originGzipBytes = gzipCache[c.originID]
			}
		}
		row := []string{
			fmt.Sprint(c.id), fmt.Sprint(c.parseID), c.run, fmt.Sprintf("%x", uint64(c.oldHandle)), c.symName, fmt.Sprint(c.symbol),
			fmt.Sprint(c.start), fmt.Sprint(c.end), fmt.Sprint(c.totalBytes), fmt.Sprint(c.paddingBytes), fmt.Sprint(c.sizeBytes),
			fmt.Sprint(c.lookaheadBytes), fmt.Sprint(c.readExtra), fmt.Sprint(c.protectedEnd), fmt.Sprint(c.flags), fmt.Sprint(c.childCount),
			fmt.Sprint(c.parseState), fmt.Sprint(c.errorCost), fmt.Sprint(c.hasError), c.classes,
			fmt.Sprint(c.originID), fmt.Sprint(c.originValid), c.originReason, fmt.Sprint(c.originPos), fmt.Sprint(c.originState), fmt.Sprint(c.originParseID), "",
			c.originSrcRev, c.newSrcRev, c.sourceMap, fmt.Sprint(c.protectedEqual), fmt.Sprint(c.protectedDiff),
			fmt.Sprint(c.lookupCount), fmt.Sprint(c.gssMatch), fmt.Sprint(c.lexMatch), fmt.Sprint(c.cfgMatch), fmt.Sprint(c.globMatch), fmt.Sprint(c.cacheMatch),
			fmt.Sprint(c.exactMatch), fmt.Sprint(c.eligible), c.bestStage, fmt.Sprint(c.compareNs), fmt.Sprint(c.reuseAttempts), c.reuseLastReason,
			fmt.Sprint(c.originGSSBytes), fmt.Sprint(c.originLexBytes), fmt.Sprint(c.originCfgBytes), fmt.Sprint(c.originGlobBytes), fmt.Sprint(c.originCacheBytes),
			fmt.Sprint(c.originGSSBytes + c.originLexBytes + c.originCfgBytes + c.originGlobBytes + c.originCacheBytes), fmt.Sprint(c.originGzipBytes),
			stackHash, fmt.Sprint(oHeads), fmt.Sprint(oLinks), fmt.Sprint(oPaths), fmt.Sprint(oSum), fmt.Sprint(oExtLen), oExtHash,
			fmt.Sprint(oLexState), fmt.Sprint(oExtLexState), fmt.Sprint(oLook), fmt.Sprint(oCP), fmt.Sprint(oCapNs),
		}
		if o != nil {
			row[27] = o.capturePoint
		}
		row = append(sbProvPrefix(c.run), row...)
		fmt.Fprintln(w, strings.Join(row, "	"))
	}
}

func SBDumpRelations(w io.Writer) {
	cols := append(sbProvHeader(), []string{
		"relation_id", "parse_id", "run", "origin_id", "handle", "kind", "symbol", "symbol_id", "start", "padding_bytes", "size_bytes",
		"lookahead_bytes", "state", "flags", "child_count", "adopted",
	}...)
	fmt.Fprintln(w, strings.Join(cols, "	"))
	for _, r := range sb.relations {
		row := append(sbProvPrefix(r.run), []string{
			fmt.Sprint(r.id), fmt.Sprint(r.parseID), r.run, fmt.Sprint(r.originID), fmt.Sprintf("%x", uint64(r.handle)), r.kind,
			r.symName, fmt.Sprint(r.symbol), fmt.Sprint(r.start), fmt.Sprint(r.paddingBytes), fmt.Sprint(r.sizeBytes),
			fmt.Sprint(r.lookahead), fmt.Sprint(r.state), fmt.Sprint(r.flags), fmt.Sprint(r.childCount), fmt.Sprint(r.adopted),
		}...)
		fmt.Fprintln(w, strings.Join(row, "	"))
	}
}

func SBDumpReuseAttempts(w io.Writer) {
	cols := append(sbProvHeader(), []string{
		"parse_id", "run", "handle", "position", "symbol", "symbol_id", "total_bytes", "reason",
	}...)
	fmt.Fprintln(w, strings.Join(cols, "	"))
	for _, o := range sb.reuseObs {
		row := append(sbProvPrefix(o.run), []string{
			fmt.Sprint(o.parseID), o.run, fmt.Sprintf("%x", uint64(o.handle)), fmt.Sprint(o.byteOffset), o.symName, fmt.Sprint(o.symbol),
			fmt.Sprint(o.totalBytes), o.reason,
		}...)
		fmt.Fprintln(w, strings.Join(row, "	"))
	}
}

func SBDumpDebug(w io.Writer) {
	if sb.debugCfg == "" {
		fmt.Fprintln(w, "no config difference captured")
		return
	}
	fmt.Fprint(w, sb.debugCfg)
}

func sbUnionBytes(rs []*sbCand, exactOnly bool) (total uint64, ranges int) {
	type iv struct{ s, e uint32 }
	var xs []iv
	seen := map[iv]bool{}
	for _, c := range rs {
		if exactOnly && !c.exactMatch {
			continue
		}
		if c.end <= c.start {
			continue
		}
		k := iv{c.start, c.end}
		if seen[k] {
			continue
		}
		seen[k] = true
		xs = append(xs, k)
	}
	sort.Slice(xs, func(i, j int) bool { return xs[i].s < xs[j].s || (xs[i].s == xs[j].s && xs[i].e < xs[j].e) })
	var curS, curE uint32
	have := false
	for _, x := range xs {
		if !have {
			curS, curE, have = x.s, x.e, true
			continue
		}
		if x.s <= curE {
			if x.e > curE {
				curE = x.e
			}
			continue
		}
		total += uint64(curE - curS)
		curS, curE = x.s, x.e
	}
	if have {
		total += uint64(curE - curS)
	}
	return total, len(xs)
}

func SBDumpSummary(w io.Writer) {
	for _, ps := range sb.parses {
		var candSel, candExact, candEligible, candOriginValid, candProtEq int
		var bytesSel, bytesExact, bytesEligible uint64
		var gssN, lexN, cfgN, globN, sentinel int
		var parseCands []*sbCand
		originsExact := map[int]bool{}
		for _, c := range sb.cands {
			if c.parseID != ps.id {
				continue
			}
			parseCands = append(parseCands, c)
			candSel++
			bytesSel += uint64(c.totalBytes)
			if c.originValid {
				candOriginValid++
			}
			if c.protectedEqual {
				candProtEq++
			}
			if c.gssMatch && c.lookupCount > 0 {
				gssN++
			}
			if c.lexMatch && c.lookupCount > 0 {
				lexN++
			}
			if c.cfgMatch && c.lookupCount > 0 {
				cfgN++
			}
			if c.globMatch && c.lookupCount > 0 {
				globN++
			}
			if c.exactMatch {
				candExact++
				bytesExact += uint64(c.totalBytes)
				originsExact[c.originID] = true
			}
			if c.eligible {
				candEligible++
				bytesEligible += uint64(c.totalBytes)
			}
			_ = sentinel
		}
		exactUnion, exactRanges := sbUnionBytes(parseCands, true)
		fmt.Fprintf(w, "SBPARSE parse_id=%d run=%s old=%t src_len=%d src_rev=%s nodes_visited=%d candidates_selected=%d candidates_skipped=%d inline_skipped=%d origins=%d relations=%d capture_count=%d capture_ns=%d compare_count=%d compare_ns=%d lookup_count=%d source_check_ns=%d cp_incomplete=%d scan_stops=%d shifts=%d reductions=%d lex_calls=%d reused_nodes=%d reused_bytes=%d finished=%t has_error=%t\n",
			ps.id, ps.run, ps.old, ps.srcLen, ps.srcRev, ps.nodesVisited, ps.candsSelected, ps.candsSkipped, ps.inlineSkipped, ps.origins, ps.relations,
			ps.captureCount, ps.captureNs, ps.compareCount, ps.compareNs, ps.lookups, ps.sourceCheckNs, ps.cpIncomplete, ps.scanStops,
			ps.shifts, ps.reductions, ps.lexCalls, ps.reusedNodes, ps.reusedBytes, ps.finished, ps.hasError)
		fmt.Fprintf(w, "SBCAND_SUMMARY parse_id=%d run=%s candidates=%d candidate_bytes=%d origin_valid=%d protected_equal=%d gss_match=%d lexer_scanner_match=%d config_match=%d global_match=%d exact_match=%d exact_sum_bytes=%d exact_union_bytes=%d exact_distinct_ranges=%d exact_distinct_origins=%d eligible=%d eligible_sum_bytes=%d\n",
			ps.id, ps.run, candSel, bytesSel, candOriginValid, candProtEq, gssN, lexN, cfgN, globN, candExact, bytesExact, exactUnion, exactRanges, len(originsExact), candEligible, bytesEligible)
	}
	// Global aggregate.
	var cN, eN, elN int
	var bN, beN, belN uint64
	for _, c := range sb.cands {
		cN++
		bN += uint64(c.totalBytes)
		if c.exactMatch {
			eN++
			beN += uint64(c.totalBytes)
		}
		if c.eligible {
			elN++
			belN += uint64(c.totalBytes)
		}
	}
	fmt.Fprintf(w, "SBTOTAL parses=%d origins=%d relations=%d candidates=%d candidate_bytes=%d exact_match=%d exact_bytes=%d eligible=%d eligible_bytes=%d reuse_observations=%d stored_bytes_estimate=%d interner_entries=%d\n",
		len(sb.parses), len(sb.origins), len(sb.relations), cN, bN, eN, beN, elN, belN, len(sb.reuseObs), sb.storedBytes, len(sb.interner))
}

// keep sort imported for deterministic map-free reports added later
var _ = sort.Ints
