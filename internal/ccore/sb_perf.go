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
	// Position-set comparison: every pre-existing origin at the same start
	// position is compared against the live snapshot. posExact is an upper
	// bound over that set, not a single selected origin.
	posExact               bool
	posMatchCount          int
	posOriginTried         int
	posSemanticMatches     int
	posExactOriginID       int
	posExactOriginParseID  int
	posProtectedEqual      bool
	posGSS, posLex, posCfg bool
	posGlob, posCache      bool
	// Strict creation-event association: candidate heap handle is joined to
	// a relation row (same handle, symbol, start, earlier parse, adopted, and
	// the same per-slot allocation generation) and that relation's origin.
	// Ambiguous, missing, stale-generation, or unknown-generation links are
	// not exact.
	strictStatus          string
	strictOriginID        int
	strictRelParseID      int
	strictExact           bool
	strictProtectedEqual  bool
	strictGSS, strictLex  bool
	strictCfg, strictGlob bool
	strictCache           bool
	strictCandGen         uint64
	strictRelGen          uint64
	strictGenMismatch     bool
	strictUnknown         bool
	strictNonAdopted      bool
}

type sbPosRel struct {
	candID         int
	parseID        int
	symbol         Symbol
	symName        string
	start          uint32
	end            uint32
	originID       int
	originParseID  int
	originPos      uint32
	originState    uint16
	protectedEqual bool
	protectedDiff  uint32
	sourceMap      string
	gss, lex       bool
	cfg, glob      bool
	cache          bool
	strict         bool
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
	slotGen      uint64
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
	originsAtPos     map[uint32][]int
	relByHandle      map[Handle][]int
	slotGen          map[uint32]uint64
	slotSeq          uint64
	posRels          []sbPosRel
	posRelSeen       map[string]bool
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
	originsAtPos:   map[uint32][]int{},
	relByHandle:    map[Handle][]int{},
	slotGen:        map[uint32]uint64{},
	posRelSeen:     map[string]bool{},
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
		originsAtPos:   map[uint32][]int{},
		relByHandle:    map[Handle][]int{},
		slotGen:        map[uint32]uint64{},
		posRelSeen:     map[string]bool{},
		handledAdopted: map[int]map[Handle]bool{},
	}
}

func SBEnable(on bool) { sb.on = on; sbOn = on }

// sbSlotAllocated advances the allocation generation of a heap record slot.
// It is called from Store.claim and Store.claimEdit, which cover fresh claims,
// free-list reuse, editor.addRec/addEdit, setExtra, setSymbol, copyHeapLeaf,
// shortcut rebuilds and Tree.Edit copies. Inline handles have no slot and keep
// generation 0 (unknown).
func sbSlotAllocated(h Handle) {
	if !sb.on || h&1 != 0 {
		return
	}
	sb.slotSeq++
	sb.slotGen[uint32(h>>1)] = sb.slotSeq
}

func sbSlotGeneration(h Handle) uint64 {
	if h&1 != 0 {
		return 0
	}
	return sb.slotGen[uint32(h>>1)]
}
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
	sb.originsAtPos[position] = append(sb.originsAtPos[position], o.id)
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

func (sb *sbState) sbResolveStrict(c *sbCand, h Handle, sym Symbol, start uint32) {
	c.strictStatus = "strict-no-link"
	gen := sbSlotGeneration(h)
	c.strictCandGen = gen
	if gen == 0 {
		c.strictStatus = "strict-unknown"
		c.strictUnknown = true
		return
	}
	type key struct {
		parseID  int
		originID int
	}
	seen := map[key]bool{}
	var rels []sbRelation
	sawUnknown := false
	for _, ri := range sb.relByHandle[h] {
		if ri < 0 || ri >= len(sb.relations) {
			continue
		}
		r := sb.relations[ri]
		if r.parseID >= c.parseID || r.symbol != sym || r.start != start {
			continue
		}
		o := sb.originByID[r.originID]
		if o == nil || o.parseID != r.parseID || o.position.bytes != start {
			continue
		}
		if !r.adopted {
			c.strictNonAdopted = true
			continue
		}
		if r.slotGen == 0 {
			sawUnknown = true
			continue
		}
		if r.slotGen != gen {
			c.strictGenMismatch = true
			continue
		}
		k := key{r.parseID, r.originID}
		if seen[k] {
			continue
		}
		seen[k] = true
		rels = append(rels, r)
	}
	switch len(rels) {
	case 0:
		if sawUnknown {
			c.strictStatus = "strict-unknown"
			c.strictUnknown = true
		}
		return
	case 1:
		c.strictStatus = "strict-unique"
		c.strictOriginID = rels[0].originID
		c.strictRelParseID = rels[0].parseID
		c.strictRelGen = rels[0].slotGen
	default:
		c.strictStatus = "strict-ambiguous"
	}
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
			sb.sbResolveStrict(c, it.h, m.sym, it.start)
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

func sbProtCompare(c *sbCand, o *sbOrigin, curSrc []byte) (bool, uint32, string) {
	op := sb.parseByID[o.parseID]
	if op == nil || op.src == nil {
		return false, 0, "unknown-old-source"
	}
	if len(op.src) != len(curSrc) {
		return false, 0, "length-diff-unsupported"
	}
	if int(c.protectedEnd) > len(curSrc) || int(c.start) > len(curSrc) {
		return false, 0, "range-out-of-bounds"
	}
	var diff uint32
	a := op.src[c.start:c.protectedEnd]
	b := curSrc[c.start:c.protectedEnd]
	for i := range a {
		if a[i] != b[i] {
			diff++
		}
	}
	return diff == 0, diff, "same-length-offset-identity"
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
	cidx := sb.candAtPos[position]
	if len(cidx) == 0 {
		return
	}
	need := false
	for _, ci := range cidx {
		if ci < 0 || ci >= len(sb.cands) {
			continue
		}
		c := sb.cands[ci]
		if !c.exactMatch || !c.posExact || (c.strictStatus == "strict-unique" && !c.strictExact) {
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
	// Every pre-existing origin at this start position is a candidate
	// checkpoint. Compare each snapshot once per live advance; candidate rows
	// keep every matching origin (many-to-many), not only the last position key.
	var oids []int
	for _, oid := range sb.originsAtPos[position] {
		o := sb.originByID[oid]
		if o == nil || o.parseID >= sb.parseID {
			continue
		}
		oids = append(oids, oid)
	}
	type cmpRes struct {
		gss, lex, cfg, glob, cache bool
	}
	cmps := make(map[int]cmpRes, len(oids))
	for _, oid := range oids {
		o := sb.originByID[oid]
		if o == nil {
			continue
		}
		ct0 := sbNow()
		cr := cmpRes{
			gss:   o.snap.gss == snap.gss,
			lex:   o.snap.lex == snap.lex,
			cfg:   o.snap.cfg == snap.cfg,
			glob:  o.snap.glob == snap.glob,
			cache: o.snap.cache == snap.cache,
		}
		cmpNs := sbNow() - ct0
		if ps != nil {
			ps.compareCount++
			ps.compareNs += cmpNs
			ps.lookups++
		}
		cmps[oid] = cr
	}
	for _, ci := range cidx {
		if ci < 0 || ci >= len(sb.cands) {
			continue
		}
		c := sb.cands[ci]
		// Selected-origin exact: preserved as the original position-key
		// observation (one chosen origin per candidate).
		if !c.exactMatch {
			if cr, ok := cmps[c.originID]; ok {
				c.lookupCount++
				if cr.gss {
					c.gssMatch = true
				}
				if cr.lex {
					c.lexMatch = true
				}
				if cr.cfg {
					c.cfgMatch = true
				}
				if cr.glob {
					c.globMatch = true
				}
				if cr.cache {
					c.cacheMatch = true
				}
				if cr.gss && cr.lex && cr.cfg && cr.glob && c.protectedEqual {
					c.exactMatch = true
					c.eligible = true
				}
				c.bestStage = sbBestStage(c)
			}
		}
		// Strict creation-event association: only a unique relation link to a
		// pre-existing origin at the candidate's start position is evaluated.
		if c.strictStatus == "strict-unique" && !c.strictExact {
			if cr, ok := cmps[c.strictOriginID]; ok {
				o := sb.originByID[c.strictOriginID]
				if o != nil {
					eq, _, _ := sbProtCompare(c, o, ps.src)
					c.strictProtectedEqual = eq
					if cr.gss {
						c.strictGSS = true
					}
					if cr.lex {
						c.strictLex = true
					}
					if cr.cfg {
						c.strictCfg = true
					}
					if cr.glob {
						c.strictGlob = true
					}
					if cr.cache {
						c.strictCache = true
					}
					if cr.gss && cr.lex && cr.cfg && cr.glob && eq {
						c.strictExact = true
					}
				}
			}
		}
		// Position-set upper bound: compare against every pre-existing origin
		// at this start position and retain every exact (candidate, origin)
		// relation observed on the live snapshot where this candidate first
		// obtained an exact witness. Candidate existence/bytes union only need
		// one witness, so later live advances skip this candidate; the relation
		// TSV is therefore deliberately first-witness scope, not all-live-pair
		// cardinality.
		if !c.posExact {
			c.posOriginTried = len(oids)
			c.posSemanticMatches = 0
			for _, oid := range oids {
				cr, ok := cmps[oid]
				if !ok {
					continue
				}
				if cr.gss {
					c.posGSS = true
				}
				if cr.lex {
					c.posLex = true
				}
				if cr.cfg {
					c.posCfg = true
				}
				if cr.glob {
					c.posGlob = true
				}
				if cr.cache {
					c.posCache = true
				}
				if !(cr.gss && cr.lex && cr.cfg && cr.glob) {
					continue
				}
				c.posSemanticMatches++
				o := sb.originByID[oid]
				if o == nil {
					continue
				}
				eq, diff, srcMap := sbProtCompare(c, o, ps.src)
				if !eq {
					continue
				}
				c.posExact = true
				c.posProtectedEqual = true
				c.posMatchCount++
				if c.posExactOriginID == 0 {
					c.posExactOriginID = oid
					c.posExactOriginParseID = o.parseID
				}
				key := fmt.Sprintf("%d:%d:%d", c.parseID, c.id, oid)
				if !sb.posRelSeen[key] {
					sb.posRelSeen[key] = true
					sb.posRels = append(sb.posRels, sbPosRel{
						candID: c.id, parseID: c.parseID, symbol: c.symbol, symName: c.symName,
						start: c.start, end: c.end, originID: oid, originParseID: o.parseID,
						originPos: o.position.bytes, originState: o.state,
						protectedEqual: eq, protectedDiff: diff, sourceMap: srcMap,
						gss: cr.gss, lex: cr.lex, cfg: cr.cfg, glob: cr.glob, cache: cr.cache,
						strict: oid == c.strictOriginID,
					})
				}
			}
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
		slotGen:      sbSlotGeneration(h),
	}
	sb.relations = append(sb.relations, r)
	sb.relByHandle[h] = append(sb.relByHandle[h], len(sb.relations)-1)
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
	r.slotGen = sbSlotGeneration(h)
	sb.relations = append(sb.relations, r)
	sb.relByHandle[h] = append(sb.relByHandle[h], len(sb.relations)-1)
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
		"strict_status", "strict_origin_id", "strict_rel_parse_id", "strict_exact", "strict_protected_equal",
		"strict_gss_match", "strict_lex_match", "strict_cfg_match", "strict_glob_match", "strict_cache_match",
		"strict_candidate_generation", "strict_relation_generation", "strict_generation_match",
		"strict_unknown", "strict_generation_mismatch", "strict_non_adopted",
		"pos_exact", "pos_match_count", "pos_origin_tried", "pos_semantic_matches", "pos_exact_origin_id", "pos_exact_origin_parse_id",
		"pos_protected_equal", "pos_gss_match", "pos_lex_match", "pos_cfg_match", "pos_glob_match", "pos_cache_match",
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
			c.strictStatus, fmt.Sprint(c.strictOriginID), fmt.Sprint(c.strictRelParseID), fmt.Sprint(c.strictExact), fmt.Sprint(c.strictProtectedEqual),
			fmt.Sprint(c.strictGSS), fmt.Sprint(c.strictLex), fmt.Sprint(c.strictCfg), fmt.Sprint(c.strictGlob), fmt.Sprint(c.strictCache),
			fmt.Sprint(c.strictCandGen), fmt.Sprint(c.strictRelGen),
			fmt.Sprint(c.strictStatus == "strict-unique" && c.strictCandGen != 0 && c.strictCandGen == c.strictRelGen),
			fmt.Sprint(c.strictUnknown), fmt.Sprint(c.strictGenMismatch), fmt.Sprint(c.strictNonAdopted),
			fmt.Sprint(c.posExact), fmt.Sprint(c.posMatchCount), fmt.Sprint(c.posOriginTried), fmt.Sprint(c.posSemanticMatches),
			fmt.Sprint(c.posExactOriginID), fmt.Sprint(c.posExactOriginParseID), fmt.Sprint(c.posProtectedEqual),
			fmt.Sprint(c.posGSS), fmt.Sprint(c.posLex), fmt.Sprint(c.posCfg), fmt.Sprint(c.posGlob), fmt.Sprint(c.posCache),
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
		"lookahead_bytes", "state", "flags", "child_count", "adopted", "slot_generation",
	}...)
	fmt.Fprintln(w, strings.Join(cols, "	"))
	for _, r := range sb.relations {
		row := append(sbProvPrefix(r.run), []string{
			fmt.Sprint(r.id), fmt.Sprint(r.parseID), r.run, fmt.Sprint(r.originID), fmt.Sprintf("%x", uint64(r.handle)), r.kind,
			r.symName, fmt.Sprint(r.symbol), fmt.Sprint(r.start), fmt.Sprint(r.paddingBytes), fmt.Sprint(r.sizeBytes),
			fmt.Sprint(r.lookahead), fmt.Sprint(r.state), fmt.Sprint(r.flags), fmt.Sprint(r.childCount), fmt.Sprint(r.adopted), fmt.Sprint(r.slotGen),
		}...)
		fmt.Fprintln(w, strings.Join(row, "	"))
	}
}

func SBDumpStrictAssociation(w io.Writer) {
	cols := append(sbProvHeader(), []string{
		"candidate_id", "parse_id", "run", "handle", "symbol", "symbol_id", "start", "end", "total_bytes",
		"strict_status", "strict_origin_id", "strict_rel_parse_id", "origin_pos", "origin_parse_id", "origin_state",
		"strict_protected_equal", "strict_gss_match", "strict_lex_match", "strict_cfg_match", "strict_glob_match", "strict_cache_match", "strict_exact",
		"candidate_generation", "relation_generation", "generation_match", "strict_unknown", "generation_mismatch", "non_adopted_match_rejected",
	}...)
	fmt.Fprintln(w, strings.Join(cols, "\t"))
	for _, c := range sb.cands {
		origPos, origParse, origState := uint32(0), 0, uint16(0)
		if o := sb.originByID[c.strictOriginID]; o != nil {
			origPos, origParse, origState = o.position.bytes, o.parseID, o.state
		}
		row := append(sbProvPrefix(c.run), []string{
			fmt.Sprint(c.id), fmt.Sprint(c.parseID), c.run, fmt.Sprintf("%x", uint64(c.oldHandle)), c.symName, fmt.Sprint(c.symbol),
			fmt.Sprint(c.start), fmt.Sprint(c.end), fmt.Sprint(c.totalBytes),
			c.strictStatus, fmt.Sprint(c.strictOriginID), fmt.Sprint(c.strictRelParseID), fmt.Sprint(origPos), fmt.Sprint(origParse), fmt.Sprint(origState),
			fmt.Sprint(c.strictProtectedEqual), fmt.Sprint(c.strictGSS), fmt.Sprint(c.strictLex), fmt.Sprint(c.strictCfg), fmt.Sprint(c.strictGlob), fmt.Sprint(c.strictCache), fmt.Sprint(c.strictExact),
			fmt.Sprint(c.strictCandGen), fmt.Sprint(c.strictRelGen),
			fmt.Sprint(c.strictStatus == "strict-unique" && c.strictCandGen != 0 && c.strictCandGen == c.strictRelGen),
			fmt.Sprint(c.strictUnknown), fmt.Sprint(c.strictGenMismatch), fmt.Sprint(c.strictNonAdopted),
		}...)
		fmt.Fprintln(w, strings.Join(row, "\t"))
	}
}

func SBDumpPositionExactRelations(w io.Writer) {
	cols := append(sbProvHeader(), []string{
		"candidate_id", "parse_id", "run", "candidate_symbol", "candidate_symbol_id", "start", "end",
		"origin_id", "origin_parse_id", "origin_pos", "origin_state", "protected_equal", "protected_diff_bytes", "source_map",
		"gss_match", "lex_match", "cfg_match", "glob_match", "cache_match", "is_strict_origin", "relation_scope",
	}...)
	fmt.Fprintln(w, strings.Join(cols, "	"))
	for _, r := range sb.posRels {
		run := ""
		if ps := sb.parseByID[r.parseID]; ps != nil {
			run = ps.run
		}
		row := append(sbProvPrefix(run), []string{
			fmt.Sprint(r.candID), fmt.Sprint(r.parseID), run, r.symName, fmt.Sprint(r.symbol), fmt.Sprint(r.start), fmt.Sprint(r.end),
			fmt.Sprint(r.originID), fmt.Sprint(r.originParseID), fmt.Sprint(r.originPos), fmt.Sprint(r.originState),
			fmt.Sprint(r.protectedEqual), fmt.Sprint(r.protectedDiff), r.sourceMap,
			fmt.Sprint(r.gss), fmt.Sprint(r.lex), fmt.Sprint(r.cfg), fmt.Sprint(r.glob), fmt.Sprint(r.cache), fmt.Sprint(r.strict),
			"first-exact-witness-live-snapshot",
		}...)
		fmt.Fprintln(w, strings.Join(row, "\t"))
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

func sbUnionBytesPred(rs []*sbCand, keep func(*sbCand) bool) (total uint64, ranges int) {
	type iv struct{ s, e uint32 }
	var xs []iv
	seen := map[iv]bool{}
	for _, c := range rs {
		if !keep(c) {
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

func sbUnionBytes(rs []*sbCand, exactOnly bool) (total uint64, ranges int) {
	return sbUnionBytesPred(rs, func(c *sbCand) bool { return !exactOnly || c.exactMatch })
}

func SBDumpSummary(w io.Writer) {
	for _, ps := range sb.parses {
		var candSel, candExact, candEligible, candOriginValid, candProtEq int
		var bytesSel, bytesExact, bytesEligible uint64
		var gssN, lexN, cfgN, globN, sentinel int
		var posExactN, posMultiN, strictUniqueN, strictAmbigN, strictNoLinkN, strictUnknownN, strictMismatchN, strictNonAdoptedN, strictExactN int
		var bytesPos, bytesStrict uint64
		var parseCands []*sbCand
		originsExact := map[int]bool{}
		posOrigins := map[int]bool{}
		strictOrigins := map[int]bool{}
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
			if c.posExact {
				posExactN++
				bytesPos += uint64(c.totalBytes)
				if c.posMatchCount > 1 {
					posMultiN++
				}
				if o := sb.originByID[c.posExactOriginID]; o != nil {
					posOrigins[c.posExactOriginID] = true
				}
			}
			switch c.strictStatus {
			case "strict-unique":
				strictUniqueN++
				if c.strictExact {
					strictExactN++
					bytesStrict += uint64(c.totalBytes)
					strictOrigins[c.strictOriginID] = true
				}
			case "strict-ambiguous":
				strictAmbigN++
			case "strict-unknown":
				strictUnknownN++
			default:
				strictNoLinkN++
			}
			if c.strictGenMismatch {
				strictMismatchN++
			}
			if c.strictNonAdopted {
				strictNonAdoptedN++
			}
			_ = sentinel
		}
		exactUnion, exactRanges := sbUnionBytes(parseCands, true)
		posUnion, posRanges := sbUnionBytesPred(parseCands, func(c *sbCand) bool { return c.posExact })
		strictUnion, strictRanges := sbUnionBytesPred(parseCands, func(c *sbCand) bool { return c.strictExact })
		posRelN := 0
		for _, r := range sb.posRels {
			if r.parseID == ps.id {
				posRelN++
			}
		}
		fmt.Fprintf(w, "SBPARSE parse_id=%d run=%s old=%t src_len=%d src_rev=%s nodes_visited=%d candidates_selected=%d candidates_skipped=%d inline_skipped=%d origins=%d relations=%d capture_count=%d capture_ns=%d compare_count=%d compare_ns=%d lookup_count=%d source_check_ns=%d cp_incomplete=%d scan_stops=%d shifts=%d reductions=%d lex_calls=%d reused_nodes=%d reused_bytes=%d finished=%t has_error=%t\n",
			ps.id, ps.run, ps.old, ps.srcLen, ps.srcRev, ps.nodesVisited, ps.candsSelected, ps.candsSkipped, ps.inlineSkipped, ps.origins, ps.relations,
			ps.captureCount, ps.captureNs, ps.compareCount, ps.compareNs, ps.lookups, ps.sourceCheckNs, ps.cpIncomplete, ps.scanStops,
			ps.shifts, ps.reductions, ps.lexCalls, ps.reusedNodes, ps.reusedBytes, ps.finished, ps.hasError)
		fmt.Fprintf(w, "SBCAND_SUMMARY parse_id=%d run=%s candidates=%d candidate_bytes=%d origin_valid=%d protected_equal=%d gss_match=%d lexer_scanner_match=%d config_match=%d global_match=%d exact_match=%d exact_sum_bytes=%d exact_union_bytes=%d exact_distinct_ranges=%d exact_distinct_origins=%d eligible=%d eligible_sum_bytes=%d\n",
			ps.id, ps.run, candSel, bytesSel, candOriginValid, candProtEq, gssN, lexN, cfgN, globN, candExact, bytesExact, exactUnion, exactRanges, len(originsExact), candEligible, bytesEligible)
		fmt.Fprintf(w, "SBPOSITION_SUMMARY parse_id=%d run=%s pos_exact=%d pos_exact_sum_bytes=%d pos_exact_union_bytes=%d pos_exact_distinct_ranges=%d pos_exact_distinct_origins=%d pos_multi_match_candidates=%d pos_exact_relations=%d pos_relation_scope=first-exact-witness-live-snapshot\n",
			ps.id, ps.run, posExactN, bytesPos, posUnion, posRanges, len(posOrigins), posMultiN, posRelN)
		fmt.Fprintf(w, "SBSTRICT_SUMMARY parse_id=%d run=%s candidates=%d strict_unique=%d strict_ambiguous=%d strict_no_link=%d strict_unknown=%d strict_generation_mismatch=%d strict_non_adopted=%d strict_exact=%d strict_exact_sum_bytes=%d strict_exact_union_bytes=%d strict_exact_distinct_ranges=%d strict_exact_distinct_origins=%d\n",
			ps.id, ps.run, candSel, strictUniqueN, strictAmbigN, strictNoLinkN, strictUnknownN, strictMismatchN, strictNonAdoptedN, strictExactN, bytesStrict, strictUnion, strictRanges, len(strictOrigins))
	}
	// Global aggregate.
	var cN, eN, elN, peN, seN int
	var bN, beN, belN, bpeN, bseN uint64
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
		if c.posExact {
			peN++
			bpeN += uint64(c.totalBytes)
		}
		if c.strictExact {
			seN++
			bseN += uint64(c.totalBytes)
		}
	}
	fmt.Fprintf(w, "SBTOTAL parses=%d origins=%d relations=%d candidates=%d candidate_bytes=%d exact_match=%d exact_bytes=%d eligible=%d eligible_bytes=%d pos_exact=%d pos_exact_bytes=%d strict_exact=%d strict_exact_bytes=%d reuse_observations=%d stored_bytes_estimate=%d interner_entries=%d\n",
		len(sb.parses), len(sb.origins), len(sb.relations), cN, bN, eN, beN, elN, belN, peN, bpeN, seN, bseN, len(sb.reuseObs), sb.storedBytes, len(sb.interner))
}

// keep sort imported for deterministic map-free reports added later
var _ = sort.Ints
