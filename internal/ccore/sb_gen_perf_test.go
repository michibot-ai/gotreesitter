//go:build perf

package ccore

import "testing"

// Regression evidence for the capture-only record-slot allocation generation
// used by strict association (part2-11 review 2, P1-01). These tests exercise
// fresh claim, free-list reuse, setExtra/setSymbol copies, Tree.Edit copies,
// and rejection of a relation from a previous generation at the same
// handle/symbol/start position.
func TestSBGenerationTracking(t *testing.T) {
	SBReset()
	SBEnable(true)
	defer SBEnable(false)

	p := newTestParser(t)
	leaf := p.newLeaf(3, Length{}, Length{bytes: 300}, 0, 0, false, false, false)
	gLeaf := sbSlotGeneration(leaf)
	if gLeaf == 0 {
		t.Fatal("fresh heap claim has no generation")
	}
	if inl := p.newLeaf(3, Length{bytes: 1}, Length{bytes: 1}, 0, 0, false, false, false); inl&1 == 0 || sbSlotGeneration(inl) != 0 {
		t.Fatalf("inline leaf must have no slot generation: handle=%x gen=%d", uint64(inl), sbSlotGeneration(inl))
	}
	extra := p.setExtra(leaf, true)
	gExtra := sbSlotGeneration(extra)
	if gExtra == 0 || gExtra == gLeaf {
		t.Fatalf("setExtra copy generation did not advance: leaf=%d extra=%d", gLeaf, gExtra)
	}
	sym := p.setSymbol(leaf, 4)
	gSym := sbSlotGeneration(sym)
	if gSym == 0 || gSym == gLeaf || gSym == gExtra {
		t.Fatalf("setSymbol copy generation did not advance: leaf=%d extra=%d symbol=%d", gLeaf, gExtra, gSym)
	}

	c := newStoreCore()
	s := c.view()
	c.lease.Lock()
	s.beginParse(false)
	h := s.add(rec{symbol: 3})
	g1 := sbSlotGeneration(h)
	s.publish(h)
	s.releaseWalk(h)
	s.flushFree()
	s.beginParse(false)
	h2 := s.add(rec{symbol: 3})
	g2 := sbSlotGeneration(h2)
	c.lease.Unlock()
	if h2>>1 != h>>1 {
		t.Fatalf("free-list reuse took another slot: %d then %d", h>>1, h2>>1)
	}
	if g1 == 0 || g2 == 0 || g1 == g2 {
		t.Fatalf("free-list reuse generation did not advance: before=%d after=%d", g1, g2)
	}

	_, tr := newTestTree(3, 3)
	gRoot := sbSlotGeneration(tr.Root())
	tr.Edit(Edit{StartByte: 5, OldEndByte: 6, NewEndByte: 6, StartCol: 5, OldEndCol: 6, NewEndCol: 6})
	gRoot2 := sbSlotGeneration(tr.Root())
	if gRoot == 0 || gRoot2 == 0 || gRoot == gRoot2 {
		tr.Release()
		t.Fatalf("Tree.Edit copy generation did not advance: before=%d after=%d", gRoot, gRoot2)
	}
	tr.Release()
}

func TestSBStrictGenerationRejectsReusedSlot(t *testing.T) {
	SBReset()
	SBEnable(true)
	defer SBEnable(false)

	o := &sbOrigin{id: 1, parseID: 1, position: Length{bytes: 0}, state: 1}
	sb.originByID[1] = o
	h := Handle(2) // slot 1
	sbSlotAllocated(h)
	gOld := sbSlotGeneration(h)
	sb.relations = append(sb.relations, sbRelation{
		id: 1, parseID: 1, originID: 1, handle: h, symbol: 3, start: 0, adopted: true, slotGen: gOld,
	})
	sb.relByHandle[h] = []int{0}
	// Simulate free -> reuse of the same slot: same handle, symbol and start,
	// but a new allocation generation.
	sbSlotAllocated(h)
	gNew := sbSlotGeneration(h)
	if gNew == gOld {
		t.Fatal("reuse did not advance generation")
	}
	c := &sbCand{parseID: 2, oldHandle: h, symbol: 3, start: 0}
	sb.sbResolveStrict(c, h, 3, 0)
	if c.strictStatus != "strict-no-link" || !c.strictGenMismatch || c.strictExact {
		t.Fatalf("stale generation linked: status=%s mismatch=%t exact=%t", c.strictStatus, c.strictGenMismatch, c.strictExact)
	}

	// A record whose allocation was never observed is unknown, not a link.
	hu := Handle(99 << 1)
	cu := &sbCand{parseID: 2, oldHandle: hu, symbol: 3, start: 0}
	sb.sbResolveStrict(cu, hu, 3, 0)
	if cu.strictStatus != "strict-unknown" || !cu.strictUnknown || cu.strictExact {
		t.Fatalf("unmeasured generation was not unknown: status=%s unknown=%t", cu.strictStatus, cu.strictUnknown)
	}

	// Same generation and adopted relation links; a non-adopted relation does not.
	h2 := Handle(4) // slot 2
	sbSlotAllocated(h2)
	sb.relations = append(sb.relations, sbRelation{
		id: 2, parseID: 1, originID: 1, handle: h2, symbol: 3, start: 0, adopted: true, slotGen: sbSlotGeneration(h2),
	})
	sb.relByHandle[h2] = []int{1}
	cm := &sbCand{parseID: 2, oldHandle: h2, symbol: 3, start: 0}
	sb.sbResolveStrict(cm, h2, 3, 0)
	if cm.strictStatus != "strict-unique" || cm.strictOriginID != 1 || cm.strictRelGen != cm.strictCandGen {
		t.Fatalf("matching generation did not link: status=%s origin=%d", cm.strictStatus, cm.strictOriginID)
	}
	h3 := Handle(6) // slot 3
	sbSlotAllocated(h3)
	sb.relations = append(sb.relations, sbRelation{
		id: 3, parseID: 1, originID: 1, handle: h3, symbol: 3, start: 0, adopted: false, slotGen: sbSlotGeneration(h3),
	})
	sb.relByHandle[h3] = []int{2}
	cn := &sbCand{parseID: 2, oldHandle: h3, symbol: 3, start: 0}
	sb.sbResolveStrict(cn, h3, 3, 0)
	if cn.strictStatus != "strict-no-link" || !cn.strictNonAdopted || cn.strictExact {
		t.Fatalf("non-adopted relation linked: status=%s nonadopted=%t", cn.strictStatus, cn.strictNonAdopted)
	}
}
