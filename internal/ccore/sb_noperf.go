//go:build !perf

package ccore

import "io"

// S-B capture-only checkpoint probe is a //go:build perf test-only probe.
// In ordinary builds the flag is a constant false, so every hook below is dead
// code the compiler removes, and the stub methods keep the call sites compiling
// without changing product behaviour, fields, allocations or timing.

const sbOn = false

type sbSnap struct{}

func sbSetKind(string)                                       {}
func SBReset()                                               {}
func SBEnable(bool)                                          {}
func SBSetRunLabel(string)                                   {}
func SBSetProvenance(string, string, string, string, string) {}
func SBDumpCandidates(io.Writer)                             {}
func SBDumpOrigins(io.Writer)                                {}
func SBDumpRelations(io.Writer)                              {}
func SBDumpReuseAttempts(io.Writer)                          {}
func SBDumpStrictAssociation(io.Writer)                      {}
func SBDumpPositionExactRelations(io.Writer)                 {}
func SBDumpSummary(io.Writer)                                {}
func SBDumpDebug(io.Writer)                                  {}
func SBMemoryEstimate() int                                  { return 0 }
func sbSlotAllocated(Handle)                                 {}

func (p *Parser) sbParseBegin(old Handle, src []byte) {}
func (p *Parser) sbParseEnd()                         {}
func (p *Parser) sbAdvance(version int, allowReuse bool, state uint16, position uint32, lastExternal Handle, lastPosition uint32) {
}
func (p *Parser) sbBeforeLex(version int, state uint16, position uint32, lastExternal Handle, lastPosition uint32) {
}
func (p *Parser) sbAfterLex(lookahead Handle) {}
func (p *Parser) sbLeafCreated(h Handle, sym Symbol, padding, size Length, lookahead uint32, state uint16, keyword, external, dependsOnColumn bool) {
}
func (p *Parser) sbNodeCreated(h Handle, sym Symbol, children []Handle, productionID uint16) {
}
func (p *Parser) sbPendingOriginFromHead(version int, state uint16, position Length, capturePoint string) {
}
func (p *Parser) sbReuseObserve(version int, h Handle, sym Symbol, byteOffset, totalBytes uint32, reason string) {
}
func (p *Parser) sbScanResult(cpIncomplete bool, stop string) {}
func (p *Parser) sbSetReadExtra(extra uint32)                 {}
