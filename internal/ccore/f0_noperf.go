//go:build !perf

package ccore

// F0 diagnostics are a //go:build perf test-only probe. In ordinary builds the
// flag is a constant false, so every hook below is dead code the compiler
// removes, and the stub methods keep the call sites compiling without changing
// product behaviour.

const f0On = false

func f0Now() int64 { return 0 }

func (p *Parser) f0ParseBegin(old Handle) {}
func (p *Parser) f0ParseEnd()            {}
func (p *Parser) f0Advance(version int, allowReuse bool, state uint16, position uint32, lastExternal Handle) {
}
func (p *Parser) f0Mismatch(version int, sym Symbol, byteOffset, position, totalBytes, endByteOffset uint32, r *rec, result Handle, state uint16, lastExternal Handle) {
}
func (p *Parser) f0ScanCall(version int, parseState uint16, mode LexMode, cur Length, scanStart Length, prev []byte, found bool, res *ExtScan, buf []byte, errorMode bool, durNs int64) {
}
func (p *Parser) f0SkipToken(version int, parseState uint16, mode LexMode, cur Length) {}
func (p *Parser) f0ReuseSuccess(version int, sym Symbol, byteOffset, totalBytes uint32) {}
