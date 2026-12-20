# FORK.md — part2-9 PoC mirror of gotreesitter

This repository is a **PoC mirror** of `github.com/odvcencio/gotreesitter`
**v1.0.0-rc.2** made for notepad-go workorder
`docs/workorders/part2-9-u-perf-11-fork-redesign-poc.md` (U-PERF-11, 2026-12-20).

It is not a product dependency and is not published as a module release. Nothing
here was reported to the upstream project; do not open upstream issues, PRs or
discussions from it.

## Base

| item | value |
|---|---|
| upstream module | `github.com/odvcencio/gotreesitter` |
| tag | `v1.0.0-rc.2` |
| module checksum | `h1:0UJ4pMqCGJSkjx3tb+bpr/HscrFGmWzyl02CESoVv3s=` |
| source | Go module cache copy of that tag (`go.sum` verified by the notepad-go build) |
| base commit | `poc/base` = `b1ff6a8` (single import commit; its tree is byte-identical to the module cache source) |
| licence | MIT (upstream `LICENSE`); third-party notices in `THIRD_PARTY_NOTICES` kept unchanged |
| copyright | upstream authors as stated in `LICENSE` / `THIRD_PARTY_NOTICES`; the PoC commits below add no new files outside the parser internals |

The upstream project's own git history is not included: the base commit is a
source import, because the PoC only needs the exact tag source and an immutable
commit per variant. The module checksum above is the identity the code was
built and measured against.

## PoC branch and tags

Branch `part2-9` carries the variants as separate commits, one mechanism per
commit:

| tag | commit | change | files |
|---|---|---|---|
| `poc/base` | `b1ff6a8` | v1.0.0-rc.2, no change | — |
| `poc/scanner` | `795d135` | B-scanner: skip the Python external-scanner state decode when the incoming snapshot is byte-identical to the state the payload already holds | `grammars/internal/pythonruntime/{scanner,state}.go` |
| `poc/a-recover` | `f260620` | A-recover: decide a fruitless `recover_to_previous` with a stack walk before building the pop slices | `internal/ccore/{recover,stack}.go` |
| `poc/b-resync` | `24fdba4` | B-resync: allow reuse of a candidate that contains no external token when only its recorded scanner state differs; the head keeps its own `lastExternal` | `internal/ccore/reuse.go` |

`poc/b-resync` (`24fdba4`) is the combined commit: base + all three variants.

Public API is unchanged. No product feature is added; the changes are inside the
parser / scanner / reuse internals.

## Why each change is meant to be tree-preserving

- **B-scanner**: `DeserializeState` is a pure function of the snapshot bytes. If
  the snapshot equals the bytes the payload last serialized, the payload already
  holds that state (Serialize does not mutate it), so skipping the decode cannot
  change a token.
- **A-recover**: `recoverToState` with no popped node at the goal state only
  halts the head; it builds no error tree. `iterReachesState` walks the same
  graph-structured stack without buffer construction. When a goal state is
  reachable the original pop runs unchanged.
- **B-resync**: a subtree with no external token cannot change the scanner
  state. Reusing it therefore does not carry the old state forward (`extShift`
  does not run for it) and the head keeps its own `lastExternal`; the parse
  state at the candidate start is still checked by `canReuseFirstLeafFields`.
  Candidates that do contain external tokens keep the existing rejection.

Measured equivalence (part2-9, `docs/20261220-phase7-performance-followup-part2-9-data/correctness/`):
the incremental and full trees of the changed module and the base module have
byte-identical S-expressions (hash/length/error count/child count) on the five
fixed sites, the five-edit sequence, and 60 pseudo-random single-byte edits of
`typing.py`.

## Reproduction

```sh
# a notepad-go worktree at branch hermes-impl/part2-9
cp go.mod /tmp/alt-fork.mod; cp go.sum /tmp/alt-fork.sum
printf '\nreplace github.com/odvcencio/gotreesitter => /path/to/this/repo\n' >> /tmp/alt-fork.mod
export PATH=/opt/data/tools/go1.27.4/bin:$PATH GOMAXPROCS=2
export PART2_HIGHLIGHT_FILE=/usr/lib/python3.13/typing.py
go test -modfile=/tmp/alt-fork.mod -tags perf ./internal/highlight \
  -run '^TestPart2EditBreakdown$' -v -count=1
```

`git checkout <tag>` selects a variant; the notepad-go `go.mod` / `go.sum` are
not modified (the replace lives only in the temporary modfile).

## Updating to a new upstream release

The PoC ends with the measurements of 2026-12-20. If upstream publishes rc.3 or
later and the U-PERF-11 work resumes: import the new tag source as a new base
commit, re-apply each commit (they are small and independent), then rerun the
parity program and the perf instrument above. Do not merge rc.2-derived code
into a newer base without re-running the S-expression parity check: all three
changes rely on invariants of this tag's parser and scanner.