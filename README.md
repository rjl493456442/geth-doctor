# geth-doctor

Read-only diagnostics for Geth. The archive verifier targets path-based Merkle Patricia trie databases with state and trie-node history. Its Go dependency is pinned to the published Geth `v1.17.11` release. The supported history encodings are state history V0/V1 and trie-node history V0.

## Install and test

```sh
go install ./cmd/...
go test ./...
```

## Verify an archive

Use a cleanly stopped node or an immutable, consistent snapshot of chaindata, ancients and the trie journal. The tool opens the database and freezers read-only. The default paths match Geth. For an external ancient directory, pass `--ancient` with the value used for Geth's `--datadir.ancient`. Use `--journal` for an external `merkle.journal` file.

```sh
geth-doctor archive inspect --datadir /data/ethereum

geth-doctor archive scan --datadir /data/ethereum \
  --scratch /fast-ssd/geth-scan

geth-doctor archive verify --datadir /data/ethereum \
  --from 23900000 --to 23950000 --scratch /fast-ssd/geth-verify-range

geth-doctor archive verify --datadir /data/ethereum \
  --scratch /fast-ssd/geth-verify-full --json
```

- **inspect** shows chain head, persisted state ID, the logical disk-layer anchor, freezer coverage for both histories, and history index progress.
- **scan** reads every retained history record, validates format and canonical header alignment, then compares expected and stored history indexes.
- **verify** additionally authenticates the anchor's account and storage tries against the header, checks the anchor's flat state against the trie, replays state changes in reverse, and compares every materialized trie change with the stored trie-node history. It validates index membership for transitions in the requested range.

The verification interval is inclusive in block numbers. For `verify`, the default range is the overlap of the two freezers, from the parent of their earliest shared transition to the disk-layer anchor. A recent journal buffer can form part of that anchor. More recent journal diff layers are reported as outside the archive range. With an older `--to`, the verifier still replays the intervening transitions from the anchor to reach that height. If you have an independently obtained checkpoint at or above the archive anchor, use `--trusted-checkpoint BLOCK:0xHASH` to verify parent links from that header.

For large histories, use a separate SSD for scratch. Scratch contains the rolling trie changes and expected index entries and can be large. Reuse the same scratch directory with the same command and immutable input to resume. Use different scratch directories for separate ranges or snapshots. Omitting `--scratch` uses a temporary directory that is removed when the command exits cleanly.

Commands return `0` on success, `1` for an input or verification failure, `2` for invalid arguments, and `130` on interrupt. With `--json`, progress goes to stderr and the result goes to stdout.

The reverse-state trie verification in `internal/archive/replay.go` is adapted from go-ethereum under LGPL-3.0-or-later. See [LGPL-3.0](licenses/LGPL-3.0.txt) and [GPL-3.0](licenses/GPL-3.0.txt).
