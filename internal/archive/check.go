package archive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
)

type Checkpoint struct {
	Block uint64      `json:"block"`
	Hash  common.Hash `json:"hash"`
}

type RunOptions struct {
	From     *uint64
	To       *uint64
	Trusted  *Checkpoint
	Progress func(Progress)
}

type Progress struct {
	Phase       string
	Block       uint64
	StateID     uint64
	Transitions uint64
	Elapsed     time.Duration
}

type Result struct {
	Mode             string      `json:"mode"`
	From             uint64      `json:"from_block"`
	To               uint64      `json:"to_block"`
	StateRecords     uint64      `json:"state_records_checked"`
	TrieRecords      uint64      `json:"trienode_records_checked"`
	ReplayRecords    uint64      `json:"transitions_replayed"`
	StateIndexTail   uint64      `json:"state_index_tail"`
	StateIndexHead   uint64      `json:"state_index_head"`
	TrieIndexTail    uint64      `json:"trienode_index_tail"`
	TrieIndexHead    uint64      `json:"trienode_index_head"`
	IndexesValidated bool        `json:"indexes_validated"`
	Trusted          *Checkpoint `json:"trusted_checkpoint,omitempty"`
	Inventory        Inventory   `json:"inventory"`
}

type cursor struct {
	Next          uint64
	Point         headerPoint
	AnchorChecked bool
	Done          bool
	Result        Result
}

var (
	bindingKey = []byte("meta/binding")
	cursorKey  = []byte("meta/cursor")
)

const durabilityInterval = 1024

// Check checks a snapshot using a separate scratch store. The scratch store
// may be reused to resume precisely the same operation against the same input.
func (source *Source) Check(ctx context.Context, scratch ethdb.KeyValueStore, mode string, opts RunOptions) (Result, error) {
	result, err := source.runResult(mode, opts)
	if err != nil {
		return result, err
	}
	mem, err := source.loadCursor(ctx, scratch, result)
	if err != nil {
		return result, err
	}
	start := time.Now()
	progress := func(phase string) {
		if opts.Progress != nil {
			opts.Progress(Progress{Phase: phase, Block: mem.Point.Number, StateID: mem.Next, Transitions: max(mem.Result.ReplayRecords, mem.Result.StateRecords, mem.Result.TrieRecords), Elapsed: time.Since(start)})
		}
	}
	if mem.Done {
		return mem.Result, nil
	}
	if mode == "verify" && !mem.AnchorChecked {
		progress("checking base trie and flat state")
		if err := VerifyAnchor(ctx, source.base, source.info.AnchorRoot); err != nil {
			return mem.Result, fmt.Errorf("base block %d, state ID %d: %w", source.info.AnchorBlock, source.info.AnchorID, err)
		}
		mem.AnchorChecked = true
		if err := saveCursor(scratch, mem); err != nil {
			return mem.Result, err
		}
		if err := scratch.SyncKeyValue(); err != nil {
			return mem.Result, fmt.Errorf("sync authenticated anchor checkpoint: %w", err)
		}
	}
	progress("checking history")
	if mode == "scan" {
		err = source.scan(ctx, scratch, &mem, progress)
	} else {
		err = source.replay(ctx, scratch, &mem, progress)
	}
	if err != nil {
		return mem.Result, err
	}
	// Retain the recorded histories even if the index phase is interrupted.
	if err := scratch.SyncKeyValue(); err != nil {
		return mem.Result, fmt.Errorf("sync replay checkpoint: %w", err)
	}
	if mode == "scan" || mem.Result.StateIndexHead > mem.Result.StateIndexTail {
		progress("checking history indexes")
		if err := ValidateIndexes(ctx, source.db, scratch, mem.Result.StateIndexTail, mem.Result.StateIndexHead, mem.Result.TrieIndexTail, mem.Result.TrieIndexHead); err != nil {
			return mem.Result, err
		}
		mem.Result.IndexesValidated = true
	}
	mem.Done = true
	if err := saveCursor(scratch, mem); err != nil {
		return mem.Result, err
	}
	return mem.Result, scratch.SyncKeyValue()
}

func (source *Source) runResult(mode string, opts RunOptions) (Result, error) {
	info := source.info
	result := Result{Mode: mode, Inventory: info, Trusted: opts.Trusted}
	if !info.State.Available || !info.Trie.Available {
		return result, errors.New("both state history and trienode history must contain records")
	}
	if !info.AnchorKnown || info.State.Head != info.AnchorID || info.Trie.Head != info.AnchorID {
		return result, fmt.Errorf("freezers do not end at a mapped disk-layer anchor: state=%d trie=%d anchor=%d; check the KV, ancient, and journal snapshot", info.State.Head, info.Trie.Head, info.AnchorID)
	}
	result.To = info.AnchorBlock
	switch mode {
	case "scan":
		if opts.From != nil || opts.To != nil {
			return result, errors.New("scan checks all retained history; use verify for a block range")
		}
		result.From = archiveStart(min(info.State.FirstBlock, info.Trie.FirstBlock))
		result.StateIndexTail, result.StateIndexHead = info.State.Tail, info.State.Head
		result.TrieIndexTail, result.TrieIndexHead = info.Trie.Tail, info.Trie.Head
	case "verify":
		earliest := archiveStart(max(info.State.FirstBlock, info.Trie.FirstBlock))
		result.From = earliest
		if opts.From != nil {
			result.From = *opts.From
		}
		if opts.To != nil {
			result.To = *opts.To
		}
		if result.From < earliest || result.From > result.To || result.To > info.AnchorBlock {
			return result, fmt.Errorf("invalid requested range [%d,%d]; overlapping history covers [%d,%d]", result.From, result.To, earliest, info.AnchorBlock)
		}
	default:
		return result, fmt.Errorf("unknown check mode %q", mode)
	}
	return result, nil
}

func archiveStart(firstTransition uint64) uint64 {
	if firstTransition == 0 {
		return 0
	}
	return firstTransition - 1
}

func (source *Source) loadCursor(ctx context.Context, scratch ethdb.KeyValueStore, result Result) (cursor, error) {
	binding, err := json.Marshal(result)
	if err != nil {
		return cursor{}, err
	}
	exists, err := scratch.Has(bindingKey)
	if err != nil {
		return cursor{}, err
	}
	if exists {
		stored, err := scratch.Get(bindingKey)
		if err != nil {
			return cursor{}, err
		}
		if !bytes.Equal(stored, binding) {
			return cursor{}, errors.New("scratch belongs to a different operation or snapshot; use a new directory")
		}
		data, err := scratch.Get(cursorKey)
		if err != nil {
			return cursor{}, fmt.Errorf("read scratch checkpoint: %w", err)
		}
		var mem cursor
		if err := json.Unmarshal(data, &mem); err != nil {
			return cursor{}, fmt.Errorf("decode scratch checkpoint: %w", err)
		}
		if mem.Next > source.info.AnchorID || mem.Point.Number < result.From || mem.Point.Number > source.info.AnchorBlock {
			return cursor{}, errors.New("scratch checkpoint lies outside the original operation")
		}
		point, err := source.header(mem.Point.Number, mem.Point.Hash)
		if err != nil {
			return cursor{}, err
		}
		if point != mem.Point {
			return cursor{}, errors.New("scratch checkpoint header changed")
		}
		return mem, nil
	}
	it := scratch.NewIterator(nil, nil)
	nonempty := it.Next()
	err = it.Error()
	it.Release()
	if err != nil {
		return cursor{}, err
	}
	if nonempty {
		return cursor{}, errors.New("scratch store is nonempty and has no geth-doctor metadata")
	}
	point, err := source.findAnchor(ctx, result.Trusted)
	if err != nil {
		return cursor{}, err
	}
	mem := cursor{Next: source.info.AnchorID, Point: point, Result: result}
	batch := scratch.NewBatch()
	defer batch.Close()
	if err := batch.Put(bindingKey, binding); err != nil {
		return cursor{}, err
	}
	err = writeCursor(batch, mem)
	return mem, err
}

func saveCursor(scratch ethdb.KeyValueStore, mem cursor) error {
	batch := scratch.NewBatch()
	defer batch.Close()
	return writeCursor(batch, mem)
}

func writeCursor(batch ethdb.Batch, mem cursor) error {
	data, err := json.Marshal(mem)
	if err != nil {
		return err
	}
	if err := batch.Put(cursorKey, data); err != nil {
		return err
	}
	return batch.Write()
}

func (source *Source) findAnchor(ctx context.Context, trusted *Checkpoint) (headerPoint, error) {
	block := source.info.AnchorBlock
	var hash common.Hash
	if trusted != nil {
		if trusted.Block < block || trusted.Block > source.info.Head || trusted.Hash == (common.Hash{}) {
			return headerPoint{}, fmt.Errorf("trusted checkpoint height must be between the archive anchor %d and head %d, with a nonzero hash", block, source.info.Head)
		}
		block, hash = trusted.Block, trusted.Hash
	}
	point, err := source.header(block, hash)
	if err != nil {
		return headerPoint{}, err
	}
	for point.Number > source.info.AnchorBlock {
		if err := ctx.Err(); err != nil {
			return headerPoint{}, err
		}
		point, err = source.header(point.Number-1, point.Parent)
		if err != nil {
			return headerPoint{}, err
		}
	}
	if point.Root != source.info.AnchorRoot {
		return headerPoint{}, fmt.Errorf("anchor block %d state root: header %s, disk layer %s", point.Number, point.Root, source.info.AnchorRoot)
	}
	return point, nil
}

func (source *Source) unchangedTo(ctx context.Context, point headerPoint, block uint64) (headerPoint, error) {
	if block > point.Number {
		return headerPoint{}, fmt.Errorf("history blocks are out of order: found %d after %d", block, point.Number)
	}
	for point.Number > block {
		if err := ctx.Err(); err != nil {
			return headerPoint{}, err
		}
		parent, err := source.header(point.Number-1, point.Parent)
		if err != nil {
			return headerPoint{}, err
		}
		if point.Root != parent.Root {
			return headerPoint{}, fmt.Errorf("missing history transition at block %d: parent root %s, post root %s", point.Number, parent.Root, point.Root)
		}
		point = parent
	}
	return point, nil
}

func (source *Source) transitionParent(ctx context.Context, point headerPoint, meta HistoryMeta) (headerPoint, error) {
	if meta.Root == meta.Parent {
		return headerPoint{}, fmt.Errorf("invalid canonical transition at block %d (%s -> %s)", meta.Block, meta.Parent, meta.Root)
	}
	point, err := source.unchangedTo(ctx, point, meta.Block)
	if err != nil {
		return headerPoint{}, err
	}
	if point.Root != meta.Root {
		return headerPoint{}, fmt.Errorf("block %d post root: header %s, history %s", point.Number, point.Root, meta.Root)
	}
	if meta.Block == 0 {
		// Geth can store the genesis allocation as state ID 1. Its
		// predecessor is the empty trie, outside the block-number range.
		if meta.Parent != types.EmptyRootHash || point.Parent != (common.Hash{}) {
			return headerPoint{}, fmt.Errorf("invalid genesis history parent: state root %s, header hash %s", meta.Parent, point.Parent)
		}
		return point, nil
	}
	parent, err := source.header(meta.Block-1, point.Parent)
	if err != nil {
		return headerPoint{}, err
	}
	if parent.Root != meta.Parent {
		return headerPoint{}, fmt.Errorf("block %d parent root: header %s, history %s", meta.Block, parent.Root, meta.Parent)
	}
	return parent, nil
}

func (source *Source) scan(ctx context.Context, scratch ethdb.KeyValueStore, mem *cursor, progress func(string)) error {
	tail := min(source.info.State.Tail, source.info.Trie.Tail)
	stateReader := newReverseHistoryReader(source.state, source.info.State.Tail)
	trieReader := newReverseHistoryReader(source.trie, source.info.Trie.Tail)
	batch := scratch.NewBatch()
	defer batch.Close()
	for mem.Next > tail {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := source.scanStep(ctx, stateReader, trieReader, batch, mem); err != nil {
			return fmt.Errorf("scan state ID %d: %w", mem.Next, err)
		}
		if batch.ValueSize() >= 8*1024*1024 || mem.Next%durabilityInterval == 0 || mem.Next == tail {
			if err := writeCursor(batch, *mem); err != nil {
				return err
			}
			batch.Reset()
		}
		if mem.Next%durabilityInterval == 0 {
			if err := scratch.SyncKeyValue(); err != nil {
				return err
			}
			progress("checking history")
		}
	}
	return nil
}

func (source *Source) scanStep(ctx context.Context, stateReader, trieReader ethdb.AncientReader, batch ethdb.Batch, mem *cursor) error {
	var meta HistoryMeta
	id := mem.Next
	if id > source.info.State.Tail {
		state, err := ReadStateHistory(stateReader, id)
		if err != nil {
			return fmt.Errorf("state history: %w", err)
		}
		meta = state.Meta
		if err := RecordStateIndex(batch, id, state); err != nil {
			return err
		}
		mem.Result.StateRecords++
	}
	if id > source.info.Trie.Tail {
		nodes, err := ReadTrieHistory(trieReader, id)
		if err != nil {
			return fmt.Errorf("trienode history: %w", err)
		}
		if meta != (HistoryMeta{}) && meta != nodes.Meta {
			return errors.New("state history and trienode history metadata disagree")
		}
		meta = nodes.Meta
		for owner, paths := range nodes.Nodes {
			for path, payload := range paths {
				if err := ValidateTriePayload(payload); err != nil {
					return fmt.Errorf("trienode history block %d owner %s path %x: %w", meta.Block, owner, path, err)
				}
			}
		}
		if err := RecordTrieIndex(batch, id, nodes); err != nil {
			return err
		}
		mem.Result.TrieRecords++
	}
	if meta.Block == 0 && id != 1 {
		return errors.New("genesis history must be state ID 1")
	}
	parent, err := source.transitionParent(ctx, mem.Point, meta)
	if err != nil {
		return err
	}
	mem.Point, mem.Next = parent, id-1
	return nil
}

func (source *Source) replay(ctx context.Context, scratch ethdb.KeyValueStore, mem *cursor, progress func(string)) error {
	tail := max(source.info.State.Tail, source.info.Trie.Tail)
	stateReader := newReverseHistoryReader(source.state, tail)
	trieReader := newReverseHistoryReader(source.trie, tail)
	for mem.Next > tail && (mem.Point.Number > mem.Result.From || mem.Result.From == 0) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := source.replayStep(ctx, stateReader, trieReader, scratch, mem); err != nil {
			return fmt.Errorf("verify state ID %d near block %d: %w", mem.Next, mem.Point.Number, err)
		}
		if mem.Next%durabilityInterval == 0 {
			if err := scratch.SyncKeyValue(); err != nil {
				return err
			}
			progress("checking history")
		}
	}
	if mem.Point.Number != mem.Result.From {
		return fmt.Errorf("history ended at block %d before requested block %d", mem.Point.Number, mem.Result.From)
	}
	return nil
}

func (source *Source) replayStep(ctx context.Context, stateReader, trieReader ethdb.AncientReader, scratch ethdb.KeyValueStore, mem *cursor) error {
	id := mem.Next
	state, err := ReadStateHistory(stateReader, id)
	if err != nil {
		return fmt.Errorf("state history: %w", err)
	}
	if state.Meta.Block <= mem.Result.From && state.Meta.Block != 0 {
		mem.Point, err = source.unchangedTo(ctx, mem.Point, mem.Result.From)
		if err != nil {
			return err
		}
		return saveCursor(scratch, *mem)
	}
	nodes, err := ReadTrieHistory(trieReader, id)
	if err != nil {
		return fmt.Errorf("trienode history: %w", err)
	}
	if state.Meta.Block == 0 && id != 1 {
		return errors.New("genesis history must be state ID 1")
	}
	parent, err := source.transitionParent(ctx, mem.Point, state.Meta)
	if err != nil {
		return err
	}
	batch := scratch.NewBatch()
	defer batch.Close()
	if err := ReplayTransition(source.base, scratch, batch, state, nodes); err != nil {
		var missing *missingTrieHistoryRecord
		if errors.As(err, &missing) {
			// Re-read this exact freezer row on failure. This distinguishes a
			// missing record from a problem serving a buffered history window.
			direct, directErr := ReadTrieHistory(source.trie, id)
			if directErr != nil {
				return fmt.Errorf("block %d: %w", state.Meta.Block, errors.Join(err, fmt.Errorf("direct freezer read: %w", directErr)))
			}
			if _, exists := direct.Nodes[missing.owner][missing.path]; exists {
				return fmt.Errorf("block %d: direct freezer read contains the record missing from the buffered read: %w", state.Meta.Block, err)
			}
			return fmt.Errorf("block %d: direct freezer read also lacks the record: %w", state.Meta.Block, err)
		}
		return fmt.Errorf("block %d: %w", state.Meta.Block, err)
	}
	if state.Meta.Block <= mem.Result.To {
		if err := RecordStateIndex(batch, id, state); err != nil {
			return err
		}
		if err := RecordTrieIndex(batch, id, nodes); err != nil {
			return err
		}
		if mem.Result.StateIndexHead == 0 {
			mem.Result.StateIndexHead, mem.Result.TrieIndexHead = id, id
		}
		mem.Result.StateIndexTail, mem.Result.TrieIndexTail = id-1, id-1
		mem.Result.StateRecords++
		mem.Result.TrieRecords++
	}
	mem.Result.ReplayRecords++
	next := *mem
	next.Point, next.Next = parent, id-1
	if err := writeCursor(batch, next); err != nil {
		return err
	}
	*mem = next
	return nil
}
