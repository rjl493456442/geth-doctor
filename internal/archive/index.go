package archive

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/rlp"
)

var (
	accountIndex  = indexCategory{1, "account", rawdb.StateHistoryAccountMetadataPrefix, rawdb.StateHistoryAccountBlockPrefix}
	storageIndex  = indexCategory{2, "storage", rawdb.StateHistoryStorageMetadataPrefix, rawdb.StateHistoryStorageBlockPrefix}
	trienodeIndex = indexCategory{3, "trienode", rawdb.TrienodeHistoryMetadataPrefix, rawdb.TrienodeHistoryBlockPrefix}
)

type indexCategory struct {
	kind                        byte
	name                        string
	metadataPrefix, blockPrefix []byte
}

func (cat indexCategory) scratchPrefix() []byte {
	return append([]byte("archive/index/v1/"), cat.kind)
}

// A zero byte ends the trie path. Lifting the nibbles by one keeps the scratch
// tuples in the same identity order as the raw index metadata (including when
// an identity is a prefix of another one).
func (cat indexCategory) tupleIdentity(identity []byte) []byte {
	if cat.kind != trienodeIndex.kind {
		return identity
	}
	encoded := make([]byte, len(identity)+1)
	copy(encoded, identity[:common.HashLength])
	for i, nibble := range identity[common.HashLength:] {
		encoded[common.HashLength+i] = nibble + 1
	}
	return encoded
}

func (cat indexCategory) putTuple(batch ethdb.Batch, id uint64, identity, extension []byte) error {
	key := append(cat.scratchPrefix(), cat.tupleIdentity(identity)...)
	key = binary.BigEndian.AppendUint64(key, id)
	return batch.Put(key, extension)
}

// RecordStateIndex writes the account and storage index mutations expected from
// a decoded freezer row. It leaves committing and checkpointing to the caller.
func RecordStateIndex(batch ethdb.Batch, id uint64, state StateHistory) error {
	hasher := crypto.NewKeccakState()
	for address := range state.Accounts {
		owner := crypto.HashData(hasher, address[:])
		if err := accountIndex.putTuple(batch, id, owner[:], nil); err != nil {
			return err
		}
		var identity [2 * common.HashLength]byte
		copy(identity[:common.HashLength], owner[:])
		for slot := range state.Storage[address] {
			if state.RawStorageKeys {
				slot = crypto.HashData(hasher, slot[:])
			}
			copy(identity[common.HashLength:], slot[:])
			if err := storageIndex.putTuple(batch, id, identity[:], nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// trieIndexCuts is the pathdb V0 split. The account root has no index. The
// first account chunk covers two levels starting at depth one. All other
// chunks cover three levels, including the root chunk of a storage trie.
func trieIndexCuts(account bool, length int) []int {
	var cuts [22]int
	if account {
		if length == 0 {
			return nil
		}
		cuts[0] = 1
	}
	n := 1
	for depth := 3; depth <= length; depth += 3 {
		cuts[n] = depth
		n++
	}
	return cuts[:n]
}

// trieChunkNode numbers nodes breadth-first within a chunk, starting with its
// root at zero. There are at most 1 + 16 + 256 distinct node IDs per chunk.
func trieChunkNode(path string) int {
	node := 0
	for i := range len(path) {
		node = node*16 + 1 + int(path[i])
	}
	return node
}

// RecordTrieIndex reconstructs the V0 chunk and extension tuples. Geth derives
// them from the leaf paths of the set of changed persisted nodes. A leaf that
// spans multiple chunks also represents the appropriate ancestor in each one.
func RecordTrieIndex(batch ethdb.Batch, id uint64, history TrieHistory) error {
	for owner, nodes := range history.Nodes {
		paths := make([]string, 0, len(nodes))
		for path := range nodes {
			paths = append(paths, path)
		}
		slices.Sort(paths)
		chunks := make(map[string]*[5]uint64)
		for i, path := range paths {
			if i+1 < len(paths) && strings.HasPrefix(paths[i+1], path) {
				continue
			}
			if len(path) > 64 {
				return fmt.Errorf("trienode index path exceeds 64 nibbles for owner %x", owner)
			}
			for n := range len(path) {
				if path[n] > 15 {
					return fmt.Errorf("trienode index path %x contains invalid nibble for owner %x", path, owner)
				}
			}
			cuts := trieIndexCuts(owner == (common.Hash{}), len(path))
			for j, cut := range cuts {
				end := len(path)
				if j+1 < len(cuts) {
					end = cuts[j+1] - 1
				}
				chunk, id := path[:cut], trieChunkNode(path[cut:end])
				marked := chunks[chunk]
				if marked == nil {
					marked = new([5]uint64)
					chunks[chunk] = marked
				}
				marked[id/64] |= uint64(1) << (id % 64)
			}
		}
		var identity [common.HashLength + 64]byte
		copy(identity[:], owner[:])
		var extension [2 * 273]byte
		for chunk, words := range chunks {
			copy(identity[common.HashLength:], chunk)
			enc := extension[:0]
			for i, word := range words {
				for word != 0 {
					bit := bits.TrailingZeros64(word)
					enc = binary.AppendUvarint(enc, uint64(64*i+bit))
					word &= word - 1
				}
			}
			if err := trienodeIndex.putTuple(batch, id, identity[:common.HashLength+len(chunk)], enc); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReadIndexHeads returns the last committed state ID of each history index. A
// zero means the index has no progress marker, which is normal before indexing.
func ReadIndexHeads(db ethdb.KeyValueReader) (state, trie uint64, err error) {
	state, err = readIndexHead(db, "LastStateHistoryIndex")
	if err == nil {
		trie, err = readIndexHead(db, "LastTrienodeHistoryIndex")
	}
	return state, trie, err
}

func readIndexHead(db ethdb.KeyValueReader, key string) (uint64, error) {
	present, err := db.Has([]byte(key))
	if err != nil || !present {
		return 0, err
	}
	value, err := db.Get([]byte(key))
	if err != nil {
		return 0, err
	}
	var meta struct {
		Version uint8
		Last    uint64
	}
	if err := rlp.DecodeBytes(value, &meta); err != nil {
		return 0, fmt.Errorf("decode %s: %w", key, err)
	}
	if meta.Version != 0 {
		return 0, fmt.Errorf("unsupported %s version %d", key, meta.Version)
	}
	return meta.Last, nil
}

type indexRange struct {
	tail, head, committed uint64
}

// ValidateIndexes reconciles expected tuples in scratch with the real indexes
// in base. Each range uses exclusive tail and inclusive head state IDs. The
// caller can supply a subrange. Legitimately older entries are excluded from
// tuple reconciliation, but their physical encoding is still checked.
func ValidateIndexes(ctx context.Context, base, scratch ethdb.KeyValueStore, stateTail, stateHead, trieTail, trieHead uint64) error {
	stateCommitted, trieCommitted, err := ReadIndexHeads(base)
	if err != nil {
		return err
	}
	checks := []struct {
		category indexCategory
		rangeIDs indexRange
	}{
		{accountIndex, indexRange{stateTail, stateHead, stateCommitted}},
		{storageIndex, indexRange{stateTail, stateHead, stateCommitted}},
		{trienodeIndex, indexRange{trieTail, trieHead, trieCommitted}},
	}
	for _, check := range checks {
		cat, ids := check.category, check.rangeIDs
		if ids.tail > ids.head {
			return fmt.Errorf("%s history index: invalid range (%d, %d]", cat.name, ids.tail, ids.head)
		}
		if ids.tail != ids.head && ids.committed < ids.head {
			return fmt.Errorf("%s history index is incomplete: committed state ID %d, requested through %d", cat.name, ids.committed, ids.head)
		}
		if err := validateIndexCategory(ctx, base, scratch, cat, ids); err != nil {
			return fmt.Errorf("%s history index: %w", cat.name, err)
		}
	}
	return nil
}

func validateIndexCategory(ctx context.Context, base, scratch ethdb.KeyValueStore, cat indexCategory, ids indexRange) error {
	metas := base.NewIterator(cat.metadataPrefix, nil)
	defer metas.Release()
	blocks := base.NewIterator(cat.blockPrefix, nil)
	defer blocks.Release()
	expected := scratch.NewIterator(cat.scratchPrefix(), nil)
	defer expected.Release()
	wantPrefixLen := len(cat.scratchPrefix())
	nextExpected := func() (bool, error) {
		for expected.Next() {
			key := expected.Key()[wantPrefixLen:]
			if len(key) < 8 {
				return false, errors.New("malformed scratch tuple")
			}
			id := binary.BigEndian.Uint64(key[len(key)-8:])
			if id > ids.tail && id <= ids.head {
				return true, nil
			}
		}
		return false, expected.Error()
	}
	want, err := nextExpected()
	if err != nil {
		return err
	}
	// Fixed-length keys have the same order in both physical tables. Trie
	// block keys may interleave with descendants of their owner/path, so those
	// use exact block reads and a separate sequential orphan check.
	fixedWidth := cat.kind != trienodeIndex.kind
	haveBlock := false
	if fixedWidth {
		haveBlock = blocks.Next()
	}
	for metas.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		identity := metas.Key()[len(cat.metadataPrefix):]
		bitmapLen, err := cat.bitmapLen(identity)
		if err != nil {
			return err
		}
		encodedIdentity := cat.tupleIdentity(identity)
		metadata := metas.Value()
		var previousState uint64
		missing := func(key []byte) error {
			return fmt.Errorf("missing mutation for encoded identity %x at state ID %d", key[:len(key)-8], binary.BigEndian.Uint64(key[len(key)-8:]))
		}
		err = walkIndexDescriptors(metadata, bitmapLen, func(desc indexDescriptor) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if desc.max > ids.committed {
				return fmt.Errorf("state ID %d exceeds committed index head %d", desc.max, ids.committed)
			}
			key := append(slices.Clone(cat.blockPrefix), identity...)
			key = binary.BigEndian.AppendUint32(key, desc.block)
			var blob []byte
			if fixedWidth {
				if !haveBlock {
					return errors.Join(blocks.Error(), fmt.Errorf("missing index block %x", key))
				}
				switch bytes.Compare(blocks.Key(), key) {
				case -1:
					return fmt.Errorf("orphan index block %x", blocks.Key())
				case 1:
					return fmt.Errorf("missing index block %x", key)
				}
				blob = blocks.Value()
			} else {
				blob, err = base.Get(key)
				if err != nil {
					return fmt.Errorf("read index block %x: %w", key, err)
				}
			}
			last, err := walkIndexBlock(blob, desc, previousState, func(id uint64, data []byte) error {
				if id <= ids.tail || id > ids.head {
					return nil
				}
				if !want {
					return fmt.Errorf("unexpected mutation at state ID %d", id)
				}
				wantKey := expected.Key()[wantPrefixLen:]
				wantID := binary.BigEndian.Uint64(wantKey[len(wantKey)-8:])
				cmp := bytes.Compare(wantKey[:len(wantKey)-8], encodedIdentity)
				if cmp < 0 || (cmp == 0 && wantID < id) {
					return missing(wantKey)
				}
				if cmp > 0 || wantID > id {
					return fmt.Errorf("unexpected mutation at state ID %d", id)
				}
				if !bytes.Equal(expected.Value(), data) {
					return fmt.Errorf("incorrect trie chunk extension at state ID %d: expected %x, got %x", id, expected.Value(), data)
				}
				var err error
				want, err = nextExpected()
				return err
			})
			if err != nil {
				return fmt.Errorf("index block %d: %w", desc.block, err)
			}
			previousState = last
			if fixedWidth {
				haveBlock = blocks.Next()
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("identity %x: %w", identity, err)
		}
	}
	if err := errors.Join(metas.Error(), blocks.Error(), expected.Error()); err != nil {
		return err
	}
	if want {
		key := expected.Key()[wantPrefixLen:]
		return fmt.Errorf("missing mutation for encoded identity %x at state ID %d", key[:len(key)-8], binary.BigEndian.Uint64(key[len(key)-8:]))
	}
	if haveBlock {
		return fmt.Errorf("orphan index block %x", blocks.Key())
	}
	if !fixedWidth {
		return rejectOrphanTrieBlocks(ctx, base, blocks, cat)
	}
	return nil
}
