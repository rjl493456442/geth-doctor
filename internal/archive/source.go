package archive

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/ethdb/pebble"
)

// SourceOptions identifies one stopped Geth database or consistent snapshot.
type SourceOptions struct {
	DataDir string
	Ancient string
	Journal string
	CacheMB int
	Handles int
}

// Bounds describes the history IDs present in a freezer and their block heights.
// Tail is the last unavailable ID. The first available ID is Tail + 1.
type Bounds struct {
	Tail       uint64 `json:"tail_state_id"`
	Head       uint64 `json:"head_state_id"`
	FirstBlock uint64 `json:"first_transition_block"`
	LastBlock  uint64 `json:"last_transition_block"`
	Available  bool   `json:"available"`
}

// Inventory is the recorded coverage and anchor of the input snapshot.
type Inventory struct {
	ChainData      string      `json:"chaindata"`
	Ancient        string      `json:"ancient"`
	Engine         string      `json:"db_engine"`
	Genesis        common.Hash `json:"genesis_hash"`
	Head           uint64      `json:"head_block"`
	HeadHash       common.Hash `json:"head_hash"`
	PersistentID   uint64      `json:"persistent_state_id"`
	AnchorID       uint64      `json:"anchor_state_id"`
	AnchorRoot     common.Hash `json:"anchor_state_root"`
	AnchorBlock    uint64      `json:"anchor_block"`
	AnchorKnown    bool        `json:"anchor_block_known"`
	State          Bounds      `json:"state_history"`
	Trie           Bounds      `json:"trienode_history"`
	StateIndexHead uint64      `json:"state_index_head"`
	TrieIndexHead  uint64      `json:"trienode_index_head"`
}

type Source struct {
	db    ethdb.Database
	base  ethdb.KeyValueStore
	state ethdb.ResettableAncientStore
	trie  ethdb.ResettableAncientStore
	info  Inventory
}

type headerPoint struct {
	Number uint64
	Hash   common.Hash
	Parent common.Hash
	Root   common.Hash
}

func Open(opts SourceOptions) (_ *Source, err error) {
	dbPath, err := chainDataPath(opts.DataDir)
	if err != nil {
		return nil, err
	}
	ancient := opts.Ancient
	if ancient == "" {
		ancient = filepath.Join(dbPath, "ancient")
	}
	ancient, err = filepath.EvalSymlinks(ancient)
	if err != nil {
		return nil, fmt.Errorf("resolve ancient directory: %w", err)
	}
	ancient, err = filepath.Abs(ancient)
	if err != nil {
		return nil, err
	}
	chainFreezer := filepath.Join(ancient, rawdb.ChainFreezerName)
	if _, err := os.Stat(chainFreezer); errors.Is(err, os.ErrNotExist) {
		chainFreezer = ancient // Legacy chain freezer layout.
	}
	// The underlying lock opener creates missing lock files even in read-only
	// mode. Require the original files before opening any input database.
	if err := requireLock(chainFreezer, "FLOCK"); err != nil {
		return nil, err
	}
	if err := requireLock(dbPath, "LOCK"); err != nil {
		return nil, err
	}
	engine := rawdb.PreexistingDatabase(dbPath)
	var kv ethdb.KeyValueStore
	switch engine {
	case rawdb.DBLeveldb:
		kv, err = openLevelReadOnly(dbPath, opts.CacheMB, opts.Handles)
	case rawdb.DBPebble:
		if pebble.NeedsV1(dbPath) {
			kv, err = pebble.NewV1(dbPath, opts.CacheMB, opts.Handles, "", true)
		} else {
			kv, err = pebble.New(dbPath, opts.CacheMB, opts.Handles, "", true)
		}
	default:
		return nil, fmt.Errorf("no recognized Geth database in %s", dbPath)
	}
	if err != nil {
		return nil, fmt.Errorf("open chaindata read-only: %w", err)
	}
	db, err := rawdb.Open(kv, rawdb.OpenOptions{Ancient: ancient, ReadOnly: true})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open chain freezer read-only: %w", err), kv.Close())
	}
	source := &Source{db: db, base: db}
	defer func() {
		if err != nil {
			err = errors.Join(err, source.Close())
		}
	}()
	source.info = Inventory{ChainData: dbPath, Ancient: ancient, Engine: engine}
	source.state, err = openHistory(ancient, rawdb.MerkleStateFreezerName, rawdb.NewStateFreezer)
	if err != nil {
		return nil, err
	}
	source.trie, err = openHistory(ancient, rawdb.MerkleTrienodeFreezerName, rawdb.NewTrienodeFreezer)
	if err != nil {
		return nil, err
	}
	if err := source.loadInventory(opts.Journal); err != nil {
		return nil, err
	}
	return source, nil
}

func chainDataPath(path string) (string, error) {
	if path == "" {
		return "", errors.New("provide --datadir")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	for _, candidate := range []string{filepath.Join(path, "geth", "chaindata"), filepath.Join(path, "chaindata"), path} {
		if rawdb.PreexistingDatabase(candidate) != "" {
			return filepath.EvalSymlinks(candidate)
		}
	}
	return "", fmt.Errorf("could not find Geth chaindata under %s", path)
}

func requireLock(dir, name string) error {
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("input lock file %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("input lock path is not a regular file: %s", path)
	}
	return nil
}

func openHistory(dir, name string, open func(string, bool) (ethdb.ResettableAncientStore, error)) (ethdb.ResettableAncientStore, error) {
	path := filepath.Join(dir, name)
	// Geth's resettable freezer removes a leftover reset directory even when
	// requested read-only. Reject that state before calling the opener.
	if _, err := os.Lstat(path + ".tmp"); err == nil {
		return nil, fmt.Errorf("freezer has a pending reset directory: %s.tmp", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if err := requireLock(path, "FLOCK"); err != nil {
		return nil, err
	}
	store, err := open(dir, true)
	if err != nil {
		return nil, fmt.Errorf("open %s freezer read-only: %w", name, err)
	}
	return store, nil
}

func readBounds(store ethdb.AncientReader, meta func(ethdb.AncientReader, uint64) (HistoryMeta, error)) (Bounds, error) {
	if store == nil {
		return Bounds{}, nil
	}
	head, err := store.Ancients()
	if err != nil {
		return Bounds{}, err
	}
	tail, err := store.Tail(rawdb.DefaultHistoryGroup)
	if err != nil || tail > head {
		return Bounds{}, fmt.Errorf("invalid freezer bounds (%d, %d], tail error %v", tail, head, err)
	}
	result := Bounds{Tail: tail, Head: head, Available: head > tail}
	if result.Available {
		first, err := meta(store, tail+1)
		if err != nil {
			return result, fmt.Errorf("first transition %d: %w", tail+1, err)
		}
		last, err := meta(store, head)
		if err != nil {
			return result, fmt.Errorf("last transition %d: %w", head, err)
		}
		result.FirstBlock, result.LastBlock = first.Block, last.Block
	}
	return result, nil
}

func (source *Source) loadInventory(journal string) error {
	info := &source.info
	info.Genesis = rawdb.ReadCanonicalHash(source.db, 0)
	info.HeadHash = rawdb.ReadHeadHeaderHash(source.db)
	head, ok := rawdb.ReadHeaderNumber(source.db, info.HeadHash)
	if !ok || info.Genesis == (common.Hash{}) {
		return errors.New("Geth database lacks canonical genesis or head metadata")
	}
	info.Head = head
	info.PersistentID = rawdb.ReadPersistentStateID(source.db)
	info.AnchorID = info.PersistentID
	info.AnchorRoot = types.EmptyRootHash
	if blob := rawdb.ReadAccountTrieNode(source.db, nil); len(blob) != 0 {
		info.AnchorRoot = crypto.Keccak256Hash(blob)
	}
	var err error
	info.State, err = readBounds(source.state, ReadStateMeta)
	if err != nil {
		return fmt.Errorf("state history: %w", err)
	}
	info.Trie, err = readBounds(source.trie, ReadTrieMeta)
	if err != nil {
		return fmt.Errorf("trienode history: %w", err)
	}
	info.StateIndexHead, info.TrieIndexHead, err = ReadIndexHeads(source.db)
	if err != nil {
		return fmt.Errorf("history index metadata: %w", err)
	}
	if err := source.loadJournal(journal); err != nil {
		return err
	}
	// Bounds are state IDs, not block heights. In particular, an unchanged
	// block does not create a new pathdb state ID or freezer entry.
	for _, item := range []struct {
		bounds Bounds
		store  ethdb.AncientReader
		meta   func(ethdb.AncientReader, uint64) (HistoryMeta, error)
	}{
		{info.State, source.state, ReadStateMeta},
		{info.Trie, source.trie, ReadTrieMeta},
	} {
		if !item.bounds.Available {
			continue
		}
		if info.AnchorID > item.bounds.Tail && info.AnchorID <= item.bounds.Head {
			meta, err := item.meta(item.store, info.AnchorID)
			if err != nil {
				return err
			}
			if meta.Root != info.AnchorRoot {
				return fmt.Errorf("state ID %d freezer root %s differs from disk layer root %s", info.AnchorID, meta.Root, info.AnchorRoot)
			}
			if info.AnchorKnown && info.AnchorBlock != meta.Block {
				return fmt.Errorf("freezers disagree on the anchor block for state ID %d", info.AnchorID)
			}
			info.AnchorBlock, info.AnchorKnown = meta.Block, true
		}
	}
	if !info.AnchorKnown && info.AnchorID == 0 {
		genesis, err := source.header(0, info.Genesis)
		if err != nil {
			return err
		}
		info.AnchorKnown = info.AnchorRoot == genesis.Root
	}
	return nil
}

func (source *Source) Inventory() Inventory {
	return source.info
}

func (source *Source) header(number uint64, hash common.Hash) (headerPoint, error) {
	canonical := rawdb.ReadCanonicalHash(source.db, number)
	if hash == (common.Hash{}) {
		hash = canonical
	}
	if canonical == (common.Hash{}) || canonical != hash {
		return headerPoint{}, fmt.Errorf("block %d: canonical hash %s, expected %s", number, canonical, hash)
	}
	header := rawdb.ReadHeader(source.db, hash, number)
	if header == nil || header.Number == nil || !header.Number.IsUint64() || header.Number.Uint64() != number || header.Hash() != hash {
		return headerPoint{}, fmt.Errorf("block %d: invalid or missing canonical header %s", number, hash)
	}
	return headerPoint{Number: number, Hash: hash, Parent: header.ParentHash, Root: header.Root}, nil
}

func (source *Source) Close() error {
	var err error
	if source.trie != nil {
		err = errors.Join(err, source.trie.Close())
	}
	if source.state != nil {
		err = errors.Join(err, source.state.Close())
	}
	return errors.Join(err, source.db.Close())
}
