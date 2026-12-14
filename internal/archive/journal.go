package archive

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/rlp"
)

// Geth journal version 3 begins with the persisted root followed by the logical
// disk layer. Recent in-memory diff layers follow that layer in the stream.
const journalVersion = 3

type journalOwner struct {
	Owner common.Hash
	Nodes []struct{ Path, Blob []byte }
}

type journalAccounts struct {
	Keys   []common.Hash
	Values [][]byte
}

type journalStorage struct {
	Owner  common.Hash
	Keys   []common.Hash
	Values [][]byte
}

func (source *Source) loadJournal(path string) error {
	explicit := path != ""
	if !explicit {
		path = filepath.Join(filepath.Dir(source.info.ChainData), "triedb", "merkle.journal")
	}
	var stream *rlp.Stream
	file, err := os.Open(path)
	if err == nil {
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			return fmt.Errorf("stat trie journal: %w", err)
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return fmt.Errorf("invalid trie journal: %s", path)
		}
		stream = rlp.NewStream(file, uint64(info.Size()))
	} else if !explicit && errors.Is(err, os.ErrNotExist) {
		blob := rawdb.ReadTrieJournal(source.db)
		if len(blob) == 0 {
			return nil
		}
		stream = rlp.NewStream(bytes.NewReader(blob), uint64(len(blob)))
	} else {
		return fmt.Errorf("open trie journal: %w", err)
	}
	version, err := stream.Uint64()
	if err != nil {
		return fmt.Errorf("read trie journal version: %w", err)
	}
	if version != journalVersion {
		return fmt.Errorf("unsupported trie journal version %d (expected %d)", version, journalVersion)
	}
	var persisted, root common.Hash
	if err := stream.Decode(&persisted); err != nil {
		return fmt.Errorf("read trie journal persistent root: %w", err)
	}
	if persisted != source.info.AnchorRoot {
		return fmt.Errorf("trie journal persistent root %s differs from chaindata root %s", persisted, source.info.AnchorRoot)
	}
	if err := stream.Decode(&root); err != nil {
		return fmt.Errorf("read trie journal disk-layer root: %w", err)
	}
	id, err := stream.Uint64()
	if err != nil {
		return fmt.Errorf("read trie journal state ID: %w", err)
	}
	if id < source.info.PersistentID {
		return fmt.Errorf("trie journal state ID %d precedes persisted ID %d", id, source.info.PersistentID)
	}
	var nodes []journalOwner
	if err := stream.Decode(&nodes); err != nil {
		return fmt.Errorf("read trie journal nodes: %w", err)
	}
	if raw, err := stream.Bool(); err != nil || raw {
		return fmt.Errorf("invalid trie journal disk-layer storage flag: %t (%v)", raw, err)
	}
	var accounts journalAccounts
	if err := stream.Decode(&accounts); err != nil {
		return fmt.Errorf("read trie journal flat accounts: %w", err)
	}
	var storage []journalStorage
	if err := stream.Decode(&storage); err != nil {
		return fmt.Errorf("read trie journal flat storage: %w", err)
	}
	base, err := makeJournalOverlay(source.db, nodes, accounts, storage)
	if err != nil {
		return err
	}
	got := types.EmptyRootHash
	if blob := rawdb.ReadAccountTrieNode(base, nil); len(blob) != 0 {
		got = crypto.Keccak256Hash(blob)
	}
	if got != root {
		return fmt.Errorf("trie journal disk-layer root: expected %s, got %s", root, got)
	}
	source.base = base
	source.info.AnchorID, source.info.AnchorRoot = id, root
	return nil
}

type journalOverlay struct {
	ethdb.KeyValueStore
	entries map[string][]byte
	keys    []string
}

func makeJournalOverlay(base ethdb.KeyValueStore, nodes []journalOwner, accounts journalAccounts, storage []journalStorage) (*journalOverlay, error) {
	overlay := &journalOverlay{KeyValueStore: base, entries: make(map[string][]byte)}
	put := func(value []byte, parts ...[]byte) error {
		var buffer strings.Builder
		for _, part := range parts {
			buffer.Write(part)
		}
		key := buffer.String()
		if _, exists := overlay.entries[key]; exists {
			return fmt.Errorf("duplicate trie journal key %x", key)
		}
		overlay.entries[key] = value // An empty value masks the persisted key.
		overlay.keys = append(overlay.keys, key)
		return nil
	}
	for _, owner := range nodes {
		for _, node := range owner.Nodes {
			if len(node.Path) > common.HashLength*2 || bytes.IndexFunc(node.Path, func(n rune) bool { return n > 15 }) >= 0 {
				return nil, fmt.Errorf("invalid trie journal path %x (owner %s)", node.Path, owner.Owner)
			}
			var err error
			if owner.Owner == (common.Hash{}) {
				err = put(node.Blob, rawdb.TrieNodeAccountPrefix, node.Path)
			} else {
				err = put(node.Blob, rawdb.TrieNodeStoragePrefix, owner.Owner[:], node.Path)
			}
			if err != nil {
				return nil, err
			}
		}
	}
	if len(accounts.Keys) != len(accounts.Values) {
		return nil, errors.New("trie journal account key/value counts differ")
	}
	for i, key := range accounts.Keys {
		if err := put(accounts.Values[i], rawdb.SnapshotAccountPrefix, key[:]); err != nil {
			return nil, err
		}
	}
	for _, group := range storage {
		if len(group.Keys) != len(group.Values) {
			return nil, fmt.Errorf("trie journal storage key/value counts differ for %s", group.Owner)
		}
		for i, key := range group.Keys {
			if err := put(group.Values[i], rawdb.SnapshotStoragePrefix, group.Owner[:], key[:]); err != nil {
				return nil, err
			}
		}
	}
	sort.Strings(overlay.keys)
	return overlay, nil
}

func (base *journalOverlay) Has(key []byte) (bool, error) {
	if value, exists := base.entries[string(key)]; exists {
		return len(value) != 0, nil
	}
	return base.KeyValueStore.Has(key)
}

func (base *journalOverlay) Get(key []byte) ([]byte, error) {
	if value, exists := base.entries[string(key)]; exists {
		return value, nil
	}
	return base.KeyValueStore.Get(key)
}

func (base *journalOverlay) NewIterator(prefix, start []byte) ethdb.Iterator {
	first := sort.SearchStrings(base.keys, string(prefix)+string(start))
	return &journalIterator{input: base.KeyValueStore.NewIterator(prefix, start), overlay: base, first: first, prefix: string(prefix)}
}

type journalIterator struct {
	input    ethdb.Iterator
	overlay  *journalOverlay
	first    int
	prefix   string
	inputSet bool
	started  bool
	consume  bool
	key      []byte
	value    []byte
}

func (it *journalIterator) Next() bool {
	if !it.started || it.consume {
		it.inputSet = it.input.Next()
		it.started = true
		it.consume = false
	}
	for {
		if it.input.Error() != nil {
			return false
		}
		if it.first == len(it.overlay.keys) || !strings.HasPrefix(it.overlay.keys[it.first], it.prefix) {
			if !it.inputSet {
				return false
			}
			it.key, it.value, it.consume = it.input.Key(), it.input.Value(), true
			return true
		}
		key := it.overlay.keys[it.first]
		if it.inputSet && string(it.input.Key()) < key {
			it.key, it.value, it.consume = it.input.Key(), it.input.Value(), true
			return true
		}
		it.first++
		if it.inputSet && string(it.input.Key()) == key {
			it.inputSet = it.input.Next()
		}
		if value := it.overlay.entries[key]; len(value) > 0 {
			it.key, it.value = []byte(key), value
			return true
		}
	}
}

func (it *journalIterator) Error() error  { return it.input.Error() }
func (it *journalIterator) Key() []byte   { return it.key }
func (it *journalIterator) Value() []byte { return it.value }
func (it *journalIterator) Release()      { it.input.Release() }
