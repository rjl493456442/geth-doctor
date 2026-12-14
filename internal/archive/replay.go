// SPDX-License-Identifier: LGPL-3.0-or-later
// The reverse-state trie checks are adapted from go-ethereum triedb/pathdb/execute.go.
// Copyright 2024 The go-ethereum Authors

package archive

import (
	"bytes"
	"context"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/ethereum/go-ethereum/trie/trienode"
	"github.com/ethereum/go-ethereum/triedb/database"
)

// pathView serves the current post-state. An empty scratch value is a
// tombstone that shadows a node in the immutable base.
type pathView struct {
	base    ethdb.KeyValueReader
	scratch ethdb.KeyValueReader
}

func pathNodeKey(owner common.Hash, path []byte, scratch bool) []byte {
	prefix := rawdb.TrieNodeAccountPrefix
	if owner != (common.Hash{}) {
		prefix = rawdb.TrieNodeStoragePrefix
	}
	key := make([]byte, 0, 1+len(prefix)+common.HashLength+len(path))
	if scratch {
		key = append(key, 'N')
	}
	key = append(key, prefix...)
	if owner != (common.Hash{}) {
		key = append(key, owner[:]...)
	}
	return append(key, path...)
}

func lookupNodeKey(db ethdb.KeyValueReader, key []byte) ([]byte, bool, error) {
	value, err := db.Get(key)
	if err == nil {
		return value, true, nil
	}
	// KeyValueReader does not define a shared not-found error. Has
	// distinguishes absence from backend failures across the supported stores.
	exists, hasErr := db.Has(key)
	if hasErr != nil {
		return nil, false, hasErr
	}
	if exists {
		return nil, false, err
	}
	return nil, false, nil
}

func (view pathView) blob(owner common.Hash, path []byte) ([]byte, error) {
	if view.scratch != nil {
		value, exists, err := lookupNodeKey(view.scratch, pathNodeKey(owner, path, true))
		if err != nil || exists {
			return value, err
		}
	}
	value, _, err := lookupNodeKey(view.base, pathNodeKey(owner, path, false))
	return value, err
}

func (view pathView) NodeReader(common.Hash) (database.NodeReader, error) {
	return view, nil
}

func (view pathView) Node(owner common.Hash, path []byte, want common.Hash) ([]byte, error) {
	blob, err := view.blob(owner, path)
	if err != nil {
		return nil, err
	}
	if len(blob) == 0 {
		return nil, fmt.Errorf("missing trie node owner=%s path=%x hash=%s", owner, path, want)
	}
	if got := crypto.Keccak256Hash(blob); got != want {
		return nil, fmt.Errorf("trie node owner=%s path=%x hash=%s, want %s", owner, path, got, want)
	}
	return blob, nil
}

// VerifyAnchor authenticates all reachable account and storage nodes against
// root, and streams flat accounts and storage alongside their trie leaves.
func VerifyAnchor(ctx context.Context, base ethdb.KeyValueStore, root common.Hash) error {
	if root == (common.Hash{}) {
		return fmt.Errorf("missing anchor state root")
	}
	view := pathView{base: base}
	accountTrie, err := trie.New(trie.StateTrieID(root), view)
	if err != nil {
		return fmt.Errorf("anchor account trie: %w", err)
	}
	accountNodes, err := accountTrie.NodeIterator(nil)
	if err != nil {
		return err
	}
	flatAccounts := rawdb.NewKeyLengthIterator(base.NewIterator(rawdb.SnapshotAccountPrefix, nil), len(rawdb.SnapshotAccountPrefix)+common.HashLength)
	defer flatAccounts.Release()
	flatStorage := rawdb.NewKeyLengthIterator(base.NewIterator(rawdb.SnapshotStoragePrefix, nil), len(rawdb.SnapshotStoragePrefix)+2*common.HashLength)
	defer flatStorage.Release()
	storageReady := flatStorage.Next()
	accounts := trie.NewIterator(accountNodes)
	for accounts.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(accounts.Key) != common.HashLength {
			return fmt.Errorf("invalid anchor account key length: %x", accounts.Key)
		}
		owner := common.BytesToHash(accounts.Key)
		var account types.StateAccount
		if err := rlp.DecodeBytes(accounts.Value, &account); err != nil {
			return fmt.Errorf("decode anchor account %s: %w", owner, err)
		}
		if len(account.CodeHash) != common.HashLength {
			return fmt.Errorf("invalid anchor account %s code hash length: %d", owner, len(account.CodeHash))
		}
		if account.Root == (common.Hash{}) {
			return fmt.Errorf("invalid anchor account %s storage root", owner)
		}
		if !flatAccounts.Next() {
			if err := flatAccounts.Error(); err != nil {
				return err
			}
			return fmt.Errorf("missing flat account %s", owner)
		}
		if !bytes.Equal(flatAccounts.Key()[len(rawdb.SnapshotAccountPrefix):], accounts.Key) {
			return fmt.Errorf("anchor account keys differ: trie=%s flat=%x", owner, flatAccounts.Key())
		}
		if !bytes.Equal(flatAccounts.Value(), types.SlimAccountRLP(account)) {
			return fmt.Errorf("anchor flat account %s differs from trie", owner)
		}

		if account.Root != types.EmptyRootHash {
			storage, err := trie.New(trie.StorageTrieID(root, owner, account.Root), view)
			if err != nil {
				return fmt.Errorf("anchor storage trie owner=%s: %w", owner, err)
			}
			storageNodes, err := storage.NodeIterator(nil)
			if err != nil {
				return err
			}
			slots := trie.NewIterator(storageNodes)
			for slots.Next() {
				if err := ctx.Err(); err != nil {
					return err
				}
				if len(slots.Key) != common.HashLength || !canonicalStorageValue(slots.Value) {
					return fmt.Errorf("invalid anchor storage leaf owner=%s slot=%x", owner, slots.Key)
				}
				if !storageReady {
					if err := flatStorage.Error(); err != nil {
						return err
					}
					return fmt.Errorf("missing flat storage owner=%s slot=%x", owner, slots.Key)
				}
				key := flatStorage.Key()[len(rawdb.SnapshotStoragePrefix):]
				if !bytes.Equal(key[:common.HashLength], owner[:]) || !bytes.Equal(key[common.HashLength:], slots.Key) {
					return fmt.Errorf("anchor storage keys differ: trie=%s/%x flat=%x", owner, slots.Key, flatStorage.Key())
				}
				if !bytes.Equal(flatStorage.Value(), slots.Value) {
					return fmt.Errorf("anchor flat storage differs from trie owner=%s slot=%x", owner, slots.Key)
				}
				storageReady = flatStorage.Next()
			}
			if slots.Err != nil {
				return fmt.Errorf("anchor storage trie owner=%s: %w", owner, slots.Err)
			}
		}
		if storageReady && bytes.Compare(flatStorage.Key()[len(rawdb.SnapshotStoragePrefix):len(rawdb.SnapshotStoragePrefix)+common.HashLength], owner[:]) <= 0 {
			return fmt.Errorf("extra anchor flat storage key %x", flatStorage.Key())
		}
	}
	if accounts.Err != nil {
		return fmt.Errorf("anchor account trie: %w", accounts.Err)
	}
	if flatAccounts.Next() {
		return fmt.Errorf("extra anchor flat account key %x", flatAccounts.Key())
	}
	if err := flatAccounts.Error(); err != nil {
		return err
	}
	if storageReady {
		return fmt.Errorf("extra anchor flat storage key %x", flatStorage.Key())
	}
	if err := flatStorage.Error(); err != nil {
		return err
	}
	return ctx.Err()
}

func canonicalStorageValue(encoded []byte) bool {
	value, rest, err := rlp.SplitString(encoded)
	return err == nil && len(rest) == 0 && len(value) > 0 && len(value) <= common.HashLength && value[0] != 0
}

// replayState computes the preceding root and returns the independently
// derived mutations of the stored trie nodes. All reads use the post-state.
func replayState(view pathView, state StateHistory) (*trienode.MergedNodeSet, error) {
	accounts, err := trie.New(trie.StateTrieID(state.Meta.Root), view)
	if err != nil {
		return nil, fmt.Errorf("post-state account trie: %w", err)
	}
	for address := range state.Storage {
		if _, ok := state.Accounts[address]; !ok {
			return nil, fmt.Errorf("storage changes missing account %s", address)
		}
	}
	changes := trienode.NewMergedNodeSet()
	for address, encoded := range state.Accounts {
		owner := crypto.Keccak256Hash(address[:])
		postValue, err := accounts.Get(owner[:])
		if err != nil {
			return nil, fmt.Errorf("post-state account %s: %w", address, err)
		}
		post := types.NewEmptyStateAccount()
		if len(postValue) != 0 {
			if err := rlp.DecodeBytes(postValue, post); err != nil {
				return nil, fmt.Errorf("decode post-state account %s: %w", address, err)
			}
		}
		prior := types.NewEmptyStateAccount()
		if len(encoded) != 0 {
			prior, err = types.FullAccount(encoded)
			if err != nil {
				return nil, fmt.Errorf("decode historical account %s: %w", address, err)
			}
			if len(prior.CodeHash) != common.HashLength || !bytes.Equal(types.SlimAccountRLP(*prior), encoded) {
				return nil, fmt.Errorf("noncanonical historical account %s", address)
			}
		} else if len(postValue) == 0 {
			return nil, fmt.Errorf("history marks absent post-state account %s for deletion", address)
		}
		slots := state.Storage[address]
		if len(slots) != 0 || post.Root != prior.Root {
			storage, err := trie.New(trie.StorageTrieID(state.Meta.Root, owner, post.Root), view)
			if err != nil {
				return nil, fmt.Errorf("post-state storage trie account=%s: %w", address, err)
			}
			for slot, value := range slots {
				if len(value) != 0 && (len(encoded) == 0 || !canonicalStorageValue(value)) {
					return nil, fmt.Errorf("invalid historical storage value account=%s slot=%s", address, slot)
				}
				storageKey := slot
				if state.RawStorageKeys {
					storageKey = crypto.Keccak256Hash(slot[:])
				}
				if err := storage.Update(storageKey[:], value); err != nil {
					return nil, fmt.Errorf("restore historical storage account=%s slot=%s: %w", address, slot, err)
				}
			}
			got, storageChanges := storage.Commit(false)
			if got != prior.Root {
				return nil, fmt.Errorf("historical storage root mismatch account=%s got=%s want=%s", address, got, prior.Root)
			}
			if storageChanges != nil {
				if err := changes.Merge(storageChanges); err != nil {
					return nil, err
				}
			}
		}
		var priorValue []byte
		if len(encoded) != 0 {
			priorValue, err = rlp.EncodeToBytes(prior)
			if err != nil {
				return nil, fmt.Errorf("encode historical account %s: %w", address, err)
			}
		}
		if err := accounts.Update(owner[:], priorValue); err != nil {
			return nil, fmt.Errorf("restore historical account %s: %w", address, err)
		}
	}
	got, accountChanges := accounts.Commit(false)
	if got != state.Meta.Parent {
		return nil, fmt.Errorf("historical account root mismatch got=%s want=%s", got, state.Meta.Parent)
	}
	if accountChanges != nil {
		if err := changes.Merge(accountChanges); err != nil {
			return nil, err
		}
	}
	return changes, nil
}

// ReplayTransition verifies both reverse histories and stages the authenticated
// node changes in batch. The caller must commit batch together with its cursor,
// or discard batch after any error.
func ReplayTransition(base ethdb.KeyValueStore, scratch ethdb.KeyValueStore, batch ethdb.Batch, state StateHistory, nodes TrieHistory) error {
	if state.Meta.Block != nodes.Meta.Block || state.Meta.Root != nodes.Meta.Root || state.Meta.Parent != nodes.Meta.Parent {
		return fmt.Errorf("state and trie history refer to different transitions")
	}
	view := pathView{base: base, scratch: scratch}
	expected, err := replayState(view, state)
	if err != nil {
		return fmt.Errorf("state history: %w", err)
	}

	// A root match alone does not prove that all historical path payloads
	// exist. Require a raw record for every independently derived mutation
	// with different before and after blobs.
	for owner, set := range expected.Sets {
		for path, node := range set.Nodes {
			if bytes.Equal(node.Blob, set.Origins[path]) {
				continue
			}
			if _, exists := nodes.Nodes[owner][path]; !exists {
				return newMissingTrieHistoryRecord(view, state, nodes, owner, path)
			}
		}
	}
	for owner, paths := range nodes.Nodes {
		for path, payload := range paths {
			var post, prior []byte
			set := expected.Sets[owner]
			if set != nil && set.Nodes[path] != nil {
				post, prior = set.Origins[path], set.Nodes[path].Blob
			} else {
				// The forward writer can emit a redundant record for a path
				// that the inverse state computation leaves unchanged.
				unchanged, err := view.blob(owner, []byte(path))
				if err != nil {
					return fmt.Errorf("read unchanged trie node owner=%s path=%x: %w", owner, path, err)
				}
				post, prior = unchanged, unchanged
			}
			decoded, err := DecodeTriePayload(payload, post)
			if err != nil {
				return fmt.Errorf("decode trie history owner=%s path=%x: %w", owner, path, err)
			}
			if !bytes.Equal(decoded, prior) {
				return fmt.Errorf("trie history mismatch owner=%s path=%x got=%s want=%s", owner, path, crypto.Keccak256Hash(decoded), crypto.Keccak256Hash(prior))
			}
			if bytes.Equal(decoded, post) {
				continue
			}
			if err := stageHistoricalNode(base, batch, owner, []byte(path), decoded); err != nil {
				return fmt.Errorf("stage historical trie node owner=%s path=%x: %w", owner, path, err)
			}
		}
	}
	return nil
}

type missingTrieHistoryRecord struct {
	owner   common.Hash
	path    string
	details string
}

func (err *missingTrieHistoryRecord) Error() string {
	return fmt.Sprintf("missing trie history record owner=%s path=%q %s", err.owner, fmt.Sprintf("%x", err.path), err.details)
}

func newMissingTrieHistoryRecord(view pathView, state StateHistory, nodes TrieHistory, owner common.Hash, path string) *missingTrieHistoryRecord {
	_, accountRootStored := nodes.Nodes[common.Hash{}][""]
	details := fmt.Sprintf("stored_owners=%d stored_owner_paths=%d stored_account_root=%t",
		len(nodes.Nodes), len(nodes.Nodes[owner]), accountRootStored)
	result := &missingTrieHistoryRecord{owner: owner, path: path, details: details}
	if owner == (common.Hash{}) {
		return result
	}
	for addr, encoded := range state.Accounts {
		if crypto.Keccak256Hash(addr[:]) != owner {
			continue
		}
		result.details += fmt.Sprintf(" account=%s changed_slots=%d", addr, len(state.Storage[addr]))
		parentStorage, postStorage, err := storageRootsAtTransition(view, state.Meta.Root, owner, encoded)
		if err != nil {
			result.details += fmt.Sprintf(" storage_root_diagnostic=%q", err)
		} else {
			result.details += fmt.Sprintf(" parent_storage_root=%s post_storage_root=%s", parentStorage, postStorage)
		}
		break
	}
	return result
}

func storageRootsAtTransition(view pathView, root, owner common.Hash, priorAccount []byte) (common.Hash, common.Hash, error) {
	parentStorage, postStorage := types.EmptyRootHash, types.EmptyRootHash
	if len(priorAccount) > 0 {
		account, err := types.FullAccount(priorAccount)
		if err != nil {
			return common.Hash{}, common.Hash{}, err
		}
		parentStorage = account.Root
	}
	accounts, err := trie.New(trie.StateTrieID(root), view)
	if err != nil {
		return common.Hash{}, common.Hash{}, err
	}
	postAccount, err := accounts.Get(owner[:])
	if err != nil {
		return common.Hash{}, common.Hash{}, err
	}
	if len(postAccount) > 0 {
		var account types.StateAccount
		if err := rlp.DecodeBytes(postAccount, &account); err != nil {
			return common.Hash{}, common.Hash{}, err
		}
		postStorage = account.Root
	}
	return parentStorage, postStorage, nil
}

func stageHistoricalNode(base ethdb.KeyValueReader, batch ethdb.Batch, owner common.Hash, path, blob []byte) error {
	key := pathNodeKey(owner, path, true)
	if len(blob) == 0 {
		// A deletion needs a tombstone only if it shadows an anchor node.
		// Otherwise release this scratch key once we rewind past its lifetime.
		exists, err := base.Has(pathNodeKey(owner, path, false))
		if err != nil {
			return err
		}
		if !exists {
			return batch.Delete(key)
		}
	}
	return batch.Put(key, blob)
}
