package archive

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

func fixtureCommit(t *testing.T, db *memorydb.Database, history TrieHistory, tree *trie.Trie) common.Hash {
	t.Helper()
	root, set := tree.Commit(false)
	if set == nil {
		return root
	}
	history.Nodes[set.Owner] = make(map[string][]byte)
	for path, node := range set.Nodes {
		history.Nodes[set.Owner][path] = append([]byte{0}, set.Origins[path]...)
		key := pathNodeKey(set.Owner, []byte(path), false)
		var err error
		if node.IsDeleted() {
			err = db.Delete(key)
		} else {
			err = db.Put(key, node.Blob)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestReplayTransitions(t *testing.T) {
	base, scratch := memorydb.New(), memorydb.New()
	address, slot := common.HexToAddress("0x123"), common.HexToHash("0x1")
	owner, slotHash := crypto.Keccak256Hash(address[:]), crypto.Keccak256Hash(slot[:])
	view := pathView{base: base}
	account := types.NewEmptyStateAccount()
	root := types.EmptyRootHash
	var states []StateHistory
	var nodes []TrieHistory
	var storageRoots []common.Hash
	var priorSlim, priorSlot []byte
	for i, value := range [][]byte{{1}, {2}, nil} {
		accounts, err := trie.New(trie.StateTrieID(root), view)
		if err != nil {
			t.Fatal(err)
		}
		storage, err := trie.New(trie.StorageTrieID(root, owner, account.Root), view)
		if err != nil {
			t.Fatal(err)
		}
		if err := storage.Update(slotHash[:], value); err != nil {
			t.Fatal(err)
		}
		history := TrieHistory{Nodes: make(map[common.Hash]map[string][]byte)}
		account.Root = fixtureCommit(t, base, history, storage)
		storageRoots = append(storageRoots, account.Root)
		if i == 1 {
			// The storage root is a short MPT node with only its value field
			// changed. Exercise decoding against the authenticated post blob.
			history.Nodes[owner][""] = []byte{0x0b, 1, 1}
		}
		account.Nonce++
		var encoded []byte
		if len(value) == 0 {
			rawdb.DeleteAccountSnapshot(base, owner)
			rawdb.DeleteStorageSnapshot(base, owner, slotHash)
		} else {
			encoded, err = rlp.EncodeToBytes(account)
			if err != nil {
				t.Fatal(err)
			}
			rawdb.WriteAccountSnapshot(base, owner, types.SlimAccountRLP(*account))
			rawdb.WriteStorageSnapshot(base, owner, slotHash, value)
		}
		if err := accounts.Update(owner[:], encoded); err != nil {
			t.Fatal(err)
		}
		next := fixtureCommit(t, base, history, accounts)
		history.Meta = HistoryMeta{Block: uint64(i + 1), Root: next, Parent: root}
		state := StateHistory{
			Meta: history.Meta, RawStorageKeys: i != 0,
			Accounts: map[common.Address][]byte{address: priorSlim},
			Storage:  make(map[common.Address]map[common.Hash][]byte),
		}
		slotID := slot
		if !state.RawStorageKeys {
			slotID = slotHash
		}
		state.Storage[address] = map[common.Hash][]byte{slotID: priorSlot}
		states, nodes = append(states, state), append(nodes, history)
		root, priorSlim, priorSlot = next, types.SlimAccountRLP(*account), value
		if err := VerifyAnchor(t.Context(), base, root); err != nil {
			t.Fatal(err)
		}
	}

	rawdb.WriteStorageSnapshot(base, owner, slotHash, []byte{1})
	if err := VerifyAnchor(t.Context(), base, root); err == nil || !strings.Contains(err.Error(), "extra anchor flat storage") {
		t.Fatalf("expected extra flat slot, got %v", err)
	}
	rawdb.DeleteStorageSnapshot(base, owner, slotHash)

	for i := len(states) - 1; i >= 0; i-- {
		state, history := states[i], nodes[i]
		if i == 1 {
			accountNodes := history.Nodes[common.Hash{}]
			payload := bytes.Clone(accountNodes[""])
			delete(accountNodes, "")
			if err := ReplayTransition(base, scratch, scratch.NewBatch(), state, history); err == nil || !strings.Contains(err.Error(), "missing trie history record") {
				t.Fatalf("expected missing trie record, got %v", err)
			}
			accountNodes[""] = []byte{0}
			if err := ReplayTransition(base, scratch, scratch.NewBatch(), state, history); err == nil || !strings.Contains(err.Error(), "trie history mismatch") {
				t.Fatalf("expected wrong trie payload, got %v", err)
			}
			accountNodes[""] = payload

			storageNodes := history.Nodes[owner]
			storagePayload := storageNodes[""]
			delete(storageNodes, "")
			var missing *missingTrieHistoryRecord
			err := ReplayTransition(base, scratch, scratch.NewBatch(), state, history)
			if !errors.As(err, &missing) || missing.owner != owner || missing.path != "" {
				t.Fatalf("expected missing storage root for %s, got %v", owner, err)
			}
			for _, field := range []string{
				"stored_owners=2 stored_owner_paths=0 stored_account_root=true",
				"account=" + address.Hex(),
				"changed_slots=1",
				"parent_storage_root=" + storageRoots[i-1].Hex(),
				"post_storage_root=" + storageRoots[i].Hex(),
			} {
				if !strings.Contains(err.Error(), field) {
					t.Fatalf("missing diagnostic %q in %v", field, err)
				}
			}
			storageNodes[""] = storagePayload

			prior := state.Storage[address][slot]
			state.Storage[address][slot] = []byte{3}
			if err := ReplayTransition(base, scratch, scratch.NewBatch(), state, history); err == nil || !strings.Contains(err.Error(), "historical storage root mismatch") {
				t.Fatalf("expected wrong historical storage value, got %v", err)
			}
			state.Storage[address][slot] = prior
		}
		batch := scratch.NewBatch()
		if err := ReplayTransition(base, scratch, batch, state, history); err != nil {
			t.Fatalf("replay block %d: %v", state.Meta.Block, err)
		}
		if err := batch.Write(); err != nil {
			t.Fatal(err)
		}
		blob, err := (pathView{base: base, scratch: scratch}).blob(common.Hash{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(blob) != 0 && crypto.Keccak256Hash(blob) != state.Meta.Parent {
			t.Fatalf("block %d root mismatch", state.Meta.Block)
		}
		if len(blob) == 0 && state.Meta.Parent != types.EmptyRootHash {
			t.Fatalf("block %d missing parent root", state.Meta.Block)
		}
	}
}

func TestReplayAccountTrieShapeChanges(t *testing.T) {
	base, scratch := memorydb.New(), memorydb.New()
	view := pathView{base: base}
	root := types.EmptyRootHash
	present := make(map[common.Address]uint64)
	var states []StateHistory
	var histories []TrieHistory
	for block := uint64(1); block <= 40; block++ {
		accounts, err := trie.New(trie.StateTrieID(root), view)
		if err != nil {
			t.Fatal(err)
		}
		history := TrieHistory{Nodes: make(map[common.Hash]map[string][]byte)}
		state := StateHistory{Accounts: make(map[common.Address][]byte)}
		for i := uint64(0); i < 5; i++ {
			index := (block + 3*i) % 23
			address := common.Address{byte(index)}
			owner := crypto.Keccak256Hash(address[:])
			nonce := present[address]
			account := types.NewEmptyStateAccount()
			account.Nonce = nonce
			state.Accounts[address] = nil
			if nonce != 0 {
				state.Accounts[address] = types.SlimAccountRLP(*account)
			}
			if nonce != 0 && (block+i)%3 == 0 {
				if err := accounts.Delete(owner[:]); err != nil {
					t.Fatal(err)
				}
				delete(present, address)
				rawdb.DeleteAccountSnapshot(base, owner)
				continue
			}
			account.Nonce++
			blob, err := rlp.EncodeToBytes(account)
			if err != nil {
				t.Fatal(err)
			}
			if err := accounts.Update(owner[:], blob); err != nil {
				t.Fatal(err)
			}
			present[address] = account.Nonce
			rawdb.WriteAccountSnapshot(base, owner, types.SlimAccountRLP(*account))
		}
		next := fixtureCommit(t, base, history, accounts)
		state.Meta = HistoryMeta{Block: block, Root: next, Parent: root}
		history.Meta = state.Meta
		states, histories = append(states, state), append(histories, history)
		root = next
	}
	if err := VerifyAnchor(t.Context(), base, root); err != nil {
		t.Fatal(err)
	}
	for i := len(states) - 1; i >= 0; i-- {
		batch := scratch.NewBatch()
		if err := ReplayTransition(base, scratch, batch, states[i], histories[i]); err != nil {
			t.Fatalf("replay block %d: %v", states[i].Meta.Block, err)
		}
		if err := batch.Write(); err != nil {
			t.Fatal(err)
		}
	}
}
