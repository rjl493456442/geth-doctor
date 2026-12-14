package archive

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
	"github.com/ethereum/go-ethereum/rlp"
)

type testIndexMutation struct {
	id        uint64
	extension []byte
}

func writeTestIndex(t *testing.T, db *memorydb.Database, cat indexCategory, identity []byte, block uint32, mutations ...testIndexMutation) {
	t.Helper()
	bitmapLen, err := cat.bitmapLen(identity)
	if err != nil {
		t.Fatal(err)
	}
	var (
		data, restarts []byte
		last           uint64
	)
	bitmap := make([]byte, bitmapLen)
	for i, mutation := range mutations {
		if i%indexRestartInterval == 0 {
			restarts = binary.BigEndian.AppendUint16(restarts, uint16(len(data)))
			data = binary.AppendUvarint(data, mutation.id)
		} else {
			data = binary.AppendUvarint(data, mutation.id-last)
		}
		if bitmapLen != 0 {
			data = binary.AppendUvarint(data, uint64(len(mutation.extension)))
			data = append(data, mutation.extension...)
			for _, id := range mutation.extension {
				if id != 0 && id <= 127 {
					bit := id - 1
					bitmap[bit/8] |= 0x80 >> (bit % 8)
				}
			}
		}
		last = mutation.id
	}
	data = append(data, restarts...)
	data = append(data, byte(len(restarts)/2))
	metadata := binary.BigEndian.AppendUint64(nil, last)
	metadata = binary.BigEndian.AppendUint16(metadata, uint16(len(mutations)))
	metadata = binary.BigEndian.AppendUint32(metadata, block)
	metadata = append(metadata, bitmap...)
	metaKey := append(append([]byte{}, cat.metadataPrefix...), identity...)
	blockKey := append(append([]byte{}, cat.blockPrefix...), identity...)
	blockKey = binary.BigEndian.AppendUint32(blockKey, block)
	if err := db.Put(metaKey, metadata); err != nil {
		t.Fatal(err)
	}
	if err := db.Put(blockKey, data); err != nil {
		t.Fatal(err)
	}
}

func writeTestIndexHead(t *testing.T, db *memorydb.Database, key string, id uint64) {
	t.Helper()
	meta := struct {
		Version uint8
		Last    uint64
	}{0, id}
	encoded, err := rlp.EncodeToBytes(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Put([]byte(key), encoded); err != nil {
		t.Fatal(err)
	}
}

func TestReconcileStateIndex(t *testing.T) {
	db, scratch := memorydb.New(), memorydb.New()
	writeTestIndexHead(t, db, "LastStateHistoryIndex", 4)
	address := common.Address{0x11}
	owner := crypto.Keccak256Hash(address[:])
	rawSlot := common.Hash{0x23}
	hashedSlot := crypto.Keccak256Hash(rawSlot[:])
	baseSlots := append(owner.Bytes(), hashedSlot[:]...)
	mutations := []testIndexMutation{{id: 2}, {id: 4}}
	writeTestIndex(t, db, accountIndex, owner[:], 0, mutations...)
	writeTestIndex(t, db, storageIndex, baseSlots, 0, mutations...)
	batch := scratch.NewBatch()
	if err := RecordStateIndex(batch, 2, StateHistory{Accounts: map[common.Address][]byte{address: nil}, Storage: map[common.Address]map[common.Hash][]byte{address: {hashedSlot: nil}}}); err != nil {
		t.Fatal(err)
	}
	if err := RecordStateIndex(batch, 4, StateHistory{RawStorageKeys: true, Accounts: map[common.Address][]byte{address: nil}, Storage: map[common.Address]map[common.Hash][]byte{address: {rawSlot: nil}}}); err != nil {
		t.Fatal(err)
	}
	if err := batch.Write(); err != nil {
		t.Fatal(err)
	}
	for _, tail := range []uint64{0, 2} {
		if err := ValidateIndexes(context.Background(), db, scratch, tail, 4, 0, 0); err != nil {
			t.Fatalf("tail %d: %v", tail, err)
		}
	}
	writeTestIndex(t, db, storageIndex, baseSlots, 0, testIndexMutation{id: 2})
	if err := ValidateIndexes(context.Background(), db, scratch, 0, 4, 0, 0); err == nil || !strings.Contains(err.Error(), "state ID 4") {
		t.Fatalf("expected missing storage mutation, got %v", err)
	}
}

func TestReconcileTrieIndex(t *testing.T) {
	db, scratch := memorydb.New(), memorydb.New()
	writeTestIndexHead(t, db, "LastTrienodeHistoryIndex", 2)
	account := common.Hash{}
	storage := common.Hash{0x11}
	accountPath := "\x01\x03\x04"
	storagePath := "\x00\x00\x00"
	history := TrieHistory{Nodes: map[common.Hash]map[string][]byte{
		account: {"": nil, "\x01": nil, accountPath: nil, accountPath + "\x05": nil},
		storage: {"": nil, storagePath: nil},
	}}
	batch := scratch.NewBatch()
	if err := RecordTrieIndex(batch, 2, history); err != nil {
		t.Fatal(err)
	}
	if err := batch.Write(); err != nil {
		t.Fatal(err)
	}
	writeTestIndex(t, db, trienodeIndex, append(account.Bytes(), 1), 0, testIndexMutation{2, []byte{4}})
	writeTestIndex(t, db, trienodeIndex, append(account.Bytes(), accountPath...), 0, testIndexMutation{2, []byte{6}})
	// The descendant physical key sorts before its parent's block #1.
	writeTestIndex(t, db, trienodeIndex, storage[:], 1, testIndexMutation{2, []byte{17}})
	writeTestIndex(t, db, trienodeIndex, append(storage.Bytes(), storagePath...), 0, testIndexMutation{2, []byte{0}})
	if err := ValidateIndexes(context.Background(), db, scratch, 0, 0, 0, 2); err != nil {
		t.Fatal(err)
	}
	orphan := binary.BigEndian.AppendUint32(append(append([]byte{}, trienodeIndex.blockPrefix...), storage[:]...), 2)
	if err := db.Put(orphan, []byte{0}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateIndexes(context.Background(), db, scratch, 0, 0, 0, 2); err == nil || !strings.Contains(err.Error(), "orphan index block") {
		t.Fatalf("expected orphan trienode index block, got %v", err)
	}
	if err := db.Delete(orphan); err != nil {
		t.Fatal(err)
	}
	identity := append(account.Bytes(), accountPath...)
	writeTestIndex(t, db, trienodeIndex, identity, 0, testIndexMutation{2, []byte{7}})
	if err := ValidateIndexes(context.Background(), db, scratch, 0, 0, 0, 2); err == nil || !strings.Contains(err.Error(), "extension") {
		t.Fatalf("expected wrong extension error, got %v", err)
	}
}

func TestIndexRestartSections(t *testing.T) {
	db := memorydb.New()
	identity := common.Hash{1}
	mutations := make([]testIndexMutation, 300)
	for i := range mutations {
		mutations[i].id = uint64(i+1) * 19
	}
	writeTestIndex(t, db, accountIndex, identity[:], 0, mutations...)
	metaKey := append(append([]byte{}, accountIndex.metadataPrefix...), identity[:]...)
	blockKey := binary.BigEndian.AppendUint32(append(append([]byte{}, accountIndex.blockPrefix...), identity[:]...), 0)
	meta, err := db.Get(metaKey)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := db.Get(blockKey)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	err = walkIndexDescriptors(meta, 0, func(desc indexDescriptor) error {
		_, err := walkIndexBlock(blob, desc, 0, func(id uint64, _ []byte) error {
			if id != mutations[seen].id {
				t.Errorf("state ID %d, want %d", id, mutations[seen].id)
			}
			seen++
			return nil
		})
		return err
	})
	if err != nil || seen != len(mutations) {
		t.Fatalf("decoded %d mutations: %v", seen, err)
	}
}
