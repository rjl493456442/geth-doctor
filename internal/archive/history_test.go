package archive

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
)

func TestDecodeStateHistoryFormats(t *testing.T) {
	meta := HistoryMeta{Block: 17, Parent: common.Hash{0x10}, Root: common.Hash{0x20}}
	for version := range byte(2) {
		header := append([]byte{version}, meta.Parent[:]...)
		header = append(header, meta.Root[:]...)
		header = binary.BigEndian.AppendUint64(header, meta.Block)
		got, raw, err := decodeStateMeta(header)
		if err != nil || got != meta || raw != (version == 1) {
			t.Fatalf("decode of version %d returned %+v, %t, %v", version, got, raw, err)
		}
	}
	address, slot := common.Address{1}, common.Hash{2}
	account := types.SlimAccountRLP(*types.NewEmptyStateAccount())
	accountIndex := make([]byte, stateAccountSize)
	copy(accountIndex, address[:])
	accountIndex[20] = byte(len(account))
	binary.BigEndian.PutUint32(accountIndex[29:], 1)
	slotIndex := make([]byte, stateSlotSize)
	copy(slotIndex, slot[:])
	slotIndex[32] = 1
	slotData := []byte{10}
	state, err := decodeStateTables(accountIndex, slotIndex, account, slotData)
	if err != nil || !bytes.Equal(state.Accounts[address], account) || !bytes.Equal(state.Storage[address][slot], slotData) {
		t.Fatalf("could not read valid state tables: %+v, %v", state, err)
	}
	if _, err := decodeStateTables(accountIndex, slotIndex, account, []byte{10, 11}); err == nil {
		t.Fatal("accepted unreferenced slot data")
	}
	binary.BigEndian.PutUint32(accountIndex[29:], ^uint32(0))
	if _, err := decodeStateTables(accountIndex, slotIndex, account, slotData); err == nil {
		t.Fatal("accepted out-of-bounds slot count")
	}
}

func TestDecodeTrieRestartBounds(t *testing.T) {
	// One root path, followed by its restart (key offset, value offset), then count.
	keys := []byte{0, 0, 1}
	keys = binary.BigEndian.AppendUint32(keys, 0)
	keys = binary.BigEndian.AppendUint32(keys, 0)
	keys = binary.BigEndian.AppendUint32(keys, 1)
	nodes, err := decodeTrieOwner(keys, []byte{0})
	if err != nil || !bytes.Equal(nodes[""], []byte{0}) {
		t.Fatalf("invalid owner decode: %v, %v", nodes, err)
	}
	binary.BigEndian.PutUint32(keys[3:], ^uint32(0))
	if _, err := decodeTrieOwner(keys, []byte{0}); err == nil {
		t.Fatal("accepted out-of-bounds restart offset")
	}
	binary.BigEndian.PutUint32(keys[len(keys)-4:], ^uint32(0))
	if _, err := decodeTrieOwner(keys, []byte{0}); err == nil {
		t.Fatal("accepted out-of-bounds restart count")
	}
}

func TestDecodeTriePayloadFormats(t *testing.T) {
	leaf := []byte{0xc2, 0x20, 1}
	priorLeaf := []byte{0xc2, 0x20, 2}
	shortDelta := []byte{0x0b, 1, 2}
	checkpoint := append([]byte{0}, leaf...)
	for _, test := range []struct {
		name          string
		payload, post []byte
		want          []byte
	}{
		{"checkpoint", checkpoint, nil, leaf},
		{"absent checkpoint", []byte{0}, nil, nil},
		{"short delta", shortDelta, leaf, priorLeaf},
		{"noop delta", []byte{3}, leaf, leaf},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidateTriePayload(test.payload); err != nil {
				t.Fatal(err)
			}
			got, err := DecodeTriePayload(test.payload, test.post)
			if err != nil || !bytes.Equal(got, test.want) {
				t.Fatalf("decode returned %x, %v; want %x", got, err, test.want)
			}
		})
	}
	fields := make([][]byte, 17)
	for i := range fields {
		fields[i] = []byte{0x80}
	}
	fields[0], fields[15] = leaf, leaf
	branch, err := rlp.MergeListValues(fields)
	if err != nil {
		t.Fatal(err)
	}
	fields[0], fields[15] = []byte{0x80}, priorLeaf
	want, err := rlp.MergeListValues(fields)
	if err != nil {
		t.Fatal(err)
	}
	branchDelta := append([]byte{1, 0x80, 0x01, 1, 0x80, 3}, priorLeaf...)
	got, err := DecodeTriePayload(branchDelta, branch)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("branch decode returned %x, %v; want %x", got, err, want)
	}
	for _, bad := range [][]byte{nil, {2}, {1, 0}, {0x0b, 0}, {0x0b, 2, 1}, {0x0b, 1, 2, 3}, {0, 0xc2, 0x20, 1, 0}} {
		if err := ValidateTriePayload(bad); err == nil {
			t.Errorf("accepted malformed payload %x", bad)
		}
	}
	if _, err := DecodeTriePayload(shortDelta, branch); err == nil {
		t.Fatal("accepted a short delta against a branch")
	}
}
