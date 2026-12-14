package archive

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/rlp"
)

const (
	historyMetaSize     = 1 + 2*common.HashLength + 8
	stateAccountSize    = common.AddressLength + 1 + 4 + 4 + 4
	stateSlotSize       = common.HashLength + 1 + 4
	trieOwnerSize       = common.HashLength + 4 + 4
	trieRestartInterval = 16
	maxTriePathLength   = 2 * common.HashLength
)

// HistoryMeta describes a stored transition from Parent to Root at Block.
type HistoryMeta struct {
	Block        uint64
	Parent, Root common.Hash
}

// StateHistory contains pre-transition flat account and storage values. Empty
// values denote absent accounts or slots. Version 0 stores already-hashed slots.
type StateHistory struct {
	Meta           HistoryMeta
	RawStorageKeys bool
	Accounts       map[common.Address][]byte
	Storage        map[common.Address]map[common.Hash][]byte
}

// TrieHistory contains encoded pre-transition node values and reverse deltas.
// Its keys are the trie owner hash and the node's unpacked nibble path.
type TrieHistory struct {
	Meta  HistoryMeta
	Nodes map[common.Hash]map[string][]byte
}

func readHistoryMeta(blob []byte) HistoryMeta {
	return HistoryMeta{
		Parent: common.Hash(blob[1:33]),
		Root:   common.Hash(blob[33:65]),
		Block:  binary.BigEndian.Uint64(blob[65:73]),
	}
}

func decodeStateMeta(blob []byte) (HistoryMeta, bool, error) {
	if len(blob) != historyMetaSize {
		return HistoryMeta{}, false, fmt.Errorf("state history metadata has %d bytes, want %d", len(blob), historyMetaSize)
	}
	if blob[0] > 1 {
		return HistoryMeta{}, false, fmt.Errorf("unsupported state history version %d", blob[0])
	}
	return readHistoryMeta(blob), blob[0] == 1, nil
}

// ReadStateMeta reads only the transition metadata from the state freezer.
func ReadStateMeta(store ethdb.AncientReader, id uint64) (HistoryMeta, error) {
	if id == 0 {
		return HistoryMeta{}, fmt.Errorf("state history starts at state ID 1")
	}
	// ReadStateHistoryMeta suppresses I/O errors. Use the underlying table here.
	blob, err := store.Ancient("history.meta", id-1)
	if err != nil {
		return HistoryMeta{}, fmt.Errorf("read state history %d metadata: %w", id, err)
	}
	meta, _, err := decodeStateMeta(blob)
	return meta, err
}

// ReadStateHistory reads and validates one complete flat-state transition.
func ReadStateHistory(store ethdb.AncientReader, id uint64) (StateHistory, error) {
	if id == 0 {
		return StateHistory{}, fmt.Errorf("state history starts at state ID 1")
	}
	metadata, accountIndex, storageIndex, accountData, storageData, err := rawdb.ReadStateHistory(store, id)
	if err != nil {
		return StateHistory{}, fmt.Errorf("read state history %d: %w", id, err)
	}
	meta, raw, err := decodeStateMeta(metadata)
	if err != nil {
		return StateHistory{}, err
	}
	state, err := decodeStateTables(accountIndex, storageIndex, accountData, storageData)
	if err != nil {
		return StateHistory{}, fmt.Errorf("decode state history %d: %w", id, err)
	}
	state.Meta = meta
	state.RawStorageKeys = raw
	return state, nil
}

type historyValues struct {
	data   []byte
	offset int
}

func (values *historyValues) take(offset uint32, length int) ([]byte, error) {
	if uint64(offset) != uint64(values.offset) || length > len(values.data)-values.offset {
		return nil, fmt.Errorf("invalid value offset %d and length %d at byte %d of %d", offset, length, values.offset, len(values.data))
	}
	end := values.offset + length
	value := values.data[values.offset:end:end]
	values.offset = end
	return value, nil
}

func decodeStateTables(accountIndex, slotIndex, accountData, slotData []byte) (StateHistory, error) {
	if len(accountIndex) == 0 || len(accountIndex)%stateAccountSize != 0 {
		return StateHistory{}, fmt.Errorf("invalid account index size %d", len(accountIndex))
	}
	if len(slotIndex)%stateSlotSize != 0 {
		return StateHistory{}, fmt.Errorf("invalid storage index size %d", len(slotIndex))
	}
	state := StateHistory{
		Accounts: make(map[common.Address][]byte, len(accountIndex)/stateAccountSize),
		Storage:  make(map[common.Address]map[common.Hash][]byte),
	}
	accounts := historyValues{data: accountData}
	slots := historyValues{data: slotData}
	slotCursor := 0
	var previous common.Address
	for index := 0; index < len(accountIndex); index += stateAccountSize {
		entry := accountIndex[index : index+stateAccountSize]
		address := common.Address(entry[:20])
		if index > 0 && previous.Cmp(address) >= 0 {
			return StateHistory{}, fmt.Errorf("account %s is duplicated or out of order", address)
		}
		previous = address
		account, err := accounts.take(binary.BigEndian.Uint32(entry[21:25]), int(entry[20]))
		if err != nil {
			return StateHistory{}, fmt.Errorf("account %s: %w", address, err)
		}
		if len(account) != 0 {
			var decoded types.SlimAccount
			if err := rlp.DecodeBytes(account, &decoded); err != nil {
				return StateHistory{}, fmt.Errorf("account %s has invalid RLP: %w", address, err)
			}
			if (len(decoded.Root) != 0 && len(decoded.Root) != common.HashLength) ||
				(len(decoded.CodeHash) != 0 && len(decoded.CodeHash) != common.HashLength) {
				return StateHistory{}, fmt.Errorf("account %s has an invalid storage root or code hash length", address)
			}
		}
		state.Accounts[address] = account
		first := binary.BigEndian.Uint32(entry[25:29])
		count := binary.BigEndian.Uint32(entry[29:33])
		if count == 0 {
			// Geth may encode a missing slot map or an empty slot map.
			if first != 0 && uint64(first) != uint64(slotCursor/stateSlotSize) {
				return StateHistory{}, fmt.Errorf("account %s has invalid empty storage index position %d", address, first)
			}
			continue
		}
		if uint64(first) != uint64(slotCursor/stateSlotSize) || uint64(count) > uint64((len(slotIndex)-slotCursor)/stateSlotSize) {
			return StateHistory{}, fmt.Errorf("account %s has invalid storage index position %d and count %d", address, first, count)
		}
		end := slotCursor + int(count)*stateSlotSize
		storage, err := decodeStateSlots(slotIndex[slotCursor:end], &slots)
		if err != nil {
			return StateHistory{}, fmt.Errorf("account %s: %w", address, err)
		}
		state.Storage[address] = storage
		slotCursor = end
	}
	if accounts.offset != len(accountData) || slots.offset != len(slotData) || slotCursor != len(slotIndex) {
		return StateHistory{}, fmt.Errorf("unreferenced data after account or storage history")
	}
	return state, nil
}

func decodeStateSlots(index []byte, values *historyValues) (map[common.Hash][]byte, error) {
	storage := make(map[common.Hash][]byte, len(index)/stateSlotSize)
	var previous common.Hash
	for offset := 0; offset < len(index); offset += stateSlotSize {
		entry := index[offset : offset+stateSlotSize]
		key := common.Hash(entry[:32])
		if offset > 0 && previous.Cmp(key) >= 0 {
			return nil, fmt.Errorf("slot %s is duplicated or out of order", key)
		}
		previous = key
		value, err := values.take(binary.BigEndian.Uint32(entry[33:37]), int(entry[32]))
		if err != nil {
			return nil, fmt.Errorf("slot %s: %w", key, err)
		}
		if len(value) > 0 {
			decoded, rest, err := rlp.SplitString(value)
			if err != nil || len(rest) != 0 || len(decoded) == 0 || len(decoded) > common.HashLength || decoded[0] == 0 {
				return nil, fmt.Errorf("slot %s has an invalid RLP storage value", key)
			}
		}
		storage[key] = value
	}
	return storage, nil
}

func decodeTrieMeta(header []byte) (HistoryMeta, error) {
	if len(header) < historyMetaSize || (len(header)-historyMetaSize)%trieOwnerSize != 0 {
		return HistoryMeta{}, fmt.Errorf("invalid trie history header size %d", len(header))
	}
	if header[0] != 0 {
		return HistoryMeta{}, fmt.Errorf("unsupported trie history version %d", header[0])
	}
	return readHistoryMeta(header), nil
}

// ReadTrieMeta reads the transition metadata from the trie history header.
func ReadTrieMeta(store ethdb.AncientReader, id uint64) (HistoryMeta, error) {
	if id == 0 {
		return HistoryMeta{}, fmt.Errorf("trie history starts at state ID 1")
	}
	header, err := rawdb.ReadTrienodeHistoryHeader(store, id)
	if err != nil {
		return HistoryMeta{}, fmt.Errorf("read trie history %d header: %w", id, err)
	}
	return decodeTrieMeta(header)
}

// ReadTrieHistory reads and checks the framing of a trie history transition.
// ValidateTriePayload and DecodeTriePayload check the individual node bodies.
func ReadTrieHistory(store ethdb.AncientReader, id uint64) (TrieHistory, error) {
	if id == 0 {
		return TrieHistory{}, fmt.Errorf("trie history starts at state ID 1")
	}
	header, keys, values, err := rawdb.ReadTrienodeHistory(store, id)
	if err != nil {
		return TrieHistory{}, fmt.Errorf("read trie history %d: %w", id, err)
	}
	history, err := decodeTrieTables(header, keys, values)
	if err != nil {
		return TrieHistory{}, fmt.Errorf("decode trie history %d: %w", id, err)
	}
	return history, nil
}

func decodeTrieTables(header, keys, values []byte) (TrieHistory, error) {
	meta, err := decodeTrieMeta(header)
	if err != nil {
		return TrieHistory{}, err
	}
	history := TrieHistory{Meta: meta, Nodes: make(map[common.Hash]map[string][]byte, (len(header)-historyMetaSize)/trieOwnerSize)}
	var previous common.Hash
	var keyCursor, valueCursor uint64
	for offset := historyMetaSize; offset < len(header); offset += trieOwnerSize {
		entry := header[offset : offset+trieOwnerSize]
		owner := common.Hash(entry[:32])
		keyEnd := uint64(binary.BigEndian.Uint32(entry[32:36]))
		valueEnd := uint64(binary.BigEndian.Uint32(entry[36:40]))
		if offset > historyMetaSize && previous.Cmp(owner) >= 0 {
			return TrieHistory{}, fmt.Errorf("trie owner %s is duplicated or out of order", owner)
		}
		if keyEnd <= keyCursor || keyEnd > uint64(len(keys)) || valueEnd < valueCursor || valueEnd > uint64(len(values)) {
			return TrieHistory{}, fmt.Errorf("trie owner %s has invalid key or value offsets", owner)
		}
		nodes, err := decodeTrieOwner(keys[keyCursor:keyEnd], values[valueCursor:valueEnd])
		if err != nil {
			return TrieHistory{}, fmt.Errorf("trie owner %s: %w", owner, err)
		}
		history.Nodes[owner] = nodes
		previous, keyCursor, valueCursor = owner, keyEnd, valueEnd
	}
	if keyCursor != uint64(len(keys)) || valueCursor != uint64(len(values)) {
		return TrieHistory{}, fmt.Errorf("unreferenced bytes after trie history")
	}
	return history, nil
}

func decodeTrieOwner(keys, values []byte) (map[string][]byte, error) {
	if len(keys) < 4 {
		return nil, fmt.Errorf("short restart trailer")
	}
	count := uint64(binary.BigEndian.Uint32(keys[len(keys)-4:]))
	if count > uint64((len(keys)-4)/8) {
		return nil, fmt.Errorf("restart count %d exceeds trailer bounds", count)
	}
	restartStart := len(keys) - 4 - int(count)*8
	trailer := keys[restartStart : len(keys)-4]
	remaining := keys[:restartStart]
	nodes := make(map[string][]byte)
	var previous [maxTriePathLength]byte
	previousLength, valueCursor, items := 0, 0, 0
	for len(remaining) > 0 {
		restart := items%trieRestartInterval == 0
		if restart {
			if len(trailer) < 8 || uint64(binary.BigEndian.Uint32(trailer[:4])) != uint64(restartStart-len(remaining)) ||
				uint64(binary.BigEndian.Uint32(trailer[4:8])) != uint64(valueCursor) {
				return nil, fmt.Errorf("invalid restart offsets at node %d", items)
			}
			trailer = trailer[8:]
		}
		shared, n := binary.Uvarint(remaining)
		if n <= 0 || (n > 1 && remaining[n-1] == 0) || shared > uint64(previousLength) || (restart && shared != 0) {
			return nil, fmt.Errorf("invalid shared path length at node %d", items)
		}
		remaining = remaining[n:]
		unshared, n := binary.Uvarint(remaining)
		if n <= 0 || (n > 1 && remaining[n-1] == 0) || unshared > maxTriePathLength-shared {
			return nil, fmt.Errorf("invalid unshared path length at node %d", items)
		}
		remaining = remaining[n:]
		length, n := binary.Uvarint(remaining)
		if n <= 0 || (n > 1 && remaining[n-1] == 0) || length == 0 || length > uint64(len(values)-valueCursor) {
			return nil, fmt.Errorf("invalid node payload length at node %d", items)
		}
		remaining = remaining[n:]
		if unshared > uint64(len(remaining)) {
			return nil, fmt.Errorf("short path at node %d", items)
		}
		var path [maxTriePathLength]byte
		key := path[:shared+unshared]
		copy(key[:shared], previous[:shared])
		copy(key[shared:], remaining[:unshared])
		for _, nibble := range key[shared:] {
			if nibble > 15 {
				return nil, fmt.Errorf("invalid nibble in trie path %x", key)
			}
		}
		if items > 0 && bytes.Compare(previous[:previousLength], key) >= 0 {
			return nil, fmt.Errorf("trie path %x is duplicated or out of order", key)
		}
		end := valueCursor + int(length)
		nodes[string(key)] = values[valueCursor:end:end]
		previous, previousLength = path, len(key)
		remaining, valueCursor = remaining[unshared:], end
		items++
	}
	if len(trailer) != 0 || valueCursor != len(values) {
		return nil, fmt.Errorf("unreferenced restart or value data")
	}
	return nodes, nil
}

// ValidateTriePayload checks a full-value checkpoint or the structure of a
// compressed reverse delta. Use DecodeTriePayload to check a delta against its
// post-transition node and reconstruct the previous node.
func ValidateTriePayload(payload []byte) error {
	if len(payload) == 0 {
		return fmt.Errorf("empty trie payload")
	}
	if payload[0] == 0 {
		return validateTrieNode(payload[1:])
	}
	_, _, _, err := splitTrieDelta(payload)
	return err
}

// DecodeTriePayload returns the pre-transition node. A zero-length result means
// the node was absent. post is required only for compressed deltas.
func DecodeTriePayload(payload, post []byte) ([]byte, error) {
	if len(payload) == 0 {
		return nil, fmt.Errorf("empty trie payload")
	}
	if payload[0] == 0 {
		if err := validateTrieNode(payload[1:]); err != nil {
			return nil, err
		}
		return payload[1:], nil
	}
	arity, positions, values, err := splitTrieDelta(payload)
	if err != nil {
		return nil, err
	}
	elements, err := trieNodeElements(post)
	if err != nil {
		return nil, fmt.Errorf("invalid post-transition node for trie delta: %w", err)
	}
	if len(elements) != arity {
		return nil, fmt.Errorf("trie delta expects a %d-field post-transition node, got %d fields", arity, len(elements))
	}
	for i, position := range positions {
		elements[position] = values[i]
	}
	if err := validateTrieNodeValues(elements); err != nil {
		return nil, fmt.Errorf("invalid reconstructed trie node: %w", err)
	}
	if len(positions) == 0 {
		return post, nil
	}
	return rlp.MergeListValues(elements)
}

func splitTrieDelta(payload []byte) (int, []int, [][]byte, error) {
	flag := payload[0]
	var positions []int
	var arity int
	switch {
	case flag&3 == 3 && flag&^byte(15) == 0:
		arity = 2
		for position := range 2 {
			if flag&(byte(1)<<uint(2+position)) != 0 {
				positions = append(positions, position)
			}
		}
		payload = payload[1:]
	case flag&^byte(16) == 1 && len(payload) >= 3:
		arity = 17
		bitmap := binary.BigEndian.Uint16(payload[1:3])
		for position := range 16 {
			if bitmap&(uint16(1)<<uint(15-position)) != 0 {
				positions = append(positions, position)
			}
		}
		if flag&16 != 0 {
			positions = append(positions, 16)
		}
		payload = payload[3:]
	default:
		return 0, nil, nil, fmt.Errorf("invalid trie delta flags %#x or missing bitmap", flag)
	}
	values := make([][]byte, len(positions))
	for i, position := range positions {
		if len(payload) == 0 || payload[0] == 0 || int(payload[0]) > len(payload)-1 {
			return 0, nil, nil, fmt.Errorf("invalid trie delta length at field %d", position)
		}
		length := int(payload[0])
		value := payload[1 : 1+length]
		var err error
		switch {
		case arity == 2 && position == 0:
			_, err = compactTriePath(value)
		case arity == 17 && position < 16:
			err = validateTrieReference(value)
		case arity == 17:
			err = validateTrieValue(value)
		default:
			// With only this element, a short node might be an extension or leaf.
			if err = validateTrieValue(value); err != nil {
				err = validateTrieReference(value)
			}
		}
		if err != nil {
			return 0, nil, nil, fmt.Errorf("invalid trie delta field %d: %w", position, err)
		}
		values[i] = value
		payload = payload[1+length:]
	}
	if len(payload) != 0 {
		return 0, nil, nil, fmt.Errorf("trailing bytes after trie delta")
	}
	return arity, positions, values, nil
}

func trieNodeElements(node []byte) ([][]byte, error) {
	remaining, rest, err := rlp.SplitList(node)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("trailing bytes after trie node")
	}
	fields := make([][]byte, 0, 17)
	for len(remaining) > 0 {
		if len(fields) == cap(fields) {
			return nil, fmt.Errorf("trie node has more than 17 fields")
		}
		_, _, next, err := rlp.Split(remaining)
		if err != nil {
			return nil, err
		}
		fields = append(fields, remaining[:len(remaining)-len(next)])
		remaining = next
	}
	if len(fields) != 2 && len(fields) != 17 {
		return nil, fmt.Errorf("invalid trie node field count %d", len(fields))
	}
	return fields, nil
}

func validateTrieNode(node []byte) error {
	if len(node) == 0 {
		return nil // A full-value payload can represent absence.
	}
	fields, err := trieNodeElements(node)
	if err != nil {
		return err
	}
	return validateTrieNodeValues(fields)
}

func validateTrieNodeValues(fields [][]byte) error {
	if len(fields) == 2 {
		leaf, err := compactTriePath(fields[0])
		if err != nil {
			return err
		}
		if leaf {
			return validateTrieValue(fields[1])
		}
		return validateTrieReference(fields[1])
	}
	for i := range 16 {
		if err := validateTrieReference(fields[i]); err != nil {
			return fmt.Errorf("trie branch child %d: %w", i, err)
		}
	}
	return validateTrieValue(fields[16])
}

func compactTriePath(encoded []byte) (bool, error) {
	path, rest, err := rlp.SplitString(encoded)
	if err != nil || len(rest) != 0 || len(path) == 0 {
		return false, fmt.Errorf("invalid compact trie path RLP")
	}
	flag := path[0] >> 4
	length := 2*(len(path)-1) + int(flag&1)
	if flag > 3 || (flag&1 == 0 && path[0]&15 != 0) || length > maxTriePathLength || (flag < 2 && length == 0) {
		return false, fmt.Errorf("invalid compact trie path %x", path)
	}
	return flag&2 != 0, nil
}

func validateTrieValue(value []byte) error {
	_, rest, err := rlp.SplitString(value)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("trailing bytes after trie node value")
	}
	return nil
}

func validateTrieReference(value []byte) error {
	kind, content, rest, err := rlp.Split(value)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("trailing bytes after trie child reference")
	}
	if kind == rlp.List && len(value) < common.HashLength {
		return validateTrieNode(value)
	}
	if kind == rlp.String && (len(content) == 0 || len(content) == common.HashLength) {
		return nil
	}
	return fmt.Errorf("invalid trie child reference")
}
