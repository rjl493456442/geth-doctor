package archive

import (
	"bytes"
	"container/heap"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethdb"
)

const (
	indexDescriptorSize  = 14
	indexRestartInterval = 256
)

func (cat indexCategory) bitmapLen(identity []byte) (int, error) {
	if cat.kind != trienodeIndex.kind {
		want := common.HashLength
		if cat.kind == storageIndex.kind {
			want *= 2
		}
		if len(identity) != want {
			return 0, fmt.Errorf("invalid %s identity length %d", cat.name, len(identity))
		}
		return 0, nil
	}
	if len(identity) < common.HashLength || len(identity) > common.HashLength+64 {
		return 0, fmt.Errorf("invalid trienode index identity length %d", len(identity))
	}
	path := identity[common.HashLength:]
	for _, nibble := range path {
		if nibble > 15 {
			return 0, fmt.Errorf("invalid trienode index chunk %x", path)
		}
	}
	account := common.Hash(identity[:common.HashLength]) == (common.Hash{})
	if account && len(path) == 1 {
		return 2, nil
	}
	if len(path)%3 != 0 || (account && len(path) == 0) {
		return 0, fmt.Errorf("invalid trienode index chunk length %d", len(path))
	}
	return 34, nil
}

type indexDescriptor struct {
	max    uint64
	count  int
	block  uint32
	bitmap []byte
}

func walkIndexDescriptors(data []byte, bitmapLen int, visit func(indexDescriptor) error) error {
	size := indexDescriptorSize + bitmapLen
	if len(data) == 0 || len(data)%size != 0 {
		return fmt.Errorf("invalid index descriptor table length %d", len(data))
	}
	var previous indexDescriptor
	for i := 0; i < len(data); i += size {
		entry := data[i : i+size]
		desc := indexDescriptor{
			max:    binary.BigEndian.Uint64(entry[:8]),
			count:  int(binary.BigEndian.Uint16(entry[8:10])),
			block:  binary.BigEndian.Uint32(entry[10:14]),
			bitmap: entry[14:],
		}
		if desc.count == 0 || desc.max == 0 {
			return fmt.Errorf("empty index descriptor %d", desc.block)
		}
		if i > 0 && (previous.block == math.MaxUint32 || desc.block != previous.block+1 || desc.max <= previous.max) {
			return fmt.Errorf("unordered index descriptor %d", desc.block)
		}
		if err := visit(desc); err != nil {
			return err
		}
		previous = desc
	}
	return nil
}

func indexVarint(data []byte) (uint64, int, error) {
	value, size := binary.Uvarint(data)
	if size <= 0 || (size > 1 && data[size-1] == 0) {
		return 0, 0, errors.New("invalid index varint")
	}
	return value, size, nil
}

// walkIndexBlock validates restart sections and recomputes the extension
// bitmap from the individual extensions. It passes the actual logical values,
// in increasing state ID order, to visit.
func walkIndexBlock(blob []byte, desc indexDescriptor, last uint64, visit func(uint64, []byte) error) (uint64, error) {
	if len(blob) == 0 {
		return 0, errors.New("empty index block")
	}
	restarts := int(blob[len(blob)-1])
	dataEnd := len(blob) - 1 - 2*restarts
	if dataEnd <= 0 || restarts != (desc.count+indexRestartInterval-1)/indexRestartInterval {
		return 0, errors.New("invalid index block restart count")
	}
	data, offsets := blob[:dataEnd], blob[dataEnd:len(blob)-1]
	var actualBitmap [34]byte
	pos := 0
	for section := 0; section < restarts; section++ {
		start := int(binary.BigEndian.Uint16(offsets[2*section:]))
		end := dataEnd
		if section+1 < restarts {
			end = int(binary.BigEndian.Uint16(offsets[2*section+2:]))
		}
		if start != pos || end <= start || end > dataEnd {
			return 0, fmt.Errorf("invalid restart offsets %d:%d", start, end)
		}
		count := min(indexRestartInterval, desc.count-section*indexRestartInterval)
		for i := 0; i < count; i++ {
			encoded, n, err := indexVarint(data[pos:end])
			if err != nil {
				return 0, err
			}
			pos += n
			id := encoded
			if i != 0 {
				if encoded > math.MaxUint64-last {
					return 0, errors.New("history state ID overflow")
				}
				id += last
			}
			if id <= last {
				return 0, fmt.Errorf("unordered state ID %d after %d", id, last)
			}
			last = id
			var extension []byte
			if len(desc.bitmap) != 0 {
				size, n, err := indexVarint(data[pos:end])
				if err != nil {
					return 0, fmt.Errorf("state ID %d: invalid extension length: %w", id, err)
				}
				pos += n
				if size == 0 || size > uint64(end-pos) {
					return 0, fmt.Errorf("state ID %d: invalid extension length %d", id, size)
				}
				extension = data[pos : pos+int(size)]
				pos += int(size)
				if err := addIndexBitmap(actualBitmap[:len(desc.bitmap)], extension); err != nil {
					return 0, fmt.Errorf("state ID %d: %w", id, err)
				}
			}
			if err := visit(id, extension); err != nil {
				return 0, err
			}
		}
		if pos != end {
			return 0, errors.New("trailing data in index restart section")
		}
	}
	if last != desc.max {
		return 0, fmt.Errorf("descriptor max state ID is %d, actual %d", desc.max, last)
	}
	if !bytes.Equal(desc.bitmap, actualBitmap[:len(desc.bitmap)]) {
		return 0, errors.New("descriptor bitmap differs from its trie extensions")
	}
	return last, nil
}

func addIndexBitmap(bitmap, extension []byte) error {
	last := -1
	for len(extension) > 0 {
		id, n, err := indexVarint(extension)
		if err != nil {
			return err
		}
		if id > uint64(len(bitmap)*8) || int(id) <= last {
			return fmt.Errorf("invalid or unordered trie chunk node ID %d", id)
		}
		last = int(id)
		extension = extension[n:]
		if id != 0 {
			bit := int(id) - 1
			bitmap[bit/8] |= 1 << (7 - bit%8)
		}
	}
	return nil
}

// A physical trie block key appends its block ID to a variable-length path.
// The corresponding metadata identity is a strict lower bound for that key.
// This supports a streaming orphan check even when physical keys interleave
// ancestor and descendant paths.
func rejectOrphanTrieBlocks(ctx context.Context, base ethdb.KeyValueStore, blocks ethdb.Iterator, cat indexCategory) error {
	metadata := base.NewIterator(cat.metadataPrefix, nil)
	defer metadata.Release()
	hasMeta := metadata.Next()
	var pending trieBlockKeys
	for blocks.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		key := blocks.Key()[len(cat.blockPrefix):]
		for hasMeta {
			identity := metadata.Key()[len(cat.metadataPrefix):]
			if bytes.Compare(identity, key) >= 0 {
				break
			}
			bitmapLen, err := cat.bitmapLen(identity)
			if err != nil {
				return err
			}
			blob := metadata.Value()
			size := indexDescriptorSize + bitmapLen
			if len(blob) < size || len(blob)%size != 0 {
				return errors.New("invalid trie descriptor table length")
			}
			first := binary.BigEndian.Uint32(blob[10:14])
			last := binary.BigEndian.Uint32(blob[len(blob)-size+10:])
			entry := trieBlockKey{binary.BigEndian.AppendUint32(slices.Clone(identity), first), first, last}
			heap.Push(&pending, entry)
			hasMeta = metadata.Next()
		}
		if len(pending) == 0 || !bytes.Equal(pending[0].key, key) {
			return fmt.Errorf("orphan index block %x", blocks.Key())
		}
		if pending[0].block == pending[0].last {
			heap.Pop(&pending)
		} else {
			entry := &pending[0]
			entry.block++
			binary.BigEndian.PutUint32(entry.key[len(entry.key)-4:], entry.block)
			heap.Fix(&pending, 0)
		}
	}
	return errors.Join(blocks.Error(), metadata.Error())
}

type trieBlockKey struct {
	key         []byte
	block, last uint32
}

type trieBlockKeys []trieBlockKey

func (h trieBlockKeys) Len() int           { return len(h) }
func (h trieBlockKeys) Less(i, j int) bool { return bytes.Compare(h[i].key, h[j].key) < 0 }
func (h trieBlockKeys) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *trieBlockKeys) Push(v any)        { *h = append(*h, v.(trieBlockKey)) }
func (h *trieBlockKeys) Pop() any {
	index := len(*h) - 1
	entry := (*h)[index]
	(*h)[index] = trieBlockKey{}
	*h = (*h)[:index]
	return entry
}
