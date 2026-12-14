package archive

import (
	"fmt"

	"github.com/ethereum/go-ethereum/ethdb"
)

const (
	historyWindowEntries = 128
	historyWindowBytes   = 8 * 1024 * 1024 // Per table, apart from a single oversized record.
)

// A backwards scan still reads each individual window in forward file order.
// Reading several rows at once avoids continually switching among freezer files.
// Each command holds at most one window per history table.
type reverseHistoryReader struct {
	ethdb.AncientReader
	cache *reverseHistoryCache
}

type reverseHistoryCache struct {
	tail    uint64
	windows map[string]historyWindow
}

type historyWindow struct {
	first       uint64
	rows        [][]byte
	bytesPerRow uint64
}

func newReverseHistoryReader(store ethdb.AncientReader, tail uint64) *reverseHistoryReader {
	return &reverseHistoryReader{store, &reverseHistoryCache{tail, make(map[string]historyWindow)}}
}

func (reader *reverseHistoryReader) Ancient(kind string, number uint64) ([]byte, error) {
	return reader.cache.read(reader.AncientReader, kind, number)
}

func (reader *reverseHistoryReader) AncientBytes(kind string, number, offset, length uint64) ([]byte, error) {
	return reader.cache.readBytes(reader.AncientReader, kind, number, offset, length)
}

func (reader *reverseHistoryReader) ReadAncients(fn func(ethdb.AncientReaderOp) error) error {
	return reader.AncientReader.ReadAncients(func(op ethdb.AncientReaderOp) error {
		return fn(reverseHistoryAccess{op, reader.cache})
	})
}

type reverseHistoryAccess struct {
	ethdb.AncientReaderOp
	cache *reverseHistoryCache
}

func (reader reverseHistoryAccess) Ancient(kind string, number uint64) ([]byte, error) {
	return reader.cache.read(reader.AncientReaderOp, kind, number)
}

func (reader reverseHistoryAccess) AncientBytes(kind string, number, offset, length uint64) ([]byte, error) {
	return reader.cache.readBytes(reader.AncientReaderOp, kind, number, offset, length)
}

func (window historyWindow) get(number uint64) ([]byte, bool) {
	if number < window.first || number-window.first >= uint64(len(window.rows)) {
		return nil, false
	}
	return window.rows[number-window.first], true
}

func (cache *reverseHistoryCache) readBytes(op ethdb.AncientReaderOp, kind string, number, offset, length uint64) ([]byte, error) {
	if row, found := cache.windows[kind].get(number); found {
		size := uint64(len(row))
		if offset > size || length > size-offset {
			return nil, fmt.Errorf("ancient %s row %d: byte range exceeds %d", kind, number, size)
		}
		return row[offset : offset+length], nil
	}
	return op.AncientBytes(kind, number, offset, length)
}

func (cache *reverseHistoryCache) read(op ethdb.AncientReaderOp, kind string, number uint64) ([]byte, error) {
	previous := cache.windows[kind]
	if row, found := previous.get(number); found {
		return row, nil
	}
	if number < cache.tail {
		return op.Ancient(kind, number)
	}
	// AncientRange reserves its byte budget up front. Fit it to this table's
	// observed row sizes so tiny metadata tables avoid multi-megabyte allocations.
	estimate := previous.bytesPerRow
	if estimate == 0 {
		estimate = 4096
	}
	count := min(uint64(historyWindowEntries), number-cache.tail+1, max(1, historyWindowBytes/estimate))
	budget := min(uint64(historyWindowBytes), max(4096, 2*estimate*count))
	for {
		first := number - (count - 1)
		if count == 1 {
			row, err := op.Ancient(kind, number)
			if err != nil {
				return nil, err
			}
			cache.windows[kind] = historyWindow{number, [][]byte{row}, max(64, uint64(len(row)))}
			return row, nil
		}
		rows, err := op.AncientRange(kind, first, count, budget)
		if err != nil {
			return nil, err
		}
		if uint64(len(rows)) == count {
			var size uint64
			for _, row := range rows {
				size += uint64(len(row))
			}
			// The freezer's budget applies to bytes read from disk. Compressed
			// rows can be larger when decoded, so cap retained decoded bytes too.
			retained := size
			drop := 0
			for drop+1 < len(rows) && retained > historyWindowBytes {
				retained -= uint64(len(rows[drop]))
				drop++
			}
			clear(rows[:drop])
			cache.windows[kind] = historyWindow{first + uint64(drop), rows[drop:], max(64, size/count)}
			return rows[len(rows)-1], nil
		}
		if len(rows) == 0 || uint64(len(rows)) > count {
			return nil, fmt.Errorf("ancient %s start %d: got %d rows for requested window of %d", kind, first, len(rows), count)
		}
		if budget < historyWindowBytes {
			budget = min(historyWindowBytes, max(budget*2, budget*count/uint64(len(rows))))
		} else {
			// The old prefix fit but did not include our newest requested row.
			// Shrink from the left until a window ending at number fits.
			count = min(uint64(len(rows)), max(1, count/2))
		}
	}
}
