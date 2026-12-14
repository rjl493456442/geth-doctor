package archive

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/ethereum/go-ethereum/ethdb"
)

type fakeHistoryWindowStore struct {
	ethdb.AncientReader
	tail   uint64
	rows   [][]byte
	ranges int
	points int
}

func (store *fakeHistoryWindowStore) Ancient(kind string, number uint64) ([]byte, error) {
	store.points++
	if number < store.tail || number >= uint64(len(store.rows)) {
		return nil, fmt.Errorf("%s row %d is not retained", kind, number)
	}
	return store.rows[number], nil
}

func (store *fakeHistoryWindowStore) AncientRange(kind string, start, count, budget uint64) ([][]byte, error) {
	store.ranges++
	if start < store.tail || start+count > uint64(len(store.rows)) {
		return nil, fmt.Errorf("invalid %s window at %d (%d rows)", kind, start, count)
	}
	var total uint64
	end := start
	for end < start+count {
		size := uint64(len(store.rows[end]))
		if end > start && total+size > budget {
			break
		}
		total += size
		end++
	}
	return append([][]byte(nil), store.rows[start:end]...), nil
}

func (store *fakeHistoryWindowStore) ReadAncients(fn func(ethdb.AncientReaderOp) error) error {
	return fn(store)
}

func TestReverseHistoryWindows(t *testing.T) {
	store := &fakeHistoryWindowStore{tail: 5, rows: make([][]byte, 500)}
	for number := range store.rows {
		store.rows[number] = binary.BigEndian.AppendUint64(nil, uint64(number))
	}
	reader := newReverseHistoryReader(store, store.tail)
	for n := uint64(len(store.rows)); n > store.tail; n-- {
		err := reader.ReadAncients(func(op ethdb.AncientReaderOp) error {
			got, err := op.Ancient("history.meta", n-1)
			if err != nil || binary.BigEndian.Uint64(got) != n-1 {
				return fmt.Errorf("read %d: %x %v", n-1, got, err)
			}
			sub, err := op.AncientBytes("history.meta", n-1, 2, 3)
			if err != nil || !bytes.Equal(sub, got[2:5]) {
				return fmt.Errorf("partial read %d: %x %v", n-1, sub, err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if store.ranges != 4 || store.points != 0 {
		t.Fatalf("got %d range reads and %d point reads", store.ranges, store.points)
	}
}

func TestReverseHistoryWindowFitsByteBudget(t *testing.T) {
	rows := make([][]byte, 9)
	for i := range rows {
		rows[i] = make([]byte, 2*1024*1024)
		rows[i][0] = byte(i)
	}
	store := &fakeHistoryWindowStore{rows: rows}
	reader := newReverseHistoryReader(store, 0)
	for n := uint64(len(rows)); n > 0; n-- {
		got, err := reader.Ancient("history.data", n-1)
		if err != nil || got[0] != byte(n-1) {
			t.Fatalf("read %d: %v", n-1, err)
		}
	}
	if store.ranges == 0 || store.points >= len(rows) {
		t.Fatalf("expected range reads despite the byte budget, got %d ranges and %d points", store.ranges, store.points)
	}
}
