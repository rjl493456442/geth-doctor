package archive

import (
	"errors"

	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/filter"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"github.com/syndtr/goleveldb/leveldb/util"
)

var errReadOnlyInput = errors.New("archive input is read-only")

type levelInput struct {
	db *leveldb.DB
}

// The Geth wrapper calls RecoverFile on corruption even in read-only mode.
// Open the underlying database without recovery so errors leave input intact.
func openLevelReadOnly(path string, cache, handles int) (ethdb.KeyValueStore, error) {
	db, err := leveldb.OpenFile(path, &opt.Options{
		ReadOnly:               true,
		ErrorIfMissing:         true,
		OpenFilesCacheCapacity: max(16, handles),
		BlockCacheCapacity:     max(16, cache) * opt.MiB / 2,
		Filter:                 filter.NewBloomFilter(10),
		DisableSeeksCompaction: true,
	})
	if err != nil {
		return nil, err
	}
	return &levelInput{db}, nil
}

func (input *levelInput) Get(key []byte) ([]byte, error) { return input.db.Get(key, nil) }
func (input *levelInput) Has(key []byte) (bool, error)   { return input.db.Has(key, nil) }
func (input *levelInput) Stat() (string, error)          { return input.db.GetProperty("leveldb.stats") }
func (input *levelInput) Close() error                   { return input.db.Close() }
func (*levelInput) Put([]byte, []byte) error             { return errReadOnlyInput }
func (*levelInput) Delete([]byte) error                  { return errReadOnlyInput }
func (*levelInput) DeleteRange([]byte, []byte) error     { return errReadOnlyInput }
func (*levelInput) Compact([]byte, []byte) error         { return errReadOnlyInput }
func (*levelInput) SyncKeyValue() error                  { return errReadOnlyInput }
func (*levelInput) NewBatch() ethdb.Batch                { return levelInputBatch{} }
func (*levelInput) NewBatchWithSize(int) ethdb.Batch     { return levelInputBatch{} }

func (input *levelInput) NewIterator(prefix, start []byte) ethdb.Iterator {
	bounds := util.BytesPrefix(prefix)
	bounds.Start = append(append([]byte(nil), prefix...), start...)
	return input.db.NewIterator(bounds, nil)
}

type levelInputBatch struct{}

func (levelInputBatch) Put([]byte, []byte) error          { return errReadOnlyInput }
func (levelInputBatch) Delete([]byte) error               { return errReadOnlyInput }
func (levelInputBatch) DeleteRange([]byte, []byte) error  { return errReadOnlyInput }
func (levelInputBatch) Replay(ethdb.KeyValueWriter) error { return errReadOnlyInput }
func (levelInputBatch) Write() error                      { return errReadOnlyInput }
func (levelInputBatch) ValueSize() int                    { return 0 }
func (levelInputBatch) Reset()                            {}
func (levelInputBatch) Close()                            {}
