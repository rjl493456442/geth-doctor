package archive

import (
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
)

func TestJournalOverlayIteration(t *testing.T) {
	base := memorydb.New()
	defer base.Close()

	var entries = map[string][]byte{
		"a1": []byte("deleted"),
		"a2": []byte("original"),
		"a5": []byte("unchanged"),
		"b1": []byte("other prefix"),
	}
	for key, value := range entries {
		if err := base.Put([]byte(key), value); err != nil {
			t.Fatal(err)
		}
	}

	overlay := &journalOverlay{
		KeyValueStore: base,
		entries:       map[string][]byte{"a1": nil, "a2": []byte("changed"), "a3": []byte("new"), "b0": []byte("other overlay")},
		keys:          []string{"a1", "a2", "a3", "b0"},
	}

	for _, test := range []struct {
		start string
		want  []string
	}{
		{"", []string{"a2=changed", "a3=new", "a5=unchanged"}},
		{"3", []string{"a3=new", "a5=unchanged"}},
		{"9", nil},
	} {
		it := overlay.NewIterator([]byte("a"), []byte(test.start))
		var got []string
		for it.Next() {
			got = append(got, string(it.Key())+"="+string(it.Value()))
		}
		err := it.Error()
		it.Release()
		if err != nil || !reflect.DeepEqual(got, test.want) {
			t.Fatalf("start=%q: got %v (%v), want %v", test.start, got, err, test.want)
		}
	}
	if found, err := overlay.Has([]byte("a1")); err != nil || found {
		t.Fatalf("journal tombstone: found=%t err=%v", found, err)
	}
}

func TestJournalDuplicateFlatKey(t *testing.T) {
	account := common.Hash{1}
	_, err := makeJournalOverlay(nil, nil, journalAccounts{
		Keys:   []common.Hash{account, account},
		Values: [][]byte{{1}, {2}},
	}, nil)
	if err == nil {
		t.Fatal("accepted a duplicate account in the journal")
	}
}
