package archive

import (
	"context"
	"errors"
	"testing"

	"github.com/ethereum/go-ethereum/ethdb/memorydb"
)

func checkMidReplayResume(t *testing.T, source *Source, head uint64) {
	t.Helper()
	from, to := uint64(2), uint64(4)
	result, err := source.runResult("verify", RunOptions{From: &from, To: &to})
	if err != nil {
		t.Fatal(err)
	}
	scratch := memorydb.New()
	t.Cleanup(func() { _ = scratch.Close() })
	progress, err := source.loadCursor(t.Context(), scratch, result)
	if err != nil {
		t.Fatal(err)
	}
	// Stage one transition, then simulate cancellation before reading the
	// block range. This has changed the rolling overlay without consuming a
	// transition included in the index reconciliation window.
	if err := source.replayStep(t.Context(), source.state, source.trie, scratch, &progress); err != nil {
		t.Fatal(err)
	}
	if progress.Point.Number != head-1 || progress.Result.StateRecords != 0 {
		t.Fatalf("unexpected initial checkpoint: %+v", progress)
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if err := source.replay(stopped, scratch, &progress, func(string) {}); !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted replay: %v", err)
	}
	resumed, err := source.loadCursor(t.Context(), scratch, result)
	if err != nil {
		t.Fatal(err)
	}
	if resumed.Next != progress.Next || resumed.Point != progress.Point {
		t.Fatalf("checkpoint reloaded at the wrong point: %+v", resumed)
	}
	if err := source.replay(t.Context(), scratch, &resumed, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if resumed.Point.Number != from || resumed.Result.StateRecords != to-from ||
		resumed.Result.TrieRecords != to-from || resumed.Result.ReplayRecords != head-from {
		t.Fatalf("unexpected replayed range: %+v", resumed)
	}
}
