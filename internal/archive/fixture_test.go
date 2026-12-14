package archive

import (
	"context"
	"errors"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb/leveldb"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/triedb"
	"github.com/ethereum/go-ethereum/triedb/pathdb"
)

// Use Geth's block import and pathdb history writers to check replay against
// real archive output, including the genesis allocation and compressed nodes.
func TestGethArchiveFixture(t *testing.T) {
	dir, head := writeGethArchiveFixture(t)
	indexGethArchiveFixture(t, dir)
	source, err := Open(SourceOptions{DataDir: dir, CacheMB: 16, Handles: 16})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = source.Close() })
	info := source.Inventory()
	if !info.AnchorKnown || info.AnchorBlock != head.NumberU64() || info.AnchorRoot != head.Root() ||
		info.State.Head != info.AnchorID || info.Trie.Head != info.AnchorID || info.AnchorID != info.AnchorBlock+1 ||
		info.State.FirstBlock != 0 || info.Trie.FirstBlock != 0 {
		t.Fatalf("unexpected fixture inventory: %+v", info)
	}
	if info.StateIndexHead != info.AnchorID || info.TrieIndexHead != info.AnchorID {
		t.Fatalf("fixture history indexes are incomplete: %+v", info)
	}
	checkFixturePayloads(t, source, info)
	for _, mode := range []string{"scan", "verify"} {
		t.Run(mode, func(t *testing.T) {
			scratch := memorydb.New()
			defer scratch.Close()
			result, err := source.Check(t.Context(), scratch, mode, RunOptions{})
			if err != nil {
				t.Fatal(err)
			}
			var replayed uint64
			if mode == "verify" {
				replayed = info.AnchorID
			}
			if !result.IndexesValidated || result.From != 0 || result.To != head.NumberU64() ||
				result.StateRecords != info.AnchorID || result.TrieRecords != info.AnchorID || result.ReplayRecords != replayed ||
				result.StateIndexTail != 0 || result.StateIndexHead != info.AnchorID || result.TrieIndexTail != 0 || result.TrieIndexHead != info.AnchorID {
				t.Fatalf("unexpected %s result: %+v", mode, result)
			}
		})
	}
	t.Run("ranged verify and resume", func(t *testing.T) {
		checkFixtureResume(t, source)
	})
	t.Run("resume during ranged replay", func(t *testing.T) {
		checkMidReplayResume(t, source, head.NumberU64())
	})
}

func checkFixturePayloads(t *testing.T, source *Source, info Inventory) {
	t.Helper()
	genesis, err := ReadStateHistory(source.state, 1)
	if err != nil {
		t.Fatal(err)
	}
	if genesis.Meta.Block != 0 || genesis.Meta.Parent != types.EmptyRootHash {
		t.Fatalf("unexpected genesis transition: %+v", genesis.Meta)
	}
	canonical, err := source.header(0, info.Genesis)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.transitionParent(t.Context(), canonical, genesis.Meta); err != nil {
		t.Fatalf("could not authenticate genesis transition: %v", err)
	}
	compressed := 0
	for id := info.AnchorID; id > 0; id-- {
		trie, err := ReadTrieHistory(source.trie, id)
		if err != nil {
			t.Fatalf("trie history %d: %v", id, err)
		}
		for _, paths := range trie.Nodes {
			for _, payload := range paths {
				if payload[0] != 0 {
					compressed++
				}
			}
		}
		if id == info.AnchorID {
			state, err := ReadStateHistory(source.state, id)
			if err != nil {
				t.Fatal(err)
			}
			rootNodes := trie.Nodes[common.Hash{}]
			if len(rootNodes[""]) == 0 {
				t.Fatal("fixture has no account trie root history")
			}
			rootNodes[""] = []byte{0} // A valid encoding for an absent node.
			scratch := memorydb.New()
			batch := scratch.NewBatch()
			err = ReplayTransition(source.base, scratch, batch, state, trie)
			batch.Close()
			_ = scratch.Close()
			if err == nil {
				t.Fatal("accepted a structurally valid but incorrect historical root node")
			}
		}
	}
	if compressed == 0 {
		t.Fatal("fixture did not produce compressed trie history")
	}
}

func checkFixtureResume(t *testing.T, source *Source) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scratch")
	scratch, err := leveldb.New(path, 16, 16, "", false)
	if err != nil {
		t.Fatal(err)
	}
	from, to := uint64(2), uint64(4)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	rangeOpts := RunOptions{From: &from, To: &to, Progress: func(progress Progress) {
		if progress.Phase == "checking history indexes" {
			cancel()
		}
	}}
	partial, err := source.Check(ctx, scratch, "verify", rangeOpts)
	closeErr := scratch.Close()
	if !errors.Is(err, context.Canceled) || partial.IndexesValidated || partial.ReplayRecords != 4 {
		t.Fatalf("expected cancellation after replaying four transitions: %+v, %v", partial, err)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	scratch, err = leveldb.New(path, 16, 16, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer scratch.Close()
	var phases []string
	rangeOpts.Progress = func(progress Progress) { phases = append(phases, progress.Phase) }
	result, err := source.Check(t.Context(), scratch, "verify", rangeOpts)
	if err != nil {
		t.Fatal(err)
	}
	if !result.IndexesValidated || result.From != from || result.To != to || result.ReplayRecords != 4 ||
		result.StateRecords != 2 || result.TrieRecords != 2 || result.StateIndexTail != 3 || result.StateIndexHead != 5 ||
		result.TrieIndexTail != 3 || result.TrieIndexHead != 5 {
		t.Fatalf("unexpected resumed ranged verification: %+v", result)
	}
	for _, phase := range phases {
		if phase == "checking base trie and flat state" {
			t.Fatalf("resumed verification repeated the base check: %v", phases)
		}
	}
	phases = nil
	again, err := source.Check(t.Context(), scratch, "verify", rangeOpts)
	if err != nil || again != result || len(phases) != 0 {
		t.Fatalf("completed checkpoint was not reused: %+v, %v, progress %v", again, err, phases)
	}
}

func writeGethArchiveFixture(t *testing.T) (string, *types.Block) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "chaindata")
	kv, err := leveldb.New(dir, 16, 16, "", false)
	if err != nil {
		t.Fatal(err)
	}
	db, err := rawdb.Open(kv, rawdb.OpenOptions{Ancient: filepath.Join(dir, "ancient")})
	if err != nil {
		_ = kv.Close()
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	key, err := crypto.HexToECDSA("0000000000000000000000000000000000000000000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	sender := crypto.PubkeyToAddress(key.PublicKey)
	contract := common.Address{0x22}
	genesis := &core.Genesis{
		Config:   params.AllEthashProtocolChanges,
		GasLimit: 8_000_000,
		Alloc: types.GenesisAlloc{
			sender: {Balance: big.NewInt(params.Ether)},
			contract: {
				Balance: new(big.Int),
				// PUSH1 0; SLOAD; PUSH1 1; ADD; PUSH1 0; SSTORE; STOP.
				Code: []byte{0x60, 0, 0x54, 0x60, 1, 0x01, 0x60, 0, 0x55, 0},
				Storage: map[common.Hash]common.Hash{
					{}:    {0x7f},
					{1}:   {0x7f, 0x11},
					{2}:   {0x7f, 0x22},
					{0xf}: {0x7f, 0x33},
				},
			},
		},
	}
	engine := ethash.NewFaker()
	signer := types.LatestSigner(genesis.Config)
	generated, blocks, _ := core.GenerateChainWithGenesis(genesis, engine, 6, func(_ int, block *core.BlockGen) {
		block.AddTx(types.MustSignNewTx(key, signer, &types.LegacyTx{
			To: &contract, Nonce: block.TxNonce(sender), Gas: 100_000, GasPrice: big.NewInt(2 * params.GWei),
		}))
	})
	if err := generated.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := core.DefaultConfig().WithStateScheme(rawdb.PathScheme).WithArchive(true)
	cfg.TrieCleanLimit = 4
	cfg.TrieDirtyLimit = 4
	cfg.SnapshotLimit = 4
	cfg.TrieNoAsyncFlush = true
	cfg.StateHistory = 0
	cfg.TrienodeHistory = 0
	cfg.NodeFullValueCheckpoint = 64
	chain, err := core.NewBlockChain(db, genesis, engine, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	if index, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("import block at position %d: %v", index, err)
	}
	head := blocks[len(blocks)-1]
	if err := chain.TrieDB().Commit(head.Root(), false); err != nil {
		t.Fatal(err)
	}
	return dir, head
}

func indexGethArchiveFixture(t *testing.T, dir string) {
	t.Helper()
	kv, err := leveldb.New(dir, 16, 16, "", false)
	if err != nil {
		t.Fatal(err)
	}
	db, err := rawdb.Open(kv, rawdb.OpenOptions{Ancient: filepath.Join(dir, "ancient")})
	if err != nil {
		_ = kv.Close()
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	// A separate Geth indexer keeps the block import fixture configuration
	// independent of the time-based sync status heuristic.
	indexConfig := *pathdb.Defaults
	indexConfig.StateHistory = 0
	indexConfig.TrienodeHistory = 0
	indexConfig.EnableStateIndexing = true
	indexConfig.NoHistoryIndexDelay = true
	indexConfig.NoAsyncFlush = true
	indexer := triedb.NewDatabase(db, &triedb.Config{PathDB: &indexConfig})
	defer func() { _ = indexer.Close() }()
	id := rawdb.ReadPersistentStateID(db)
	deadline := time.Now().Add(30 * time.Second)
	for {
		stateIndex, trieIndex, err := ReadIndexHeads(db)
		if err != nil {
			t.Fatal(err)
		}
		if id != 0 && stateIndex == id && trieIndex == id {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("fixture indexing did not reach %d: state %d, trie %d", id, stateIndex, trieIndex)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
