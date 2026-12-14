package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethdb/pebble"
	"github.com/rjl493456442/geth-doctor/internal/archive"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		printUsage(stdout)
		return 0
	}
	if len(args) < 2 || args[0] != "archive" {
		printUsage(stderr)
		return 2
	}
	mode := args[1]
	if mode == "--help" || mode == "-h" {
		printUsage(stdout)
		return 0
	}
	if mode != "inspect" && mode != "scan" && mode != "verify" {
		fmt.Fprintf(stderr, "unknown archive command %q\n", mode)
		printUsage(stderr)
		return 2
	}
	flags := flag.NewFlagSet("geth-doctor archive "+mode, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var input archive.SourceOptions
	flags.StringVar(&input.DataDir, "datadir", "", "Geth data directory or chaindata directory")
	flags.StringVar(&input.Ancient, "ancient", "", "ancient root (same as Geth --datadir.ancient)")
	flags.StringVar(&input.Journal, "journal", "", "path to merkle.journal if outside the standard location")
	flags.IntVar(&input.CacheMB, "cache-mb", 512, "KV cache size in MiB")
	flags.IntVar(&input.Handles, "handles", 128, "KV file handles")
	jsonOutput := flags.Bool("json", false, "write a JSON inventory or verification result")
	var scratchPath, trustedValue string
	var lower, upper uint64
	if mode != "inspect" {
		flags.StringVar(&scratchPath, "scratch", "", "directory for disk-backed state, index tuples and resume data")
		flags.StringVar(&trustedValue, "trusted-checkpoint", "", "trusted canonical checkpoint as BLOCK:HASH")
	}
	if mode == "verify" {
		flags.Uint64Var(&lower, "from", 0, "first block to verify (default: earliest shared archive block)")
		flags.Uint64Var(&upper, "to", 0, "last block to verify (default: the disk-layer anchor)")
	}
	if err := flags.Parse(args[2:]); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	if input.DataDir == "" || flags.NArg() != 0 || input.CacheMB <= 0 || input.Handles <= 0 {
		fmt.Fprintln(stderr, "provide --datadir, positive cache and handle limits, and no positional arguments")
		flags.Usage()
		return 2
	}
	trusted, err := parseTrusted(trustedValue)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	opts := archive.RunOptions{Trusted: trusted}
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "from":
			opts.From = &lower
		case "to":
			opts.To = &upper
		}
	})
	source, err := archive.Open(input)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer source.Close()
	info := source.Inventory()
	if mode == "inspect" {
		if *jsonOutput {
			return outputJSON(stdout, stderr, info)
		}
		printInventory(stdout, info)
		return 0
	}
	workingPath, remove, err := prepareScratch(scratchPath, info)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer remove()
	scratch, err := pebble.New(workingPath, input.CacheMB, input.Handles, "", false)
	if err != nil {
		fmt.Fprintf(stderr, "open scratch: %v\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "Scratch directory %s\n", filepath.Dir(workingPath))
	lastPhase := ""
	started := time.Now()
	lastUpdate := started
	opts.Progress = func(progress archive.Progress) {
		if progress.Phase != lastPhase || time.Since(lastUpdate) >= 5*time.Second {
			fmt.Fprintf(stderr, "%s, block %d, state ID %d, transitions checked %d, elapsed %s\n",
				progress.Phase, progress.Block, progress.StateID, progress.Transitions, progress.Elapsed.Round(time.Second))
			lastPhase, lastUpdate = progress.Phase, time.Now()
		}
	}
	result, err := source.Check(ctx, scratch, mode, opts)
	err = errors.Join(err, scratch.Close())
	elapsed := time.Since(started)
	report := struct {
		archive.Result
		ElapsedSeconds float64 `json:"elapsed_seconds"`
		Error          string  `json:"error,omitempty"`
	}{Result: result, ElapsedSeconds: elapsed.Seconds()}
	if err != nil {
		if *jsonOutput {
			report.Error = err.Error()
			_ = outputJSON(stdout, stderr, report)
		}
		fmt.Fprintln(stderr, err)
		if errors.Is(err, context.Canceled) {
			return 130
		}
		return 1
	}
	if *jsonOutput {
		return outputJSON(stdout, stderr, report)
	}
	fmt.Fprintf(stdout, "%s passed for blocks [%d, %d] in %s\n", mode, result.From, result.To, elapsed.Round(time.Millisecond))
	fmt.Fprintf(stdout, "State history records %d, trie history records %d, transitions replayed %d\n",
		result.StateRecords, result.TrieRecords, result.ReplayRecords)
	if result.IndexesValidated {
		fmt.Fprintf(stdout, "Checked state index IDs (%d, %d] and trie index IDs (%d, %d]\n",
			result.StateIndexTail, result.StateIndexHead, result.TrieIndexTail, result.TrieIndexHead)
	}
	printInventory(stdout, info)
	return 0
}

func outputJSON(stdout, stderr io.Writer, value any) int {
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		fmt.Fprintf(stderr, "write result: %v\n", err)
		return 1
	}
	return 0
}

func printInventory(out io.Writer, info archive.Inventory) {
	fmt.Fprintf(out, "%s at %s\nAncient directory %s\n", info.Engine, info.ChainData, info.Ancient)
	fmt.Fprintf(out, "Canonical head %d (%s)\n", info.Head, info.HeadHash)
	fmt.Fprintf(out, "Persisted state ID %d\n", info.PersistentID)
	if info.AnchorKnown {
		fmt.Fprintf(out, "Archive anchor block %d, state ID %d (%s)\n", info.AnchorBlock, info.AnchorID, info.AnchorRoot)
		if info.Head > info.AnchorBlock {
			fmt.Fprintf(out, "Blocks newer than the archive anchor [%d, %d]\n", info.AnchorBlock+1, info.Head)
		}
	} else {
		fmt.Fprintf(out, "Archive anchor state ID %d (%s), block unknown\n", info.AnchorID, info.AnchorRoot)
	}
	printBounds(out, "State history", info.State, info.StateIndexHead)
	printBounds(out, "Trienode history", info.Trie, info.TrieIndexHead)
}

func printBounds(out io.Writer, title string, bounds archive.Bounds, index uint64) {
	if !bounds.Available {
		fmt.Fprintf(out, "%s unavailable\n", title)
		return
	}
	fmt.Fprintf(out, "%s transitions [%d, %d], state IDs (%d, %d], index through %d\n",
		title, bounds.FirstBlock, bounds.LastBlock, bounds.Tail, bounds.Head, index)
}

func parseTrusted(value string) (*archive.Checkpoint, error) {
	if value == "" {
		return nil, nil
	}
	block, hash, ok := strings.Cut(value, ":")
	number, err := strconv.ParseUint(block, 10, 64)
	if !ok || err != nil || !strings.HasPrefix(hash, "0x") || len(hash) != 66 {
		return nil, errors.New("--trusted-checkpoint expects an unsigned block number and 0x-prefixed 32-byte hash (BLOCK:HASH)")
	}
	var decoded common.Hash
	if err := decoded.UnmarshalText([]byte(hash)); err != nil || decoded == (common.Hash{}) {
		return nil, errors.New("invalid --trusted-checkpoint hash")
	}
	return &archive.Checkpoint{Block: number, Hash: decoded}, nil
}

const scratchMarker = "geth-doctor archive scratch v1\n"

func prepareScratch(path string, info archive.Inventory) (string, func(), error) {
	if path == "" {
		parent, err := filepath.EvalSymlinks(os.TempDir())
		if err != nil {
			return "", nil, err
		}
		if within(info.ChainData, parent) || within(info.Ancient, parent) {
			return "", nil, errors.New("temporary directory is inside the input database; supply a separate --scratch")
		}
		tmp, err := os.MkdirTemp(parent, "geth-doctor-archive-")
		if err != nil {
			return "", nil, err
		}
		return filepath.Join(tmp, "pebble"), func() { _ = os.RemoveAll(tmp) }, nil
	}
	root, err := resolvePotentialPath(path)
	if err != nil {
		return "", nil, err
	}
	for _, input := range []string{info.ChainData, info.Ancient} {
		if within(input, root) || within(root, input) {
			return "", nil, fmt.Errorf("scratch %s overlaps input %s", root, input)
		}
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", nil, err
	}
	marker := filepath.Join(root, "geth-doctor.scratch")
	if existing, err := os.Lstat(marker); err == nil {
		if !existing.Mode().IsRegular() {
			return "", nil, fmt.Errorf("invalid scratch directory marker %s", marker)
		}
		content, err := os.ReadFile(marker)
		if err != nil || string(content) != scratchMarker {
			return "", nil, fmt.Errorf("invalid scratch directory marker %s", marker)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		entries, err := os.ReadDir(root)
		if err != nil {
			return "", nil, err
		}
		if len(entries) != 0 {
			return "", nil, fmt.Errorf("scratch directory is not empty and has no geth-doctor marker: %s", root)
		}
		file, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return "", nil, err
		}
		_, err = file.WriteString(scratchMarker)
		if err := errors.Join(err, file.Close()); err != nil {
			return "", nil, err
		}
	} else {
		return "", nil, err
	}
	store := filepath.Join(root, "pebble")
	if existing, err := os.Lstat(store); err == nil && !existing.IsDir() {
		return "", nil, fmt.Errorf("scratch store is not a directory: %s", store)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", nil, err
	}
	return store, func() {}, nil
}

func within(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator))
}

func resolvePotentialPath(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	var remaining []string
	for {
		resolved, err := filepath.EvalSymlinks(path)
		if err == nil {
			return filepath.Join(append([]string{resolved}, remaining...)...), nil
		}
		if !errors.Is(err, os.ErrNotExist) || filepath.Dir(path) == path {
			return "", err
		}
		// A dangling symbolic link should not be followed by MkdirAll.
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("cannot resolve scratch path %s", path)
		}
		remaining = append([]string{filepath.Base(path)}, remaining...)
		path = filepath.Dir(path)
	}
}

func printUsage(out io.Writer) {
	fmt.Fprintln(out, "Usage: geth-doctor archive <inspect|scan|verify> --datadir DIR [options]")
	fmt.Fprintln(out, "Run a subcommand with --help for its options.")
}
