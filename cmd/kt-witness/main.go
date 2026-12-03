//go:build linux

// kt-witness audits checkpoints offline or via C2SP add-checkpoint.
// All subcommands take -config FILE and -state DIR. The config JSON has cell, origin, log_vkey, witness_name and
// policy_history (an array of policy.Policy for this cell).
//
// keygen creates a new private state directory and prints the witness vkey.
// cosign takes one JSON request on stdin and prints one C2SP signature line.
// The request has checkpoint (the complete signed note as a JSON string) and
// epochs (all new epochs, in order, starting at the previous tree size). Each
// epoch has index (zero-based), time (Unix seconds), and changes (new smt.Leaf
// values, with hex label and statement hashes and an integer version).
//
// Replay the audited changes from genesis and rebuild the RFC 6962 root.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Busnes-app/ky-transparency/checkpoint"
	"github.com/Busnes-app/ky-transparency/epochlog"
	"github.com/Busnes-app/ky-transparency/policy"
	"github.com/Busnes-app/ky-transparency/smt"
)

const (
	maxConfig  = 64 << 10
	maxRequest = 2 << 20
	maxState   = 64 << 20
)

type config struct {
	Cell          string          `json:"cell"`
	Origin        string          `json:"origin"`
	LogVKey       string          `json:"log_vkey"`
	WitnessName   string          `json:"witness_name"`
	PolicyHistory []policy.Policy `json:"policy_history"`
	LogURL        string          `json:"log_url,omitempty"`
}

func (cfg config) validate(now time.Time) (checkpoint.Verifier, error) {
	logKey, err := checkpoint.ParseVerifier(cfg.LogVKey)
	if err != nil || logKey.Type() != checkpoint.LogSignature {
		return checkpoint.Verifier{}, errors.New("config needs a pinned Ed25519 log vkey (type 0x01)")
	}
	if _, err := checkpoint.New(cfg.Origin, 0, epochlog.EmptyRoot); err != nil {
		return checkpoint.Verifier{}, err
	}
	if _, err := epochlog.EpochLeaf(cfg.Cell, 0, smt.Empty, now); err != nil {
		return checkpoint.Verifier{}, err
	}
	if len(cfg.PolicyHistory) == 0 {
		return checkpoint.Verifier{}, errors.New("config needs a nonempty policy_history")
	}
	if err := policy.CheckTransition(cfg.PolicyHistory, now); err != nil {
		return checkpoint.Verifier{}, fmt.Errorf("unsafe policy history: %w", err)
	}
	return logKey, nil
}

type epoch struct {
	Index               *uint64    `json:"index"`
	Time                *int64     `json:"time"`
	Changes             []smt.Leaf `json:"changes"`
	proofOld, proofRoot *smt.Hash
}

type request struct {
	Checkpoint string  `json:"checkpoint"`
	Epochs     []epoch `json:"epochs"`
}

type audit struct {
	m    smt.Map
	tree epochlog.Tree
}

func (a *audit) append(cell string, e epoch) error {
	index := a.tree.Size()
	if e.Index == nil || *e.Index != index {
		return fmt.Errorf("audit: expected epoch index %d", index)
	}
	if e.Time == nil || *e.Time < 0 || (index != 0 && len(e.Changes) == 0) {
		return fmt.Errorf("audit: epoch %d needs a Unix timestamp and a change set (empty only at genesis)", index)
	}
	if e.proofOld != nil && a.m.Root() != *e.proofOld {
		return errors.New("audit: old proof root does not match replayed map")
	}
	seen := make(map[smt.Label]struct{}, len(e.Changes))
	for _, leaf := range e.Changes {
		if _, found := seen[leaf.Label]; found {
			return fmt.Errorf("audit: epoch %d repeats label %s", index, leaf.Label)
		}
		seen[leaf.Label] = struct{}{}
		if leaf.Version == 0 { // Also rules out wrapping MaxUint64 back to zero.
			return fmt.Errorf("audit: epoch %d has a zero version", index)
		}
		m, err := a.m.Set(leaf)
		if err != nil {
			return fmt.Errorf("audit: epoch %d: %w", index, err)
		}
		a.m = m
	}
	if e.proofRoot != nil && a.m.Root() != *e.proofRoot {
		return errors.New("audit: new proof root does not match replayed map")
	}
	entry, err := epochlog.EpochLeaf(cell, index, a.m.Root(), time.Unix(*e.Time, 0))
	if err != nil {
		return err
	}
	a.tree.Append(epochlog.LeafHash(entry[:]))
	return nil
}

func (a *audit) check(c checkpoint.Checkpoint) error {
	root, err := a.tree.Root(c.Size())
	if err != nil {
		return err
	}
	if root != c.Root() {
		return fmt.Errorf("audit/consistency mismatch at size %d: rebuilt root %s, log root %x", c.Size(), root, c.Root())
	}
	return nil
}

func parseHead(note, origin string, logKey checkpoint.Verifier) (checkpoint.Checkpoint, error) {
	c, err := checkpoint.Parse([]byte(note))
	if err != nil {
		return c, err
	}
	if c.Origin() != origin {
		return c, fmt.Errorf("wrong checkpoint origin: got %q, want %q", c.Origin(), origin)
	}
	return c, c.VerifyLog(logKey)
}

func run(args []string, in io.Reader, out, stderr io.Writer) error {
	if len(args) == 0 || (args[0] != "keygen" && args[0] != "cosign" && args[0] != "serve") {
		return errors.New("usage: kt-witness {keygen|cosign|serve} -config FILE -state DIR")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "cell config JSON: cell, origin, log_vkey, witness_name, policy_history")
	statePath := flags.String("state", "", "private witness state directory (must not exist for keygen)")
	listen := flags.String("listen", "127.0.0.1:8081", "serve behind an HTTPS reverse proxy")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *configPath == "" || *statePath == "" || flags.NArg() != 0 {
		return errors.New("both -config FILE and -state DIR are required")
	}
	var cfg config
	f, err := os.Open(*configPath)
	if err != nil {
		return err
	}
	err = readJSON(f, maxConfig, &cfg)
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	logKey, err := cfg.validate(time.Now())
	if err != nil {
		return err
	}
	if args[0] == "keygen" {
		vkey, err := initialize(*statePath, cfg)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, vkey)
		return err
	}
	if args[0] == "serve" {
		return serve(*listen, *statePath, cfg, logKey)
	}
	return cosign(*statePath, cfg, logKey, in, out)
}

func cosign(path string, cfg config, logKey checkpoint.Verifier, in io.Reader, out io.Writer) error {
	s, err := lockStore(path)
	if err != nil {
		return err
	}
	defer s.close()
	key, st, err := s.load(cfg)
	if err != nil {
		return err
	}
	var req request
	if err := readJSON(in, maxRequest, &req); err != nil {
		return fmt.Errorf("request: %w", err)
	}
	return accept(s, cfg, logKey, key, st, req, out, time.Now)
}

func accept(s *store, cfg config, logKey checkpoint.Verifier, key ed25519.PrivateKey, st savedState, req request, out io.Writer, clock func() time.Time) error {
	c, err := parseHead(req.Checkpoint, cfg.Origin, logKey)
	if err != nil {
		return err
	}

	oldSize := uint64(len(st.Epochs))
	oldRoot := [32]byte(epochlog.EmptyRoot)
	if st.Head != "" {
		old, err := parseHead(st.Head, cfg.Origin, logKey)
		if err != nil {
			return fmt.Errorf("stored checkpoint: %w", err)
		}
		if old.Size() != oldSize {
			return errors.New("stored checkpoint does not cover stored history")
		}
		oldRoot = old.Root()
	} else if oldSize != 0 {
		return errors.New("missing stored checkpoint for audit history")
	}
	if c.Size() < oldSize {
		return fmt.Errorf("ROLLBACK: %q checkpoint size %d is below %d", cfg.Origin, c.Size(), oldSize)
	}
	if c.Size() == oldSize && c.Root() != oldRoot {
		return fmt.Errorf("FORK: %q size %d: stored root %x, conflicting log-signed root %x", cfg.Origin, oldSize, oldRoot, c.Root())
	}
	if uint64(len(req.Epochs)) != c.Size()-oldSize {
		return fmt.Errorf("audit coverage: need %d new epochs, got %d", c.Size()-oldSize, len(req.Epochs))
	}
	var a audit
	for _, e := range st.Epochs {
		if err := a.append(cfg.Cell, e); err != nil {
			return fmt.Errorf("stored history: %w", err)
		}
	}
	root, err := a.tree.Root(oldSize)
	if err != nil || root != oldRoot {
		return errors.New("stored audit history does not reproduce the stored checkpoint")
	}
	for _, e := range req.Epochs {
		if err := a.append(cfg.Cell, e); err != nil {
			return err
		}
	}
	if err := a.check(c); err != nil {
		return err
	}
	if c.Size() > oldSize {
		st.Head = req.Checkpoint
		st.Epochs = append(st.Epochs, req.Epochs...)
		if err := s.save(st); err != nil {
			return fmt.Errorf("persist accepted audit: %w", err)
		}
	}
	// Always sync the directory, even on a retry after a previous rename whose
	// directory sync may have failed. Never emit a signature before this.
	if err := s.dir.Sync(); err != nil {
		return fmt.Errorf("sync accepted audit: %w", err)
	}
	now := clock().Unix()
	if now < 0 {
		return errors.New("system clock is before the Unix epoch")
	}
	line, err := c.Cosign(cfg.WitnessName, key, uint64(now))
	if err != nil {
		return err
	}
	_, err = io.WriteString(out, line)
	return err
}

func readJSON(r io.Reader, limit int64, dst any) error {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if int64(len(b)) > limit {
		return fmt.Errorf("JSON exceeds %d bytes", limit)
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected data after JSON value")
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "kt-witness:", err)
		os.Exit(1)
	}
}
