//go:build linux

package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/Busnes-app/ky-transparency/checkpoint"
)

const (
	keyFile   = "key-v1.json"
	stateFile = "state-v1.json"
	nextFile  = ".state-v1.next"
)

type binding struct {
	Cell        string `json:"cell"`
	Origin      string `json:"origin"`
	LogVKey     string `json:"log_vkey"`
	WitnessVKey string `json:"witness_vkey"`
}

type keyRecord struct {
	Binding binding `json:"binding"`
	Seed    []byte  `json:"seed"`
}

type savedState struct {
	Binding binding `json:"binding"`
	Head    string  `json:"head"`
	Epochs  []epoch `json:"epochs"`
}

type store struct {
	root *os.Root
	dir  *os.File
}

func lockStore(path string) (*store, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("open initialized state directory: %w", err)
	}
	dir, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	s := &store{root, dir}
	info, err := dir.Stat()
	if err != nil {
		s.close()
		return nil, err
	}
	if info.Mode().Perm() != 0o700 {
		s.close()
		return nil, errors.New("state directory must have mode 0700")
	}
	// Lock the directory inode: the state file itself is replaced on commit.
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		s.close()
		return nil, fmt.Errorf("lock witness state directory: %w", err)
	}
	return s, nil
}

func (s *store) close() {
	_ = s.dir.Close() // Releases the lock even on process failure.
	_ = s.root.Close()
}

func initialize(path string, cfg config) (string, error) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", err
	}
	v, err := checkpoint.NewVerifier(cfg.WitnessName, checkpoint.WitnessSignature, pub)
	if err != nil {
		return "", err
	}
	b := binding{cfg.Cell, cfg.Origin, cfg.LogVKey, v.String()}
	path = filepath.Clean(path)
	parent, err := os.Open(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer func() { _ = parent.Close() }()
	// No import or re-init path. A lost state requires a newly generated key.
	if err := os.Mkdir(path, 0o700); err != nil {
		return "", fmt.Errorf("keygen requires a new state directory: %w", err)
	}
	s, err := lockStore(path)
	if err != nil {
		return "", err
	}
	defer s.close()
	if err := s.write(keyFile, maxConfig, keyRecord{b, key.Seed()}); err != nil {
		return "", err
	}
	if err := s.save(savedState{Binding: b}); err != nil {
		return "", err
	}
	if err := s.dir.Sync(); err != nil {
		return "", err
	}
	if err := parent.Sync(); err != nil {
		return "", err
	}
	return v.String(), nil
}

func (s *store) load(cfg config) (ed25519.PrivateKey, savedState, error) {
	var rec keyRecord
	var st savedState
	if err := s.read(keyFile, maxConfig, &rec); err != nil {
		return nil, st, err
	}
	if err := s.read(stateFile, maxState, &st); err != nil {
		return nil, st, fmt.Errorf("cannot load audit state (do not re-initialize this key): %w", err)
	}
	if len(rec.Seed) != ed25519.SeedSize {
		return nil, st, errors.New("invalid witness key seed")
	}
	key := ed25519.NewKeyFromSeed(rec.Seed)
	v, err := checkpoint.NewVerifier(cfg.WitnessName, checkpoint.WitnessSignature, key.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, st, err
	}
	b := binding{cfg.Cell, cfg.Origin, cfg.LogVKey, v.String()}
	if b != rec.Binding || b != st.Binding {
		return nil, st, errors.New("key, audit state, and configured cell/origin/log/witness do not match")
	}
	return key, st, nil
}

func (s *store) read(name string, limit int64, dst any) error {
	f, err := s.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return fmt.Errorf("%s must be a regular file of mode 0600", name)
	}
	return readJSON(f, limit, dst)
}

func (s *store) write(name string, limit int, src any) error {
	b, err := json.Marshal(src)
	if err != nil {
		return err
	}
	if len(b) > limit {
		return fmt.Errorf("%s exceeds %d bytes", name, limit)
	}
	f, err := s.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// ponytail: one bounded snapshot; use transactional storage before history outgrows it.
// Caller holds the directory lock and syncs the directory after this rename.
func (s *store) save(st savedState) error {
	// A crash can leave a temp file, but it cannot have emitted a signature.
	if err := s.root.Remove(nextFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	defer func() { _ = s.root.Remove(nextFile) }()
	if err := s.write(nextFile, maxState, st); err != nil {
		return err
	}
	return s.root.Rename(nextFile, stateFile)
}
