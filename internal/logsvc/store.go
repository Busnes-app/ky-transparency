package logsvc

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Busnes-app/ky-transparency/epochlog"
	"github.com/Busnes-app/ky-transparency/internal/ktwire"
	"github.com/Busnes-app/ky-transparency/smt"
)

const schema = `
CREATE TABLE IF NOT EXISTS kt_log (
 singleton boolean PRIMARY KEY CHECK (singleton),
 identity text NOT NULL, published_size bigint NOT NULL DEFAULT 0,
 published_note text NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS kt_epoch (
 idx bigint PRIMARY KEY, happened bigint NOT NULL, root bytea NOT NULL,
 entry bytea NOT NULL, changes jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS kt_statement (
 label bytea NOT NULL, version bigint NOT NULL CHECK (version > 0),
 hash bytea NOT NULL, body bytea, signer bytea, retired boolean NOT NULL,
 position bigint GENERATED ALWAYS AS IDENTITY,
 epoch bigint REFERENCES kt_epoch(idx), PRIMARY KEY (label, version)
);
CREATE INDEX IF NOT EXISTS kt_pending ON kt_statement (label, version) WHERE epoch IS NULL;
CREATE INDEX IF NOT EXISTS kt_committed ON kt_statement (epoch) WHERE epoch IS NOT NULL;
`

type store struct {
	db    *sql.DB
	mu    sync.Mutex
	views map[uint64]*snapshot
}

func openStore(ctx context.Context, db *sql.DB, identity string) (*store, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	// The first start can race another pod before the singleton row exists.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(649835355)`); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO kt_log (singleton, identity) VALUES (true, $1) ON CONFLICT DO NOTHING`, identity); err != nil {
		return nil, err
	}
	var existing string
	if err := tx.QueryRowContext(ctx, `SELECT identity FROM kt_log`).Scan(&existing); err != nil {
		return nil, err
	}
	if existing != identity {
		return nil, errors.New("database belongs to another cell, origin, or signing key")
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &store{db: db, views: make(map[uint64]*snapshot)}, nil
}

type sqlReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func head(ctx context.Context, db sqlReader) (size uint64, note string, err error) {
	err = db.QueryRowContext(ctx, `SELECT published_size, published_note FROM kt_log`).Scan(&size, &note)
	return
}

func lock(ctx context.Context, tx *sql.Tx) error {
	var ignored bool
	return tx.QueryRowContext(ctx, `SELECT singleton FROM kt_log FOR UPDATE`).Scan(&ignored)
}

type epoch struct {
	Time  int64    `json:"time"`
	Root  smt.Hash `json:"root"`
	Entry smt.Hash `json:"-"`
}

type snapshot struct {
	m      smt.Map
	tree   epochlog.Tree
	epochs []epoch
}

func (s *store) view(ctx context.Context, db sqlReader, size uint64) (*snapshot, error) {
	s.mu.Lock()
	v := s.views[size]
	s.mu.Unlock()
	if v != nil {
		return v, nil
	}
	v, err := loadView(ctx, db, size)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// ponytail: cache the two most recently built views; rebuild from the
	// journal after restart or a miss. Checkpoint scale bounds memory, not time.
	if len(s.views) >= 2 {
		clear(s.views)
	}
	s.views[size] = v
	return v, nil
}

func loadView(ctx context.Context, db sqlReader, size uint64) (*snapshot, error) {
	v := new(snapshot)
	rows, err := db.QueryContext(ctx, `SELECT idx, happened, root, entry FROM kt_epoch WHERE idx < $1 ORDER BY idx`, size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var index uint64
		var e epoch
		var root, entry []byte
		if err := rows.Scan(&index, &e.Time, &root, &entry); err != nil {
			return nil, err
		}
		if index != v.tree.Size() || len(root) != 32 || len(entry) != 32 {
			return nil, errors.New("invalid epoch journal")
		}
		e.Root, e.Entry = smt.Hash(root), smt.Hash(entry)
		v.epochs = append(v.epochs, e)
		v.tree.Append(epochlog.LeafHash(entry))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if v.tree.Size() != size {
		return nil, errors.New("incomplete epoch journal")
	}
	rows, err = db.QueryContext(ctx, `SELECT label, version, hash FROM kt_statement WHERE epoch < $1 ORDER BY epoch, label`, size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		leaf, err := scanLeaf(rows)
		if err != nil {
			return nil, err
		}
		v.m, err = v.m.Set(leaf)
		if err != nil {
			return nil, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if size > 0 && v.m.Root() != v.epochs[size-1].Root {
		return nil, errors.New("epoch and map journals disagree")
	}
	return v, nil
}

func scanLeaf(row interface{ Scan(...any) error }) (smt.Leaf, error) {
	var l smt.Leaf
	var label, hash []byte
	if err := row.Scan(&label, &l.Version, &hash); err != nil {
		return l, err
	}
	if len(label) != 32 || len(hash) != 32 {
		return l, errors.New("invalid stored leaf")
	}
	l.Label, l.Statement = smt.Hash(label), smt.Hash(hash)
	return l, nil
}

func (s *store) seal(ctx context.Context, cell string, now time.Time) (uint64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := lock(ctx, tx); err != nil {
		return 0, err
	}
	var size uint64
	var last int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(max(idx)+1, 0), COALESCE(max(happened), -60) FROM kt_epoch`).Scan(&size, &last); err != nil {
		return 0, err
	}
	if now.Unix() < last+60 {
		return size, nil
	}
	changes := []ktwire.Change{}
	if size > 0 {
		rows, err := tx.QueryContext(ctx, `SELECT label, version, hash FROM (
			SELECT DISTINCT ON (label) label, version, hash, position FROM kt_statement
			WHERE epoch IS NULL ORDER BY label, version
		) AS pending ORDER BY position LIMIT $1`, ktwire.Batch)
		if err != nil {
			return 0, err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			l, err := scanLeaf(rows)
			if err != nil {
				return 0, err
			}
			changes = append(changes, ktwire.Change{Leaf: l})
		}
		if err := rows.Err(); err != nil {
			return 0, err
		}
		if len(changes) == 0 {
			return size, nil
		}
	}
	v, err := s.view(ctx, tx, size)
	if err != nil {
		return 0, err
	}
	m := v.m
	for i := range changes {
		c := &changes[i]
		c.Old = v.m.Prove(c.Leaf.Label)
		m, err = m.Set(c.Leaf)
		if err != nil {
			return 0, err
		}
	}
	for i := range changes {
		changes[i].New = m.Prove(changes[i].Leaf.Label)
	}
	root := m.Root()
	e, err := epochlog.EpochLeaf(cell, size, root, now)
	if err != nil {
		return 0, err
	}
	data, err := json.Marshal(ktwire.Epoch{Index: size, Time: now.Unix(), OldRoot: v.m.Root(), Root: root, Changes: changes})
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO kt_epoch VALUES ($1, $2, $3, $4, $5::jsonb)`, size, now.Unix(), root[:], e[:], string(data)); err != nil {
		return 0, err
	}
	for _, c := range changes {
		if _, err := tx.ExecContext(ctx, `UPDATE kt_statement SET epoch=$1 WHERE label=$2 AND version=$3`, size, c.Leaf.Label[:], c.Leaf.Version); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit epoch: %w", err)
	}
	return size + 1, nil
}
