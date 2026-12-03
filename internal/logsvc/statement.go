package logsvc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"regexp"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/ky-primitives/kt"
	"github.com/Busnes-app/ky-primitives/xwing"
	"github.com/Busnes-app/ky-transparency/smt"
)

const maxStatement = 32 << 10

var (
	errStatement = errors.New("invalid statement or signature")
	errChain     = errors.New("statement does not extend the current version")
	orgID        = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	cellID       = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
)

func appFor(kind string) string {
	switch kind {
	case kt.MessagesMaster, kt.MessagesDevices:
		return "kymessages"
	case "kynotes.identity":
		return "kynotes"
	case "kydrive.user-key":
		return "kydrive"
	default:
		return ""
	}
}

func labelFor(cell, org, subject, kind string) (smt.Label, error) {
	if !orgID.MatchString(org) || len(subject) > 128 || appFor(kind) == "" {
		return smt.Label{}, errStatement
	}
	label, err := kt.Label(cell, org, subject, kind)
	return smt.Label(label), err
}

func decodeStatement(raw []byte) (kt.Statement, error) {
	var s kt.Statement
	if len(raw) > maxStatement || json.Unmarshal(raw, &s) != nil {
		return s, errStatement
	}
	canonical, err := json.Marshal(s)
	if err != nil || !bytes.Equal(raw, canonical) || s.Version == 0 || s.Version > math.MaxInt64 || s.Created < 0 {
		return s, errStatement
	}
	if s.Action == "publish" {
		if s.Version == 1 && s.Previous == nil && len(s.PreviousSignature) == 0 {
			return s, nil
		}
		return s, errStatement
	}
	if s.Version < 2 || s.Previous == nil {
		return s, errStatement
	}
	switch s.Action {
	case "rotate":
		if len(s.PreviousSignature) == hybridsig.SignatureBytes {
			return s, nil
		}
	case "reset":
		if len(s.PreviousSignature) == 0 {
			return s, nil
		}
	case "retire":
		if len(s.PreviousSignature) == 0 && len(s.Value) == 0 {
			return s, nil
		}
	}
	return s, errStatement
}

func signer(s kt.Statement) (*hybridsig.PublicKey, error) {
	switch s.Kind {
	case kt.MessagesMaster:
		return hybridsig.ParsePublicKey(s.Value)
	case "kynotes.identity":
		const offset = 1 + 32 + xwing.PublicKeyBytes
		if len(s.Value) != offset+hybridsig.PublicKeyBytes || s.Value[0] != 4 {
			return nil, errStatement
		}
		return hybridsig.ParsePublicKey(s.Value[offset:])
	case "kydrive.user-key":
		var key struct {
			Recipient string `json:"recipient"`
			Signing   []byte `json:"signing"`
		}
		if err := json.Unmarshal(s.Value, &key); err != nil || key.Recipient == "" {
			return nil, errStatement
		}
		canonical, err := json.Marshal(key)
		if err != nil || !bytes.Equal(canonical, s.Value) {
			return nil, errStatement
		}
		return hybridsig.ParsePublicKey(key.Signing)
	default:
		return nil, errStatement
	}
}

func (s *store) submit(ctx context.Context, label smt.Label, st kt.Statement, raw []byte, retireKey *hybridsig.PublicKey) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := lock(ctx, tx); err != nil {
		return err
	}
	prev, err := latest(ctx, tx, label)
	if err != nil {
		return err
	}
	if prev.retired || st.Version != prev.version+1 || (prev.version != 0 && (st.Previous == nil || !bytes.Equal(st.Previous[:], prev.digest))) {
		return errChain
	}
	signing, err := verifyStatement(ctx, tx, st, prev.signer, retireKey)
	if err != nil {
		return err
	}
	h := sha256.Sum256(raw)
	if _, err := tx.ExecContext(ctx, `INSERT INTO kt_statement (label, version, hash, body, signer, retired) VALUES ($1,$2,$3,$4,$5,$6)`, label[:], st.Version, h[:], raw, signing, st.Action == "retire"); err != nil {
		return err
	}
	return tx.Commit()
}

type tail struct {
	version        uint64
	digest, signer []byte
	retired        bool
}

func latest(ctx context.Context, tx *sql.Tx, label smt.Label) (tail, error) {
	var v tail
	err := tx.QueryRowContext(ctx, `SELECT version, hash, signer, retired FROM kt_statement WHERE label=$1 ORDER BY version DESC LIMIT 1`, label[:]).Scan(&v.version, &v.digest, &v.signer, &v.retired)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return v, err
}

func verifyStatement(ctx context.Context, tx *sql.Tx, st kt.Statement, prevSigner []byte, retireKey *hybridsig.PublicKey) ([]byte, error) {
	if st.Action == "retire" && retireKey != nil && st.Verify(retireKey) == nil {
		return nil, nil
	}
	var current *hybridsig.PublicKey
	var err error
	switch {
	case st.Kind == kt.MessagesDevices:
		if st.Action != "retire" && len(st.Value) != 32 {
			return nil, errStatement
		}
		master, err := labelFor(st.Cell, st.Org, st.Subject, kt.MessagesMaster)
		if err != nil {
			return nil, errStatement
		}
		m, err := latest(ctx, tx, master)
		if err != nil {
			return nil, err
		}
		if m.retired || len(m.signer) == 0 {
			return nil, errStatement
		}
		current, err = hybridsig.ParsePublicKey(m.signer)
		if err != nil {
			return nil, errStatement
		}
	case st.Action == "retire":
		current, err = hybridsig.ParsePublicKey(prevSigner)
	default:
		current, err = signer(st)
	}
	if err != nil || st.Verify(current) != nil {
		return nil, errStatement
	}
	if st.Action == "rotate" {
		old, err := hybridsig.ParsePublicKey(prevSigner)
		if err != nil || st.VerifyPrevious(old) != nil {
			return nil, errStatement
		}
	}
	if st.Action == "retire" {
		return nil, nil
	}
	return current.Bytes(), nil
}
