// Package logsvc runs one cell's PostgreSQL key-transparency log.
package logsvc

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/ky-primitives/kt"
	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/ky-transparency/checkpoint"
	"github.com/Busnes-app/ky-transparency/epochlog"
	"github.com/Busnes-app/ky-transparency/internal/ktwire"
	"github.com/Busnes-app/ky-transparency/smt"
)

type Config struct {
	Cell       string            `json:"cell"`
	Origin     string            `json:"origin"`
	LogName    string            `json:"log_name"`
	Issuer     string            `json:"issuer"`
	AppClients map[string]string `json:"app_clients"`
	RetireKeys map[string][]byte `json:"retire_keys"`
	Witnesses  []Witness         `json:"witnesses"`
	Policy     kt.Policy         `json:"policy"`
}

type Witness struct {
	URL   string `json:"url"`
	Key   string `json:"vkey"`
	Staff bool   `json:"staff"`
}

type witness struct {
	url *url.URL
	key checkpoint.Verifier
}

type Service struct {
	cell, origin string
	apps         map[string]string
	retire       map[string]*hybridsig.PublicKey
	directory    directory
	witnesses    []witness
	auditKeys    map[string]checkpoint.Verifier
	public       *s3.Client
	logKey       checkpoint.Verifier
	ed           ed25519.PrivateKey
	hybrid       *hybridsig.PrivateKey
	verifier     *kt.Verifier
	store        *store
	http         *http.Client
	now          func() time.Time
}

func Open(ctx context.Context, cfg Config, db *sql.DB, public *s3.Client, ed ed25519.PrivateKey, hybrid *hybridsig.PrivateKey, httpClient *http.Client) (*Service, error) {
	if !cellID.MatchString(cfg.Cell) || !strings.HasSuffix(cfg.Origin, "/"+cfg.Cell) || len(ed) != ed25519.PrivateKeySize || hybrid == nil || public == nil {
		return nil, errors.New("configure one cell, its origin, both log keys, and cell object storage")
	}
	issuer, err := ktwire.HTTPS(cfg.Issuer)
	if err != nil {
		return nil, errors.New("configure an HTTPS KyIdentity issuer")
	}
	if _, err := checkpoint.New(cfg.Origin, 0, epochlog.EmptyRoot); err != nil {
		return nil, err
	}
	logKey, err := checkpoint.NewVerifier(cfg.LogName, checkpoint.LogSignature, ed.Public().(ed25519.PublicKey))
	if err != nil || len(cfg.LogName) > 255 {
		return nil, errors.New("invalid log signer name")
	}
	client := ktwire.Client()
	if httpClient != nil {
		client.Transport = httpClient.Transport
	}
	s := &Service{cell: cfg.Cell, origin: cfg.Origin, apps: map[string]string{}, retire: map[string]*hybridsig.PublicKey{},
		directory: directory{issuer, client}, auditKeys: map[string]checkpoint.Verifier{}, public: public, logKey: logKey, ed: ed, hybrid: hybrid, http: client, now: time.Now}
	if len(cfg.AppClients) == 0 {
		return nil, errors.New("configure at least one suite app client")
	}
	for app, id := range cfg.AppClients {
		if (app != "kymessages" && app != "kynotes" && app != "kydrive") || id == "" || s.apps[id] != "" {
			return nil, errors.New("configure distinct suite client IDs for supported apps")
		}
		s.apps[id] = app
		if key := cfg.RetireKeys[app]; key != nil {
			pk, err := hybridsig.ParsePublicKey(key)
			if err != nil {
				return nil, err
			}
			s.retire[id] = pk
		}
	}
	root := kt.TrustRoot{Cell: s.cell, Origin: s.origin, Log: logKey.String(), HybridLogKey: hybrid.Public().Bytes(), Policy: cfg.Policy}
	if len(cfg.Witnesses) > 17 {
		return nil, errors.New("too many witnesses")
	}
	for _, w := range cfg.Witnesses {
		u, err := ktwire.HTTPS(w.URL)
		if err != nil {
			return nil, errors.New("configure HTTPS witness URLs")
		}
		key, err := checkpoint.ParseVerifier(w.Key)
		if err != nil {
			return nil, err
		}
		if _, exists := s.auditKeys[key.Name()]; exists {
			return nil, errors.New("duplicate witness name")
		}
		s.auditKeys[key.Name()] = key
		s.witnesses = append(s.witnesses, witness{u.JoinPath("add-checkpoint"), key})
		if !w.Staff {
			root.Witnesses = append(root.Witnesses, w.Key)
		} else if root.Staff != "" {
			return nil, errors.New("configure exactly one staff witness")
		} else {
			root.Staff = w.Key
		}
	}
	s.verifier, err = kt.NewVerifier(root)
	if err != nil {
		return nil, err
	}
	majority := false
	for _, group := range cfg.Policy.Groups {
		if len(group.Witnesses) == len(root.Witnesses) && group.Threshold > len(root.Witnesses)/2 {
			majority = true
		}
	}
	if !majority {
		return nil, errors.New("policy must require a strict majority of configured independent witnesses")
	}
	identity := cfg.Cell + "\n" + cfg.Origin + "\n" + logKey.String() + "\n" + fmt.Sprintf("%x", root.HybridLogKey)
	s.store, err = openStore(ctx, db, identity)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Service) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /v1/statements", s.submit)
	m.HandleFunc("GET /v1/lookup", s.lookup)
	m.HandleFunc("GET /v1/checkpoint", s.checkpoint)
	m.HandleFunc("GET /v1/changes/{epoch}", s.changes)
	m.HandleFunc("GET /v1/tile/{path...}", s.tile)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		m.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Service) authorize(w http.ResponseWriter, r *http.Request, org, kind string, retire bool) (string, bool) {
	id, secret, ok := r.BasicAuth()
	if !ok || secret == "" || s.apps[id] == "" || s.apps[id] != appFor(kind) {
		http.Error(w, "invalid suite client", http.StatusUnauthorized)
		return "", false
	}
	allowed, err := s.directory.allowed(r.Context(), id, secret, org, s.cell, retire)
	switch {
	case errors.Is(err, errCredentials):
		http.Error(w, "invalid suite client", http.StatusUnauthorized)
	case err != nil:
		http.Error(w, "suite directory unavailable", http.StatusServiceUnavailable)
	case !allowed:
		http.Error(w, "organization not served", http.StatusForbidden)
	default:
		return id, true
	}
	return "", false
}

func (s *Service) submit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Label     smt.Label       `json:"label"`
		Statement json.RawMessage `json:"statement"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxStatement+1024))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid submission", http.StatusBadRequest)
		return
	}
	st, err := decodeStatement(req.Statement)
	if err != nil {
		http.Error(w, errStatement.Error(), http.StatusBadRequest)
		return
	}
	label, err := labelFor(st.Cell, st.Org, st.Subject, st.Kind)
	if err != nil || label != req.Label {
		http.Error(w, "wrong label", http.StatusBadRequest)
		return
	}
	if st.Cell != s.cell {
		http.Error(w, "wrong cell", http.StatusForbidden)
		return
	}
	id, ok := s.authorize(w, r, st.Org, st.Kind, st.Action == "retire")
	if !ok {
		return
	}
	err = s.store.submit(r.Context(), label, st, req.Statement, s.retire[id])
	switch {
	case errors.Is(err, errChain):
		http.Error(w, errChain.Error(), http.StatusConflict)
	case errors.Is(err, errStatement):
		http.Error(w, errStatement.Error(), http.StatusBadRequest)
	case err != nil:
		http.Error(w, "could not queue statement", http.StatusServiceUnavailable)
	default:
		w.WriteHeader(http.StatusAccepted)
	}
}

func respondJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func (s *Service) lookup(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	org, subject, kind := q.Get("org"), q.Get("subject"), q.Get("kind")
	label, err := labelFor(s.cell, org, subject, kind)
	if err != nil || label.String() != q.Get("label") {
		http.Error(w, "wrong label", http.StatusBadRequest)
		return
	}
	var from, previous uint64
	if q.Has("from_version") {
		from, err = ktwire.Uint(q.Get("from_version"))
	}
	if err == nil && q.Has("previous_size") {
		previous, err = ktwire.Uint(q.Get("previous_size"))
	}
	if err != nil {
		http.Error(w, "invalid version or tree size", http.StatusBadRequest)
		return
	}
	if _, ok := s.authorize(w, r, org, kind, false); !ok {
		return
	}
	ctx := r.Context()
	tx, err := s.store.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		http.Error(w, "lookup unavailable", http.StatusServiceUnavailable)
		return
	}
	defer func() { _ = tx.Rollback() }()
	size, note, err := head(ctx, tx)
	if err != nil || size == 0 || !s.verified(note, kt.NewWrap) {
		http.Error(w, "no fresh witnessed epoch", http.StatusServiceUnavailable)
		return
	}
	if previous > size {
		http.Error(w, "checkpoint is older than requested size", http.StatusConflict)
		return
	}
	v, err := s.store.view(ctx, tx, size)
	if err != nil {
		http.Error(w, "lookup unavailable", http.StatusServiceUnavailable)
		return
	}
	proof, err := v.tree.InclusionProof(size-1, size)
	if err != nil {
		http.Error(w, "lookup unavailable", http.StatusServiceUnavailable)
		return
	}
	consistency, err := v.tree.ConsistencyProof(previous, size)
	if err != nil {
		http.Error(w, "lookup unavailable", http.StatusServiceUnavailable)
		return
	}
	result := struct {
		kt.ViewProof
		MapProof  smt.Proof `json:"map_proof"`
		Statement []byte    `json:"statement"`
		Leaf      *smt.Leaf `json:"leaf"`
		Chain     [][]byte  `json:"chain"`
		Next      uint64    `json:"next_version,omitempty"`
		Retired   bool      `json:"retired"`
	}{ViewProof: kt.ViewProof{Checkpoint: note, Consistency: ktHashes(consistency), Epoch: kt.EpochProof{Index: size - 1, Time: v.epochs[size-1].Time, Root: kt.Hash(v.m.Root()), Proof: ktHashes(proof)}},
		MapProof: v.m.Prove(label), Chain: [][]byte{}}
	if leaf, ok := v.m.Get(label); ok {
		result.Leaf = &leaf
		if from > leaf.Version {
			http.Error(w, "version is older than requested", http.StatusConflict)
			return
		}
		if err := tx.QueryRowContext(ctx, `SELECT body, retired FROM kt_statement WHERE label=$1 AND version=$2`, label[:], leaf.Version).Scan(&result.Statement, &result.Retired); err != nil {
			http.Error(w, "lookup unavailable", http.StatusServiceUnavailable)
			return
		}
		if !result.Retired {
			end := min(from+64, leaf.Version)
			if end < leaf.Version {
				result.Next = end
			}
			rows, err := tx.QueryContext(ctx, `SELECT body FROM kt_statement WHERE label=$1 AND version > $2 AND version <= $3 ORDER BY version`, label[:], from, end)
			if err != nil {
				http.Error(w, "lookup unavailable", http.StatusServiceUnavailable)
				return
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var raw []byte
				if err := rows.Scan(&raw); err != nil || len(raw) == 0 {
					http.Error(w, "lookup unavailable", http.StatusServiceUnavailable)
					return
				}
				result.Chain = append(result.Chain, raw)
			}
			if rows.Err() != nil {
				http.Error(w, "lookup unavailable", http.StatusServiceUnavailable)
				return
			}
		}
	} else if from != 0 {
		http.Error(w, "label not at requested version", http.StatusConflict)
		return
	}
	respondJSON(w, result)
}

func ktHashes(h []smt.Hash) []kt.Hash {
	r := make([]kt.Hash, len(h))
	for i, x := range h {
		r[i] = kt.Hash(x)
	}
	return r
}

func (s *Service) verified(note string, use kt.Use) bool {
	_, err := s.verifier.VerifyCosigned(note, use, s.now())
	return err == nil
}

func (s *Service) checkpoint(w http.ResponseWriter, r *http.Request) {
	_, note, err := head(r.Context(), s.store.db)
	if err != nil || !s.verified(note, kt.NewWrap) {
		http.Error(w, "no fresh witnessed checkpoint", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, note)
}

func (s *Service) changes(w http.ResponseWriter, r *http.Request) {
	index, err := ktwire.Uint(r.PathValue("epoch"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !ktwire.VerifyChanges(r, s.origin, index, s.auditKeys, s.now()) {
		http.Error(w, "invalid witness credentials", http.StatusUnauthorized)
		return
	}
	var change []byte
	err = s.store.db.QueryRowContext(r.Context(), `SELECT changes FROM kt_epoch WHERE idx=$1`, index).Scan(&change)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "changes unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(change)
}
