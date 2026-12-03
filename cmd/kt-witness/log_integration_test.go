//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/ky-primitives/kt"
	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/ky-transparency/checkpoint"
	"github.com/Busnes-app/ky-transparency/epochlog"
	"github.com/Busnes-app/ky-transparency/internal/ktwire"
	"github.com/Busnes-app/ky-transparency/internal/logsvc"
	"github.com/Busnes-app/ky-transparency/policy"
	"github.com/Busnes-app/ky-transparency/smt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	cell    = "us-east-2"
	origin  = "log.example.org/us-east-2"
	org     = "361a9bdd-8a8f-4f9e-ac04-5f137e3bc762"
	foreign = "4947ae30-8945-40d0-818b-a59b2a9c5125"
	subject = "test-user"
)

func integrationDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("KY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set KY_TEST_POSTGRES_DSN for the PostgreSQL integration test")
	}
	conf, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test PostgreSQL DSN")
	}
	root := stdlib.OpenDB(*conf)
	t.Cleanup(func() { _ = root.Close() })
	schema := fmt.Sprintf("kt_test_%x", rand.Text()[:10])
	if _, err := root.ExecContext(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := root.Exec("DROP SCHEMA " + schema + " CASCADE")
		if err != nil {
			t.Error(err)
		}
	})
	conf.RuntimeParams["search_path"] = schema
	conf.DefaultQueryExecMode = pgx.QueryExecModeExec
	db := stdlib.OpenDB(*conf)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func memoryObjects(failCheckpoint *atomic.Bool) http.Handler {
	var mu sync.Mutex
	objects := map[string][]byte{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !strings.HasPrefix(r.URL.Path, "/kt-test/kt/cells/"+cell+"/") {
			http.NotFound(w, r)
			return
		}
		data, found := objects[r.URL.Path]
		etag := fmt.Sprintf("\"%x\"", sha256.Sum256(data))
		if r.Method == http.MethodPut {
			if strings.HasSuffix(r.URL.Path, "/checkpoint") && failCheckpoint.Load() {
				w.WriteHeader(500)
				return
			}
			if found && r.Header.Get("If-None-Match") == "*" || r.Header.Get("If-Match") != "" && (!found || r.Header.Get("If-Match") != etag) {
				w.WriteHeader(412)
				return
			}
			if r.Header.Get("If-None-Match") == "" && r.Header.Get("If-Match") == "" {
				w.WriteHeader(400)
				return
			}
			b, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			objects[r.URL.Path] = b
			w.Header().Set("ETag", fmt.Sprintf("\"%x\"", sha256.Sum256(b)))
			return
		}
		if !found {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Length", fmt.Sprint(len(data)))
		_, _ = w.Write(data)
	})
}

func TestCellLogPostgres(t *testing.T) {
	db := integrationDB(t)
	now := time.Now().Truncate(time.Second)
	at := now.Add(-5 * time.Minute)
	var failCheckpoint atomic.Bool
	obj := httptest.NewTLSServer(memoryObjects(&failCheckpoint))
	defer obj.Close()
	client := ktwire.Client()
	client.Transport = obj.Client().Transport
	static, err := s3.New(s3.Config{Endpoint: obj.URL, Bucket: "kt-test", Region: cell, AccessKey: "fixture", SecretKey: "fixture", HTTP: client})
	if err != nil {
		t.Fatal(err)
	}
	identity := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok || id != "kymessage" || secret != "fixture" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path != "/api/suite/orgs" {
			http.NotFound(w, r)
			return
		}
		if !r.URL.Query().Has("cursor") {
			_, _ = fmt.Fprintf(w, `{"orgs":[{"id":%q,"status":"active","enabled":true,"home_region":"eu-west-2"}],"next":"1.%s","restore_generation":"restored"}`, foreign, foreign)
			return
		}
		if r.URL.Query().Get("restore_generation") != "restored" {
			w.WriteHeader(409)
			return
		}
		_, _ = fmt.Fprintf(w, `{"orgs":[{"id":%q,"status":"active","enabled":true,"home_region":%q}],"restore_generation":"restored"}`, org, cell)
	}))
	defer identity.Close()
	pub, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	logKey, err := checkpoint.NewVerifier("log.example.org", checkpoint.LogSignature, pub)
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := hybridsig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	p := policy.Policy{Name: "test", Groups: []policy.Group{{Witnesses: []string{"independent.example.org"}, Threshold: 1}}, Released: now.Add(-time.Hour), NotAfter: now.AddDate(0, 1, 0)}
	logHTTP := httptest.NewUnstartedServer(nil)
	logURL, err := url.Parse("https://" + logHTTP.Listener.Addr().String() + "/v1")
	if err != nil {
		t.Fatal(err)
	}
	var independentTime atomic.Int64
	independentTime.Store(now.Add(-time.Hour).Unix())
	clock := func() time.Time { return time.Unix(independentTime.Load(), 0) }
	var witnesses []logsvc.Witness
	var witnessURLs []string
	for i, name := range []string{"staff.example.org", "independent.example.org"} {
		cfg := config{Cell: cell, Origin: origin, LogVKey: logKey.String(), WitnessName: name, PolicyHistory: []policy.Policy{p}}
		path := filepath.Join(t.TempDir(), "state")
		pin, err := initialize(path, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cfg.validate(now); err != nil {
			t.Fatal(err)
		}
		wclock := time.Now
		if i != 0 {
			wclock = clock
		}
		w := httptest.NewTLSServer(witnessHandler(path, cfg, logKey, logURL, client, wclock))
		defer w.Close()
		witnesses = append(witnesses, logsvc.Witness{URL: w.URL, Key: pin, Staff: i == 0})
		witnessURLs = append(witnessURLs, w.URL)
	}
	cfg := logsvc.Config{Cell: cell, Origin: origin, LogName: logKey.Name(), Issuer: identity.URL, AppClients: map[string]string{"kymessages": "kymessage"}, Witnesses: witnesses, Policy: kt.Policy{Name: p.Name, Groups: []kt.WitnessGroup{{Witnesses: p.Groups[0].Witnesses, Threshold: p.Groups[0].Threshold}}, Released: p.Released, NotAfter: p.NotAfter}}
	service, err := logsvc.Open(t.Context(), cfg, db, static, ed, hybrid, client)
	if err != nil {
		t.Fatal(err)
	}
	logHTTP.Config.Handler = service.Handler()
	logHTTP.StartTLS()
	defer logHTTP.Close()
	ktv, err := kt.NewVerifier(kt.TrustRoot{Cell: cell, Origin: origin, Log: logKey.String(), HybridLogKey: hybrid.Public().Bytes(), Staff: witnesses[0].Key, Witnesses: []string{witnesses[1].Key}, Policy: kt.Policy{Name: p.Name, Groups: []kt.WitnessGroup{{Witnesses: p.Groups[0].Witnesses, Threshold: p.Groups[0].Threshold}}, Released: p.Released, NotAfter: p.NotAfter}})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, target, body, auth string, status int) []byte {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			r.SetBasicAuth("kymessage", auth)
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status {
			t.Fatalf("%s %s: got %d %q, want %d: %v", method, target, resp.StatusCode, b, status, err)
		}
		return b
	}
	key, err := hybridsig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	label, _ := kt.Label(cell, org, subject, kt.MessagesMaster)
	st := kt.Statement{StatementBody: kt.StatementBody{Cell: cell, Org: org, Subject: subject, Kind: kt.MessagesMaster, Version: 1, Action: "publish", Value: key.Public().Bytes(), Created: now.Unix()}}
	packageStatement := func(s kt.Statement, supplied kt.Hash, signing *hybridsig.PrivateKey) (string, kt.Hash) {
		t.Helper()
		b, err := s.SigningBytes()
		if err != nil {
			t.Fatal(err)
		}
		s.Signature, err = signing.Sign(kt.StatementDomain, b)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf(`{"label":%q,"statement":%s}`, supplied.String(), raw), sha256.Sum256(raw)
	}
	statement, digest := packageStatement(st, label, key)
	post := logHTTP.URL + "/v1/statements"
	check := logHTTP.URL + "/v1/checkpoint"
	q := url.Values{"label": {label.String()}, "org": {org}, "subject": {subject}, "kind": {kt.MessagesMaster}}
	lookup := func() string { return logHTTP.URL + "/v1/lookup?" + q.Encode() }
	call("GET", lookup(), "", "fixture", 503)
	independentTime.Store(now.Add(time.Hour).Unix())
	if err := service.Tick(t.Context(), at); err == nil {
		t.Fatal("future independent cosignature counted")
	}
	independentTime.Store(now.Add(-time.Hour).Unix())
	if err := service.Tick(t.Context(), at); err == nil {
		t.Fatal("stale independent cosignature counted")
	}
	call("GET", check, "", "", 503)
	call("GET", obj.URL+"/kt-test/kt/cells/"+cell+"/checkpoint", "", "", 404)
	independentTime.Store(now.Add(-5 * time.Second).Unix())
	if err := service.Tick(t.Context(), at); err != nil {
		t.Fatal(err)
	}
	var empty struct {
		kt.ViewProof
		kt.Entry
	}
	if err := json.Unmarshal(call("GET", lookup(), "", "fixture", 200), &empty); err != nil {
		t.Fatal(err)
	}
	genesis, err := ktv.VerifyView(empty.ViewProof, nil, kt.FirstSight, time.Now())
	if err != nil || genesis.Head().Size != 1 {
		t.Fatalf("no witnessed empty genesis: %v", err)
	}
	if found, err := genesis.VerifyStatement(org, subject, kt.MessagesMaster, empty.Entry); err != nil || found != nil {
		t.Fatalf("cannot prove absence before enrollment: %v", err)
	}
	call("POST", post, statement, "", 401)
	call("POST", post, statement, "bad-secret", 401)
	wrong := st
	wrong.Org = foreign
	wrongLabel, _ := kt.Label(cell, foreign, subject, kt.MessagesMaster)
	b, _ := packageStatement(wrong, wrongLabel, key)
	call("POST", post, b, "fixture", 403)
	b, _ = packageStatement(st, wrongLabel, key)
	call("POST", post, b, "fixture", 400)
	b, _ = packageStatement(st, label, hybrid)
	call("POST", post, b, "fixture", 400)
	call("POST", post, statement, "fixture", 202)
	call("POST", post, statement, "fixture", 409)
	bad := st
	bad.Version = 3
	bad.Action = "reset"
	bad.Previous = &digest
	b, _ = packageStatement(bad, label, key)
	call("POST", post, b, "fixture", 409)
	bad.Version = 2
	bad.Previous = new(kt.Hash)
	b, _ = packageStatement(bad, label, key)
	call("POST", post, b, "fixture", 409)
	call("GET", logHTTP.URL+"/v1/changes/0", "", "fixture", 401)
	if err := service.Tick(t.Context(), at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var first struct {
		kt.Entry
		kt.ViewProof
	}
	if err := json.Unmarshal(call("GET", lookup(), "", "fixture", 200), &first); err != nil {
		t.Fatal(err)
	}
	view, err := ktv.VerifyView(first.ViewProof, nil, kt.FirstSight, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verified, err := view.VerifyStatement(org, subject, kt.MessagesMaster, first.Entry)
	if err != nil || verified == nil || verified.Version != 1 {
		t.Fatalf("wrong verified statement: %v", err)
	}
	head := view.Head()
	staticURL := obj.URL + "/kt-test/kt/cells/" + cell + "/checkpoint"
	if got := string(call("GET", staticURL, "", "", 200)); got != first.Checkpoint {
		t.Fatal("static copy differs")
	}
	bundle := call("GET", logHTTP.URL+"/v1/tile/entries/000.p/2", "", "", 200)
	tile := call("GET", logHTTP.URL+"/v1/tile/0/000.p/2", "", "", 200)
	if len(bundle) != 68 || len(tile) != 64 || binary.BigEndian.Uint16(bundle) != 32 || binary.BigEndian.Uint16(bundle[34:]) != 32 || smt.Hash(tile) != epochlog.LeafHash(bundle[2:34]) || smt.Hash(tile[32:]) != epochlog.LeafHash(bundle[36:]) || epochlog.NodeHash(smt.Hash(tile), smt.Hash(tile[32:])) != smt.Hash(head.Root) {
		t.Fatal("tile differs from checkpoint")
	}
	for _, w := range witnessURLs {
		fork, err := checkpoint.New(origin, 2, smt.Hash{99})
		if err != nil {
			t.Fatal(err)
		}
		line, err := fork.SignLog(logKey.Name(), ed)
		if err != nil {
			t.Fatal(err)
		}
		call("POST", w+"/add-checkpoint", ktwire.AddRequest(2, nil, fork.Text()+"\n"+line), "", 422)
	}
	independentTime.Store(time.Now().Unix())
	if err := service.Tick(t.Context(), at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	refreshed := string(call("GET", check, "", "", 200))
	newHead, err := ktv.VerifyCosigned(refreshed, kt.FirstSight, time.Now())
	if err != nil || newHead != head {
		t.Fatalf("idle refresh changed head: %v", err)
	}
	vkey, err := checkpoint.ParseVerifier(witnesses[1].Key)
	if err != nil {
		t.Fatal(err)
	}
	prior, _ := checkpoint.Parse([]byte(first.Checkpoint))
	next, _ := checkpoint.Parse([]byte(refreshed))
	before, _ := prior.VerifyCosignature(vkey)
	after, _ := next.VerifyCosignature(vkey)
	if after <= before {
		t.Fatal("idle refresh did not refresh independent timestamp")
	}
	if _, err := ktv.VerifyCosigned(refreshed, kt.FirstSight, now.Add(11*time.Minute)); err == nil {
		t.Fatal("11-minute cosignatures counted")
	}
	if _, err := ktv.VerifyCosigned(refreshed, kt.NewWrap, now.Add(25*time.Hour)); err == nil {
		t.Fatal("25-hour cosignatures counted")
	}
	st.Version = 2
	st.Action = "rotate"
	st.Previous = &digest
	nextKey, err := hybridsig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	st.Value = nextKey.Public().Bytes()
	payload, err := st.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	st.PreviousSignature, err = nextKey.Sign(kt.StatementDomain, payload)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = packageStatement(st, label, nextKey)
	call("POST", post, b, "fixture", 400)
	st.PreviousSignature, err = key.Sign(kt.StatementDomain, payload)
	if err != nil {
		t.Fatal(err)
	}
	b, d2 := packageStatement(st, label, nextKey)
	call("POST", post, b, "fixture", 202)
	st.Version = 3
	st.Action = "retire"
	st.Previous = &d2
	st.Value = nil
	st.PreviousSignature = nil
	b, _ = packageStatement(st, label, nextKey)
	call("POST", post, b, "fixture", 202)
	if err := service.Tick(t.Context(), at.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	q.Set("previous_size", "2")
	q.Set("from_version", "1")
	var second struct {
		kt.ViewProof
		kt.Entry
		Chain [][]byte
	}
	if err := json.Unmarshal(call("GET", lookup(), "", "fixture", 200), &second); err != nil {
		t.Fatal(err)
	}
	view, err = ktv.VerifyView(second.ViewProof, &head, kt.FirstSight, time.Now())
	if err != nil || view.Head().Size != 3 || len(second.Chain) != 1 || !bytes.Equal(second.Statement, second.Chain[0]) {
		t.Fatalf("bad extension proof: %v", err)
	}
	latest, err := view.VerifyStatement(org, subject, kt.MessagesMaster, second.Entry)
	if err != nil || latest == nil || latest.Version != 2 || *latest.Previous != digest {
		t.Fatalf("invalid version 2: %v", err)
	}
	q.Set("previous_size", "4")
	call("GET", lookup(), "", "fixture", 409)
	q.Set("previous_size", "3")
	failCheckpoint.Store(true)
	if err := service.Tick(t.Context(), at.Add(3*time.Minute)); err == nil {
		t.Fatal("static PUT unexpectedly succeeded")
	}
	failCheckpoint.Store(false)
	if c, err := checkpoint.Parse(call("GET", staticURL, "", "", 200)); err != nil || c.Size() != 3 {
		t.Fatalf("static head advanced despite failed PUT: %v", err)
	}
	var retired struct {
		Statement []byte
		Retired   bool
		Leaf      smt.Leaf
	}
	if err := json.Unmarshal(call("GET", lookup(), "", "fixture", 200), &retired); err != nil || !retired.Retired || retired.Leaf.Version != 3 || len(retired.Statement) != 0 {
		t.Fatalf("retire did not fail closed: %v", err)
	}
	var retained int
	if err := db.QueryRow(`SELECT count(*) FROM kt_statement WHERE body IS NOT NULL OR signer IS NOT NULL`).Scan(&retained); err != nil || retained != 0 {
		t.Fatalf("retired bodies still in live PostgreSQL: %d %v", retained, err)
	}
	restarted, err := logsvc.Open(t.Context(), cfg, db, static, ed, hybrid, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Tick(t.Context(), at.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if c, err := checkpoint.Parse(call("GET", staticURL, "", "", 200)); err != nil || c.Size() != 4 {
		t.Fatalf("interrupted static copy did not recover: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO kt_statement (label,version,hash,retired)
		VALUES (decode(repeat('ff',32),'hex'),1,decode(repeat('00',32),'hex'),false)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO kt_statement (label,version,hash,retired)
		SELECT decode(lpad(to_hex(i),64,'0'),'hex'),1,decode(repeat('00',32),'hex'),false
		FROM generate_series(1,256) AS i`); err != nil {
		t.Fatal(err)
	}
	if err := service.Tick(t.Context(), at.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	var epochIndex sql.NullInt64
	if err := db.QueryRow(`SELECT epoch FROM kt_statement WHERE label=decode(repeat('ff',32),'hex')`).Scan(&epochIndex); err != nil || !epochIndex.Valid || epochIndex.Int64 != 4 {
		t.Fatalf("the oldest queued label starved at the batch boundary: %v %v", epochIndex, err)
	}
	if _, err := logsvc.Open(context.Background(), cfg, db, static, ed, key, client); err == nil {
		t.Fatal("same database opened with different hybrid key")
	}
}
