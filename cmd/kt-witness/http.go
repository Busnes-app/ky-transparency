//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Busnes-app/ky-transparency/checkpoint"
	"github.com/Busnes-app/ky-transparency/epochlog"
	"github.com/Busnes-app/ky-transparency/internal/ktwire"
)

func serve(addr, path string, cfg config, logKey checkpoint.Verifier) error {
	u, err := ktwire.HTTPS(cfg.LogURL)
	if err != nil {
		return errors.New("serve requires a configured HTTPS log_url ending in /v1")
	}
	s, err := lockStore(path)
	if err != nil {
		return err
	}
	_, _, err = s.load(cfg)
	s.close()
	if err != nil {
		return err
	}
	h := &http.Server{Addr: addr, Handler: witnessHandler(path, cfg, logKey, u, ktwire.Client(), time.Now),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	return h.ListenAndServe()
}

func witnessHandler(path string, cfg config, logKey checkpoint.Verifier, logURL *url.URL, client *http.Client, clock func() time.Time) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /add-checkpoint", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, ktwire.MaxAdd))
		if err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		old, proof, note, err := ktwire.ParseAddRequest(string(raw))
		c, parseErr := checkpoint.Parse([]byte(note))
		if err != nil || parseErr != nil || old > c.Size() {
			http.Error(w, "invalid add-checkpoint request", http.StatusBadRequest)
			return
		}
		if c.Origin() != cfg.Origin {
			http.NotFound(w, r)
			return
		}
		if c.VerifyLog(logKey) != nil {
			http.Error(w, "invalid log signature", http.StatusForbidden)
			return
		}
		s, err := lockStore(path)
		if err != nil {
			http.Error(w, "witness state unavailable", http.StatusServiceUnavailable)
			return
		}
		defer s.close()
		key, st, err := s.load(cfg)
		if err != nil {
			http.Error(w, "witness state unavailable", http.StatusServiceUnavailable)
			return
		}
		current := uint64(len(st.Epochs))
		if old != current {
			w.Header().Set("Content-Type", "text/x.tlog.size")
			w.WriteHeader(http.StatusConflict)
			_, _ = fmt.Fprintf(w, "%d\n", current)
			return
		}
		root := [32]byte(epochlog.EmptyRoot)
		if st.Head != "" {
			p, err := parseHead(st.Head, cfg.Origin, logKey)
			if err != nil || p.Size() != current {
				http.Error(w, "witness state unavailable", http.StatusServiceUnavailable)
				return
			}
			root = p.Root()
		}
		if epochlog.VerifyConsistency(old, c.Size(), root, c.Root(), proof) != nil {
			http.Error(w, "inconsistent checkpoint", http.StatusUnprocessableEntity)
			return
		}
		if c.Size()-old > ktwire.Catchup {
			http.Error(w, "audit catch-up requires a smaller checkpoint", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		req := request{Checkpoint: note}
		for i := old; i < c.Size(); i++ {
			e, err := getEpoch(ctx, client, logURL, cfg, key, i)
			if err != nil {
				http.Error(w, "epoch audit data unavailable or invalid", http.StatusUnprocessableEntity)
				return
			}
			req.Epochs = append(req.Epochs, e)
		}
		var out bytes.Buffer
		if err := accept(s, cfg, logKey, key, st, req, &out, clock); err != nil {
			http.Error(w, "checkpoint did not pass durable audit", http.StatusUnprocessableEntity)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = out.WriteTo(w)
	})
	return m
}

func getEpoch(ctx context.Context, client *http.Client, logURL *url.URL, cfg config, key ed25519.PrivateKey, index uint64) (epoch, error) {
	u := logURL.JoinPath("changes", strconv.FormatUint(index, 10))
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return epoch{}, err
	}
	ktwire.SignChanges(r, cfg.Origin, index, cfg.WitnessName, key, time.Now())
	resp, err := client.Do(r)
	if err != nil {
		return epoch{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	var data ktwire.Epoch
	if resp.StatusCode != http.StatusOK || readJSON(resp.Body, 8<<20, &data) != nil || data.Index != index || data.Time < 0 || (index != 0 && len(data.Changes) == 0) || len(data.Changes) > ktwire.Batch {
		return epoch{}, errors.New("invalid change set response")
	}
	e := epoch{Index: &data.Index, Time: &data.Time, proofOld: &data.OldRoot, proofRoot: &data.Root}
	for _, c := range data.Changes {
		before, err := c.Old.Verify(data.OldRoot, c.Leaf.Label)
		if err != nil || (before == nil && c.Leaf.Version != 1) || (before != nil && (c.Leaf.Version == 0 || before.Version+1 != c.Leaf.Version)) {
			return epoch{}, errors.New("invalid previous leaf proof")
		}
		after, err := c.New.Verify(data.Root, c.Leaf.Label)
		if err != nil || after == nil || *after != c.Leaf {
			return epoch{}, errors.New("invalid changed leaf proof")
		}
		e.Changes = append(e.Changes, c.Leaf)
	}
	return e, nil
}
