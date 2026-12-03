package logsvc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/kt"
	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/ky-transparency/checkpoint"
	"github.com/Busnes-app/ky-transparency/epochlog"
	"github.com/Busnes-app/ky-transparency/internal/ktwire"
	"github.com/Busnes-app/ky-transparency/smt"
)

func (s *Service) sign(size uint64, root smt.Hash) (string, error) {
	c, err := checkpoint.New(s.origin, size, root)
	if err != nil {
		return "", err
	}
	ed, err := c.SignLog(s.logKey.Name(), s.ed)
	if err != nil {
		return "", err
	}
	hybrid, err := s.hybrid.Sign(kt.HybridCheckpointDomain, []byte(c.Text()))
	if err != nil {
		return "", err
	}
	id := kt.HybridCheckpointKeyID(s.logKey.Name(), s.hybrid.Public().Bytes())
	return c.Text() + "\n" + ed + ktwire.SignatureLine(s.logKey.Name(), id, hybrid), nil
}

func (s *Service) ask(ctx context.Context, w witness, t *epochlog.Tree, note string) string {
	size := t.Size()
	old, submittedSize := size, size
	for range 2 {
		proof, err := t.ConsistencyProof(old, submittedSize)
		if err != nil || len(proof) > 63 {
			return ""
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url.String(), strings.NewReader(ktwire.AddRequest(old, proof, note)))
		if err != nil {
			return ""
		}
		r.Header.Set("Content-Type", "text/plain; charset=utf-8")
		resp, err := s.http.Do(r)
		if err != nil {
			return ""
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, checkpoint.MaxNoteSize+1))
		_ = resp.Body.Close()
		if err != nil || len(raw) > checkpoint.MaxNoteSize {
			return ""
		}
		switch resp.StatusCode {
		case http.StatusConflict:
			if resp.Header.Get("Content-Type") != "text/x.tlog.size" || !bytes.HasSuffix(raw, []byte("\n")) {
				return ""
			}
			old, err = ktwire.Uint(string(raw[:len(raw)-1]))
			if err != nil || old > size {
				return ""
			}
			if size-old > ktwire.Catchup {
				submittedSize = old + ktwire.Catchup
				root, err := t.Root(submittedSize)
				if err != nil {
					return ""
				}
				note, err = s.sign(submittedSize, root)
				if err != nil {
					return ""
				}
			}
		case http.StatusOK:
			if submittedSize != size {
				return ""
			}
			c, err := checkpoint.Parse(append([]byte(note), raw...))
			if err != nil {
				return ""
			}
			ts, err := c.VerifyCosignature(w.key)
			now := uint64(s.now().Unix())
			if err != nil || ts > now || now-ts > 600 {
				return ""
			}
			sig, _ := c.Signature(w.key.Name(), w.key.ID())
			return ktwire.SignatureLine(w.key.Name(), w.key.ID(), sig)
		default:
			return ""
		}
	}
	return ""
}

// Tick seals genesis, then at most one nonempty epoch per minute. Idle ticks
// refresh cosignatures. The static copy can lag a committed database head.
func (s *Service) Tick(ctx context.Context, at time.Time) error {
	size, err := s.store.seal(ctx, s.cell, at)
	if err != nil {
		return fmt.Errorf("seal epoch: %w", err)
	}
	if size == 0 {
		return nil
	}
	published, _, err := head(ctx, s.store.db)
	if err != nil {
		return err
	}
	if published > size {
		return nil
	}
	// Bound static publication work after an extended witness outage.
	size = published + min(size-published, 8)
	v, err := s.store.view(ctx, s.store.db, size)
	if err != nil {
		return err
	}
	if _, _, err := s.static(ctx, v); err != nil {
		return err
	}
	root, err := v.tree.Root(size)
	if err != nil {
		return err
	}
	note, err := s.sign(size, root)
	if err != nil {
		return err
	}
	lines := make([]chan string, len(s.witnesses))
	for i, w := range s.witnesses {
		lines[i] = make(chan string, 1)
		go func() { lines[i] <- s.ask(ctx, w, &v.tree, note) }()
	}
	var combined strings.Builder
	combined.WriteString(note)
	for _, line := range lines {
		combined.WriteString(<-line)
	}
	if !s.verified(combined.String(), kt.FirstSight) {
		return errors.New("fresh witness quorum unavailable")
	}
	return s.publish(ctx, v, combined.String())
}

func (s *Service) publish(ctx context.Context, v *snapshot, note string) error {
	tx, err := s.store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := lock(ctx, tx); err != nil {
		return err
	}
	old, _, err := head(ctx, tx)
	if err != nil {
		return err
	}
	size := v.tree.Size()
	if old > size {
		return nil
	}
	key := s.prefix() + "checkpoint"
	object, missing, err := s.static(ctx, v)
	if err != nil {
		return err
	}
	for n := old + 1; n <= size; n++ {
		if err := s.writeTiles(ctx, v, n); err != nil {
			return err
		}
	}
	if !s.verified(note, kt.FirstSight) {
		return errors.New("witness quorum expired before publication")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE kt_log SET published_size=$1, published_note=$2`, size, note); err != nil {
		return err
	}
	// Delete bodies only when the retirement is visible. Labels, leaf hashes,
	// versions, and opaque audit data remain committed to the log.
	if _, err := tx.ExecContext(ctx, `UPDATE kt_statement AS s SET body=NULL, signer=NULL WHERE s.body IS NOT NULL AND EXISTS
	 (SELECT 1 FROM kt_statement r WHERE r.label=s.label AND r.retired AND r.epoch >= $1 AND r.epoch < $2)`, old, size); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// The API must stop serving retired bodies before the static URL can
	// advertise their retirement. Retrying an interrupted copy is safe.
	if missing {
		_, err = s.public.PutIfAbsent(ctx, key, strings.NewReader(note), int64(len(note)))
	} else {
		_, err = s.public.PutIfMatch(ctx, key, object.ETag, strings.NewReader(note), int64(len(note)))
	}
	return err
}

// A restored or divergent journal must not sign over a different history.
func (s *Service) static(ctx context.Context, v *snapshot) (s3.Object, bool, error) {
	r, object, err := s.public.Get(ctx, s.prefix()+"checkpoint", "")
	if errors.Is(err, s3.ErrNotFound) {
		return object, true, nil
	}
	if err != nil {
		return object, false, err
	}
	defer func() { _ = r.Close() }()
	raw, readErr := io.ReadAll(io.LimitReader(r, checkpoint.MaxNoteSize+1))
	c, parseErr := checkpoint.Parse(raw)
	if readErr != nil || parseErr != nil || c.Origin() != s.origin || c.VerifyLog(s.logKey) != nil {
		return object, false, errors.New("invalid static checkpoint")
	}
	root, rootErr := v.tree.Root(c.Size())
	if rootErr != nil || root != c.Root() {
		return object, false, errors.New("static checkpoint is not in the local epoch journal")
	}
	return object, false, nil
}

func (s *Service) prefix() string { return "kt/cells/" + s.cell + "/" }

func tileIndex(n uint64) string {
	path := fmt.Sprintf("%03d", n%1000)
	for n /= 1000; n > 0; n /= 1000 {
		path = fmt.Sprintf("x%03d/%s", n%1000, path)
	}
	return path
}

func tilePath(level string, count uint64) string {
	which, width := count/256, count%256
	if width == 0 {
		return "tile/" + level + "/" + tileIndex(which-1)
	}
	return "tile/" + level + "/" + tileIndex(which) + ".p/" + strconv.FormatUint(width, 10)
}

func tileNodes(epochs []epoch, level int) []byte {
	if level == 0 {
		var data []byte
		for _, e := range epochs {
			h := epochlog.LeafHash(e.Entry[:])
			data = append(data, h[:]...)
		}
		return data
	}
	child := tileNodes(epochs, level-1)
	var data []byte
	for len(child) >= 256*32 {
		nodes := child[:256*32]
		for count := 256; count > 1; count /= 2 {
			for i := 0; i < count/2; i++ {
				h := epochlog.NodeHash(smt.Hash(nodes[i*64:]), smt.Hash(nodes[i*64+32:]))
				copy(nodes[i*32:], h[:])
			}
		}
		data = append(data, nodes[:32]...)
		child = child[256*32:]
	}
	return data
}

func (s *Service) writeTiles(ctx context.Context, v *snapshot, size uint64) error {
	width := (size-1)%256 + 1
	entries := make([]byte, 0, width*34)
	for _, e := range v.epochs[size-width : size] {
		entries = binary.BigEndian.AppendUint16(entries, 32)
		entries = append(entries, e.Entry[:]...)
	}
	if err := s.putTile(ctx, tilePath("entries", size), entries); err != nil {
		return err
	}
	for level, count, step := 0, size, uint64(1); count > 0 && size%step == 0; level, count, step = level+1, count/256, step*256 {
		width := (count-1)%256 + 1
		data := tileNodes(v.epochs[size-width*step:size], level)
		if err := s.putTile(ctx, tilePath(strconv.Itoa(level), count), data); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) putTile(ctx context.Context, path string, data []byte) error {
	_, err := s.public.PutIfAbsent(ctx, s.prefix()+path, bytes.NewReader(data), int64(len(data)))
	if err == nil {
		return nil
	}
	if !errors.Is(err, s3.ErrAlreadyExists) {
		return err
	}
	r, _, err := s.public.Get(ctx, s.prefix()+path, "")
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	raw, err := io.ReadAll(io.LimitReader(r, int64(len(data))+1))
	if err != nil || !bytes.Equal(raw, data) {
		return errors.New("static tile conflicts with local epoch journal")
	}
	return nil
}

func (s *Service) tile(w http.ResponseWriter, r *http.Request) {
	// Only names written by writeTiles are public. In particular, escaped
	// separators, alternate widths, and arbitrary object keys are refused.
	parts := strings.Split(r.PathValue("path"), "/")
	if len(parts) < 2 || len(parts) > 10 {
		http.NotFound(w, r)
		return
	}
	level := parts[0]
	if level != "entries" {
		l, err := ktwire.Uint(level)
		if err != nil || l > 7 {
			http.NotFound(w, r)
			return
		}
	}
	parts = parts[1:]
	if len(parts) >= 2 && strings.HasSuffix(parts[len(parts)-2], ".p") {
		width, err := ktwire.Uint(parts[len(parts)-1])
		if err != nil || width == 0 || width > 255 {
			http.NotFound(w, r)
			return
		}
		parts[len(parts)-2] = strings.TrimSuffix(parts[len(parts)-2], ".p")
		parts = parts[:len(parts)-1]
	}
	for i, p := range parts {
		if i < len(parts)-1 {
			if !strings.HasPrefix(p, "x") {
				http.NotFound(w, r)
				return
			}
			p = p[1:]
		}
		if len(p) != 3 || strings.Trim(p, "0123456789") != "" || i == 0 && len(parts) > 1 && p == "000" {
			http.NotFound(w, r)
			return
		}
	}
	obj, _, err := s.public.Get(r.Context(), s.prefix()+"tile/"+r.PathValue("path"), "")
	if errors.Is(err, s3.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "tile unavailable", http.StatusServiceUnavailable)
		return
	}
	defer func() { _ = obj.Close() }()
	data, err := io.ReadAll(io.LimitReader(obj, 256*34+1))
	if err != nil || len(data) > 256*34 {
		http.Error(w, "tile unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(data)
}

const Interval = time.Minute
