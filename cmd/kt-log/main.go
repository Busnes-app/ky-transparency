// kt-log serves the key-transparency log for one cell.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/ky-transparency/internal/logsvc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type config struct {
	logsvc.Config
	Database      string `json:"database"`
	LogKeyFile    string `json:"log_key_file"`
	ObjectStorage struct {
		Endpoint  string `json:"endpoint"`
		Bucket    string `json:"bucket"`
		Region    string `json:"region"`
		AccessKey string `json:"access_key"`
		SecretKey string `json:"secret_key"`
	} `json:"object_storage"`
}

func load(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o007 != 0 {
		return nil, errors.New("secret file must be regular and not accessible to other users")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("cannot read secret file within configured bound")
	}
	return b, nil
}

func run(ctx context.Context, path, addr string) error {
	raw, err := load(path, 64<<10)
	if err != nil {
		return errors.New("could not read private KT config")
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return errors.New("invalid KT config")
	}
	keys, err := load(cfg.LogKeyFile, 96)
	if err != nil || len(keys) != 96 {
		return errors.New("log key file must contain the three 32-byte seeds")
	}
	ed := ed25519.NewKeyFromSeed(keys[:32])
	hybrid, err := hybridsig.FromSeeds(keys[32:64], keys[64:96])
	clear(keys)
	if err != nil {
		return errors.New("invalid hybrid log key")
	}
	if cfg.Database == "" {
		return errors.New("configure the cell PostgreSQL database")
	}
	pg, err := pgx.ParseConfig(cfg.Database)
	if err != nil || pg.Database == "" || pg.User == "" {
		return errors.New("invalid cell PostgreSQL configuration")
	}
	pg.DefaultQueryExecMode = pgx.QueryExecModeExec
	db := stdlib.OpenDB(*pg)
	db.SetMaxOpenConns(12)
	defer func() { _ = db.Close() }()
	storage := cfg.ObjectStorage
	public, err := s3.New(s3.Config{Endpoint: storage.Endpoint, Bucket: storage.Bucket, Region: storage.Region, AccessKey: storage.AccessKey, SecretKey: storage.SecretKey})
	if err != nil {
		return errors.New("invalid cell object storage configuration")
	}
	start, stop := context.WithTimeout(ctx, 20*time.Second)
	service, err := logsvc.Open(start, cfg.Config, db, public, ed, hybrid, nil)
	stop()
	if err != nil {
		return errors.New("cannot initialize KT: check database, cell, app and witness configuration")
	}

	server := &http.Server{Addr: addr, Handler: service.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	stopped := make(chan error, 1)
	go func() { stopped <- server.ListenAndServe() }()
	done := make(chan struct{})
	worker, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		defer close(done)
		ticker := time.NewTicker(logsvc.Interval)
		defer ticker.Stop()
		for {
			cycle, stop := context.WithTimeout(worker, 55*time.Second)
			err := service.Tick(cycle, time.Now())
			stop()
			if err != nil && worker.Err() == nil {
				log.Print("KT epoch or witness publication did not complete")
			}
			select {
			case <-worker.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	select {
	case err := <-stopped:
		cancel()
		<-done
		return err
	case <-ctx.Done():
		shutdown, end := context.WithTimeout(context.Background(), 10*time.Second)
		defer end()
		if err := server.Shutdown(shutdown); err != nil {
			return err
		}
		<-done
		return nil
	}
}

func main() {
	path := flag.String("config", "", "private JSON configuration file")
	addr := flag.String("listen", "127.0.0.1:8080", "HTTP address behind an HTTPS ingress")
	flag.Parse()
	if *path == "" || flag.NArg() != 0 {
		log.Fatal("usage: kt-log -config FILE [-listen ADDR]")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *path, *addr); err != nil {
		log.Fatal(err)
	}
}
