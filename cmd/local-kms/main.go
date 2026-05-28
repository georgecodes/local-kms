package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/elevenware/local-kms/internal/api"
	"github.com/elevenware/local-kms/internal/kms"
	"github.com/elevenware/local-kms/internal/seed"
)

func main() {
	listen := envOr("LOCAL_KMS_LISTEN", ":8080")
	dataDir := envOr("LOCAL_KMS_DATA_DIR", "/data")
	seedFile := envOr("LOCAL_KMS_SEED", "/config/seed.yaml")
	region := envOr("LOCAL_KMS_REGION", "us-east-1")
	account := envOr("LOCAL_KMS_ACCOUNT", "000000000000")

	backend, err := kms.NewFileBackend(dataDir)
	if err != nil {
		log.Fatalf("init data dir: %v", err)
	}
	store := kms.NewStore(region, account, backend)
	if err := backend.Load(store); err != nil {
		log.Fatalf("load existing keys: %v", err)
	}
	if err := seed.LoadFile(seedFile, store); err != nil {
		log.Fatalf("load seed file %s: %v", seedFile, err)
	}
	log.Printf("local-kms ready: region=%s account=%s keys=%d aliases=%d",
		region, account, len(store.ListKeys()), len(store.ListAliases()))

	srv := &http.Server{
		Addr:              listen,
		Handler:           api.New(store),
		ReadHeaderTimeout: 10 * time.Second,
	}

	idleConnsClosed := make(chan struct{})
	go func() {
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
		<-stop
		log.Println("shutting down")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		close(idleConnsClosed)
	}()

	log.Printf("listening on %s", listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
	<-idleConnsClosed
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
