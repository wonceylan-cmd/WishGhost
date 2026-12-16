package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	defaultConfigPath := "/etc/phone-relay/config.json"
	if envPath, ok := os.LookupEnv("RELAY_CONFIG"); ok {
		defaultConfigPath = envPath
	}
	configPath := flag.String("config", defaultConfigPath, "Path to relay JSON config (empty to load from RELAY_* env vars only)")
	flag.Parse()

	logger := log.New(os.Stdout, "[phone-relay] ", log.LstdFlags|log.LUTC)
	cfg, err := LoadConfig(*configPath)
	if err != nil {
		logger.Fatalf("config error: %v", err)
	}

	tlsCfg, err := buildTLSConfig(cfg)
	if err != nil {
		logger.Fatalf("tls setup error: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	relay := NewRelayServer(*cfg, logger)
	relay.StartJanitor(ctx)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           relay.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       300 * time.Second,
	}

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		relay.Close()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	var serveErr error
	if cfg.AllowInsecureHTTP {
		logger.Println("======================================================================")
		logger.Println("WARNING: allow_insecure_http=true IS ENABLED (PLAINTEXT HTTP/WS MODE)!")
		logger.Println("WARNING: LOCAL DEVELOPMENT/TESTING ONLY. NEVER EXPOSE TO PUBLIC NET!")
		logger.Println("======================================================================")
		logger.Printf("starting blind relay (INSECURE HTTP) %s", cfg.RedactedSummary())
		serveErr = srv.ListenAndServe()
	} else {
		logger.Printf("starting blind relay (TLS) %s", cfg.RedactedSummary())
		serveErr = srv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
	}

	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		stop()
		<-shutdownDone
		logger.Fatalf("server exited: %v", serveErr)
	}
	<-shutdownDone
}
