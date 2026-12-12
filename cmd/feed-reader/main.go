// feed-reader is the read-only public snapshot service. The release image keeps
// threat-bot as its default entrypoint; select /app/feed-reader explicitly.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/craftedsignal/threat-bot/internal/feedreader"
	"github.com/craftedsignal/threat-bot/pkg/feedrelease"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"golang.org/x/oauth2/google"
)

type config struct{ origin, bucket, address string }

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$`)

func configuration(getenv func(string) string) (config, error) {
	var c config
	var err error
	c.origin, err = feedrelease.Origin(getenv("FEED_ORIGIN"))
	if err != nil {
		return c, err
	}
	c.bucket = getenv("FEED_BUCKET")
	if !bucketName.MatchString(c.bucket) || strings.Contains(c.bucket, "..") {
		return c, fmt.Errorf("invalid FEED_BUCKET")
	}
	port := getenv("PORT")
	if port == "" {
		port = "8080"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return c, fmt.Errorf("invalid PORT")
	}
	c.address = ":" + port
	return c, nil
}
func run(ctx context.Context, logger *slog.Logger) error {
	c, err := configuration(os.Getenv)
	if err != nil {
		return err
	}
	// The endpoint is fixed in source, and ADC requests only the read-only scope.
	// No credentials, URLs or scopes are accepted from HTTP requests.
	store, err := feedstore.NewTestStore(c.bucket, "https://storage.googleapis.com", func(ctx context.Context) (string, error) {
		source, err := google.DefaultTokenSource(ctx, "https://www.googleapis.com/auth/devstorage.read_only")
		if err != nil {
			return "", err
		}
		token, err := source.Token()
		if err != nil {
			return "", err
		}
		return token.AccessToken, nil
	}, &http.Client{Timeout: 45 * time.Second})
	if err != nil {
		return err
	}
	handler, err := feedreader.New(store, c.origin, logger)
	if err != nil {
		return err
	}
	server := &http.Server{Addr: c.address, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 120 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	select {
	case err = <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err = server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			return err
		}
		err = <-done
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	if err := run(ctx, logger); err != nil {
		logger.Error("feed reader stopped", "error_type", fmt.Sprintf("%T", err))
		os.Exit(1)
	}
}
