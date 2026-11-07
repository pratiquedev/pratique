// Package tlsreload serves a certificate from files and picks up a renewal without a restart.
package tlsreload

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// Config serves a certificate from files and picks up a renewed one without a restart, so a
// renewal job only has to replace the files. If a renewed pair can't be read, as when only one of
// the two has been replaced so far, the last good certificate stays in use.
func Config(certFile, keyFile string) (*tls.Config, error) {
	load := func() (*tls.Certificate, error) {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		return &cert, err
	}
	stamp := func() (time.Time, time.Time) {
		var c, k time.Time
		if info, err := os.Stat(certFile); err == nil {
			c = info.ModTime()
		}
		if info, err := os.Stat(keyFile); err == nil {
			k = info.ModTime()
		}
		return c, k
	}
	certStamp, keyStamp := stamp()
	current, err := load()
	if err != nil {
		return nil, fmt.Errorf("the TLS certificate and key can't be used: %w", err)
	}
	var mu sync.Mutex
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.Lock()
			defer mu.Unlock()
			c, k := stamp()
			if c.Equal(certStamp) && k.Equal(keyStamp) {
				return current, nil
			}
			fresh, err := load()
			if err != nil {
				slog.Warn("couldn't load the renewed TLS certificate, still using the last one", "err", err)
				return current, nil
			}
			current, certStamp, keyStamp = fresh, c, k
			slog.Info("loaded a renewed TLS certificate")
			return current, nil
		},
	}, nil
}
