package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// blobStore holds package files by their sha256. Files are verified on a local temp file before
// they're stored, so a store only ever receives content that's already been checked.
type blobStore interface {
	Open(ctx context.Context, sum string) (io.ReadCloser, int64, error)
	Put(ctx context.Context, sum, tmpPath string, size int64) error
	List(ctx context.Context, visit func(sum string, modified time.Time) error) error
	Delete(ctx context.Context, sum string) error
	Ready(ctx context.Context) error
}

func blobKey(sum string) string { return sum[:2] + "/" + sum }

func isBlobName(name string) bool { return len(name) == 64 && !strings.ContainsAny(name, "-.") }

// --- Local disk

type localStore struct{ dir string }

func (l *localStore) path(sum string) string { return filepath.Join(l.dir, sum[:2], sum) }

func (l *localStore) Open(_ context.Context, sum string) (io.ReadCloser, int64, error) {
	f, err := os.Open(l.path(sum))
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, info.Size(), nil
}

// Put moves the temp file into place. It must be on the same filesystem, which newServer ensures.
func (l *localStore) Put(_ context.Context, sum, tmpPath string, _ int64) error {
	if err := os.MkdirAll(filepath.Dir(l.path(sum)), 0o700); err != nil {
		return err
	}
	return os.Rename(tmpPath, l.path(sum))
}

func (l *localStore) List(_ context.Context, visit func(string, time.Time) error) error {
	return filepath.WalkDir(l.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !isBlobName(d.Name()) {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return visit(d.Name(), info.ModTime())
	})
}

func (l *localStore) Delete(_ context.Context, sum string) error { return os.Remove(l.path(sum)) }

func (l *localStore) Ready(context.Context) error {
	f, err := os.CreateTemp(l.dir, "ready-*")
	if err != nil {
		return err
	}
	f.Close()
	return os.Remove(f.Name())
}

// --- S3 and compatible services

type s3Store struct {
	client *minio.Client
	bucket string
	prefix string
}

func newS3Store(cfg Config) (*s3Store, error) {
	var creds *credentials.Credentials
	if cfg.S3AccessKey != "" {
		creds = credentials.NewStaticV4(cfg.S3AccessKey, cfg.S3SecretKey, "")
	} else {
		// Environment, shared config, then an instance or pod role.
		creds = credentials.NewChainCredentials([]credentials.Provider{
			&credentials.EnvAWS{}, &credentials.FileAWSCredentials{}, &credentials.IAM{},
		})
	}
	client, err := minio.New(cfg.S3Endpoint, &minio.Options{Creds: creds, Secure: !cfg.S3Insecure, Region: cfg.S3Region})
	if err != nil {
		return nil, fmt.Errorf("configuring S3: %w", err)
	}
	return &s3Store{client: client, bucket: cfg.S3Bucket, prefix: cfg.S3Prefix}, nil
}

func (s *s3Store) key(sum string) string { return s.prefix + blobKey(sum) }

func (s *s3Store) Open(ctx context.Context, sum string) (io.ReadCloser, int64, error) {
	obj, err := s.client.GetObject(ctx, s.bucket, s.key(sum), minio.GetObjectOptions{})
	if err != nil {
		return nil, 0, err
	}
	info, err := obj.Stat() // GetObject is lazy, so this is where a missing object shows up
	if err != nil {
		obj.Close()
		return nil, 0, err
	}
	return obj, info.Size, nil
}

func (s *s3Store) Put(ctx context.Context, sum, tmpPath string, _ int64) error {
	_, err := s.client.FPutObject(ctx, s.bucket, s.key(sum), tmpPath, minio.PutObjectOptions{ContentType: "application/octet-stream"})
	return err
}

func (s *s3Store) List(ctx context.Context, visit func(string, time.Time) error) error {
	for obj := range s.client.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{Prefix: s.prefix, Recursive: true}) {
		if obj.Err != nil {
			return obj.Err
		}
		name := obj.Key[strings.LastIndex(obj.Key, "/")+1:]
		if !isBlobName(name) {
			continue
		}
		if err := visit(name, obj.LastModified); err != nil {
			return err
		}
	}
	return nil
}

func (s *s3Store) Delete(ctx context.Context, sum string) error {
	return s.client.RemoveObject(ctx, s.bucket, s.key(sum), minio.RemoveObjectOptions{})
}

func (s *s3Store) Ready(ctx context.Context) error {
	ok, err := s.client.BucketExists(ctx, s.bucket)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("bucket " + s.bucket + " doesn't exist")
	}
	return nil
}

// --- Cleanup

// orphanGrace protects files that have been stored but not recorded yet.
const orphanGrace = time.Hour

// gc deletes stored files nothing refers to, and temp files left by interrupted requests. Cached
// packages stay forever, because a pinned file can't always be fetched again identically.
// ponytail: no eviction by age yet, so the cache only grows; add it when storage cost matters, and
// let a Composer archive re-pin on re-download, since GitHub archives aren't byte-stable.
func (s *Server) gc(ctx context.Context) (int, error) {
	used := map[string]bool{}
	for _, q := range []string{`SELECT sha256 FROM artifacts`, `SELECT sha256 FROM private_files`} {
		rows, err := s.db.QueryContext(ctx, q)
		if err != nil {
			return 0, err
		}
		for rows.Next() {
			var sum string
			if err := rows.Scan(&sum); err != nil {
				rows.Close()
				return 0, err
			}
			used[sum] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, err
		}
	}
	cutoff := s.now().Add(-orphanGrace)
	removed := 0
	var orphans []string
	err := s.store.List(ctx, func(sum string, modified time.Time) error {
		if !used[sum] && modified.Before(cutoff) {
			orphans = append(orphans, sum)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, sum := range orphans {
		if err := s.store.Delete(ctx, sum); err != nil {
			return removed, fmt.Errorf("deleting %s: %w", sum, err)
		}
		removed++
	}
	entries, err := os.ReadDir(s.scratch)
	if err != nil {
		return removed, err
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "incoming-") {
			continue
		}
		info, err := e.Info()
		if err == nil && info.ModTime().Before(cutoff) {
			if err := os.Remove(filepath.Join(s.scratch, e.Name())); err != nil {
				slog.Warn("could not remove a temp file", "name", e.Name(), "err", err)
			}
		}
	}
	return removed, nil
}
