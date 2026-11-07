// Package blobstore keeps package files by their SHA-256, on local disk or in S3.
package blobstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// Store holds package files by their sha256. Files are verified on a local temp file before
// they're stored, so a store only ever receives content that's already been checked.
type Store interface {
	Open(ctx context.Context, sum string) (io.ReadCloser, int64, error)
	Put(ctx context.Context, sum, tmpPath string, size int64) error
	List(ctx context.Context, visit func(sum string, modified time.Time) error) error
	Delete(ctx context.Context, sum string) error
	Ready(ctx context.Context) error
}

func blobKey(sum string) string { return sum[:2] + "/" + sum }

func isBlobName(name string) bool { return len(name) == 64 && !strings.ContainsAny(name, "-.") }

// --- Local disk

type Local struct{ dir string }

// NewLocal keeps files under dir.
func NewLocal(dir string) *Local { return &Local{dir: dir} }

func (l *Local) path(sum string) string { return filepath.Join(l.dir, sum[:2], sum) }

func (l *Local) Open(_ context.Context, sum string) (io.ReadCloser, int64, error) {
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
func (l *Local) Put(_ context.Context, sum, tmpPath string, _ int64) error {
	if err := os.MkdirAll(filepath.Dir(l.path(sum)), 0o700); err != nil {
		return err
	}
	return os.Rename(tmpPath, l.path(sum))
}

func (l *Local) List(_ context.Context, visit func(string, time.Time) error) error {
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

func (l *Local) Delete(_ context.Context, sum string) error { return os.Remove(l.path(sum)) }

func (l *Local) Ready(context.Context) error {
	f, err := os.CreateTemp(l.dir, "ready-*")
	if err != nil {
		return err
	}
	f.Close()
	return os.Remove(f.Name())
}

// --- S3 and compatible services

type S3 struct {
	client *minio.Client
	bucket string
	prefix string
}

// S3Options says where an S3 store keeps files. With no access key, credentials come from the AWS
// environment, shared config, then an instance or pod role.
type S3Options struct {
	Endpoint, Region, Bucket, Prefix string
	AccessKey, SecretKey             string
	Insecure                         bool // plain HTTP, for local testing only
}

func NewS3(cfg S3Options) (*S3, error) {
	var creds *credentials.Credentials
	if cfg.AccessKey != "" {
		creds = credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, "")
	} else {
		creds = credentials.NewChainCredentials([]credentials.Provider{
			&credentials.EnvAWS{}, &credentials.FileAWSCredentials{}, &credentials.IAM{},
		})
	}
	client, err := minio.New(cfg.Endpoint, &minio.Options{Creds: creds, Secure: !cfg.Insecure, Region: cfg.Region})
	if err != nil {
		return nil, fmt.Errorf("configuring S3: %w", err)
	}
	return &S3{client: client, bucket: cfg.Bucket, prefix: cfg.Prefix}, nil
}

func (s *S3) key(sum string) string { return s.prefix + blobKey(sum) }

func (s *S3) Open(ctx context.Context, sum string) (io.ReadCloser, int64, error) {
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

func (s *S3) Put(ctx context.Context, sum, tmpPath string, _ int64) error {
	_, err := s.client.FPutObject(ctx, s.bucket, s.key(sum), tmpPath, minio.PutObjectOptions{ContentType: "application/octet-stream"})
	return err
}

func (s *S3) List(ctx context.Context, visit func(string, time.Time) error) error {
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

func (s *S3) Delete(ctx context.Context, sum string) error {
	return s.client.RemoveObject(ctx, s.bucket, s.key(sum), minio.RemoveObjectOptions{})
}

func (s *S3) Ready(ctx context.Context) error {
	ok, err := s.client.BucketExists(ctx, s.bucket)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("bucket " + s.bucket + " doesn't exist")
	}
	return nil
}

// Bucket names the bucket, for display.
func (s *S3) Bucket() string { return s.bucket }
