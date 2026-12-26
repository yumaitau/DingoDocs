package findings

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"dingodocs/internal/storage"
)

// LocalStorage is a cited copy of src/lib/storage/local.ts used ONLY as a
// fallback while d.Storage is nil.
// Used by package tests and as a fallback when d.Storage is nil;
// integrationsops.Provide installs the real providers in the server.
type LocalStorage struct{ Root string }

var storageKeyPattern = regexp.MustCompile(`^[a-zA-Z0-9/_.-]+$`)

func (l LocalStorage) root() string {
	abs, err := filepath.Abs(l.Root)
	if err != nil {
		return l.Root
	}
	return abs
}

func (l LocalStorage) pathFor(key string) (string, error) {
	if key == "" || strings.HasPrefix(key, "/") || !storageKeyPattern.MatchString(key) {
		return "", errors.New("Invalid storage key")
	}
	for _, s := range strings.Split(key, "/") {
		if s == "" || s == "." || s == ".." {
			return "", errors.New("Invalid storage key")
		}
	}
	root := l.root()
	p := filepath.Join(root, filepath.FromSlash(key))
	if p != root && !strings.HasPrefix(p, root+string(filepath.Separator)) {
		return "", errors.New("Storage key escapes configured root")
	}
	return p, nil
}

func (l LocalStorage) checkNoSymlinks(key string) error {
	cur := l.root()
	for _, seg := range strings.Split(key, "/") {
		cur = filepath.Join(cur, seg)
		st, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return errors.New("Storage path must not traverse symbolic links")
		}
	}
	return nil
}

// Name implements storage.Provider.
func (LocalStorage) Name() string { return "local" }

// Put implements storage.Provider.
func (l LocalStorage) Put(_ context.Context, in storage.PutInput) (storage.StoredObject, error) {
	p, err := l.pathFor(in.Key)
	if err != nil {
		return storage.StoredObject{}, err
	}
	if err := l.checkNoSymlinks(in.Key); err != nil {
		return storage.StoredObject{}, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return storage.StoredObject{}, err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return storage.StoredObject{}, err
	}
	hash := sha256.New()
	src := in.Body
	if in.ExpectedSize >= 0 && in.ExpectedSize < math.MaxInt64 {
		src = io.LimitReader(in.Body, in.ExpectedSize+1)
	}
	size, err := io.Copy(io.MultiWriter(f, hash), src)
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil && in.ExpectedSize >= 0 && in.ExpectedSize != size {
		err = errors.New("Uploaded size does not match declared size")
	}
	if err != nil {
		_ = os.Remove(p)
		return storage.StoredObject{}, err
	}
	return storage.StoredObject{Key: in.Key, Size: size, SHA256: hex.EncodeToString(hash.Sum(nil)), MediaType: in.MediaType}, nil
}

// Get implements storage.Provider.
func (l LocalStorage) Get(_ context.Context, key string) (io.ReadCloser, error) {
	p, err := l.pathFor(key)
	if err != nil {
		return nil, err
	}
	if err := l.checkNoSymlinks(key); err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.IsDir() {
		_ = f.Close()
		return nil, fs.ErrNotExist
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("Storage path is not a regular file")
	}
	return f, nil
}

// Delete implements storage.Provider.
func (l LocalStorage) Delete(_ context.Context, key string) error {
	p, err := l.pathFor(key)
	if err != nil {
		return err
	}
	if err := l.checkNoSymlinks(key); err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Exists implements storage.Provider.
func (l LocalStorage) Exists(_ context.Context, key string) (bool, error) {
	p, err := l.pathFor(key)
	if err != nil {
		return false, err
	}
	if err := l.checkNoSymlinks(key); err != nil {
		return false, nil
	}
	st, err := os.Lstat(p)
	return err == nil && st.Mode().IsRegular(), nil
}

// HealthCheck implements storage.Provider.
func (l LocalStorage) HealthCheck(context.Context) error {
	if err := os.MkdirAll(l.root(), 0o700); err != nil {
		return err
	}
	_, err := os.Stat(l.root())
	return err
}
