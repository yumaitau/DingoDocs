package objstore

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"dingodocs/internal/storage"
)

var localKeyPattern = regexp.MustCompile(`^[a-zA-Z0-9/_.-]+$`)

// Local mirrors LocalStorageProvider (LOCAL_STORAGE_ROOT, default
// ./storage/data; files 0600, directories 0700, exclusive create).
type Local struct{ root string }

// NewLocal resolves root to an absolute path.
func NewLocal(root string) (*Local, error) {
	if root == "" {
		root = "./storage/data"
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	return &Local{root: abs}, nil
}

func (l *Local) Name() string { return "local" }

// Root is the resolved storage root.
func (l *Local) Root() string { return l.root }

func (l *Local) pathFor(key string) (string, error) {
	segments := strings.Split(key, "/")
	if key == "" || strings.HasPrefix(key, "/") || !localKeyPattern.MatchString(key) {
		return "", errors.New("Invalid storage key")
	}
	for _, s := range segments {
		if s == "" || s == "." || s == ".." {
			return "", errors.New("Invalid storage key")
		}
	}
	path := filepath.Join(l.root, filepath.FromSlash(key))
	if path != l.root && !strings.HasPrefix(path, l.root+string(filepath.Separator)) {
		return "", errors.New("Storage key escapes configured root")
	}
	return path, nil
}

func (l *Local) checkNoSymlinks(key string) error {
	cur := l.root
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

func (l *Local) Put(_ context.Context, in storage.PutInput) (storage.StoredObject, error) {
	path, err := l.pathFor(in.Key)
	if err != nil {
		return storage.StoredObject{}, err
	}
	if err := l.checkNoSymlinks(in.Key); err != nil {
		return storage.StoredObject{}, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return storage.StoredObject{}, err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return storage.StoredObject{}, err
	}
	m := newMeter(in.Body)
	_, copyErr := io.Copy(file, limitExpectedReader(m, in.ExpectedSize))
	closeErr := file.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		_ = os.Remove(path)
		return storage.StoredObject{}, err
	}
	if in.ExpectedSize >= 0 && in.ExpectedSize != m.size {
		_ = os.Remove(path)
		return storage.StoredObject{}, ErrSizeMismatch
	}
	return storage.StoredObject{Key: in.Key, Size: m.size, SHA256: m.sum(), MediaType: in.MediaType}, nil
}

func (l *Local) Get(_ context.Context, key string) (io.ReadCloser, error) {
	path, err := l.pathFor(key)
	if err != nil {
		return nil, err
	}
	if err := l.checkNoSymlinks(key); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if st.IsDir() {
		f.Close()
		return nil, fs.ErrNotExist
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("Storage path is not a regular file")
	}
	return f, nil
}

func (l *Local) Delete(_ context.Context, key string) error {
	path, err := l.pathFor(key)
	if err != nil {
		return err
	}
	if err := l.checkNoSymlinks(key); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (l *Local) Exists(_ context.Context, key string) (bool, error) {
	path, err := l.pathFor(key)
	if err != nil {
		return false, err
	}
	if err := l.checkNoSymlinks(key); err != nil {
		return false, err
	}
	st, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return st.Mode().IsRegular(), nil
}

func (l *Local) ReadHealthCheck(context.Context) error {
	st, err := os.Stat(l.root)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return errors.New("LOCAL_STORAGE_ROOT is not a directory")
	}
	f, err := os.Open(l.root)
	if err != nil {
		return err
	}
	return f.Close()
}

func (l *Local) HealthCheck(context.Context) error {
	if err := os.MkdirAll(l.root, 0o700); err != nil {
		return err
	}
	st, err := os.Stat(l.root)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return errors.New("LOCAL_STORAGE_ROOT is not a directory")
	}
	// Verify the storage directory is writable so read-only mounts, bad volume
	// ownership, or full disks immediately fail /api/ready.
	f, err := os.CreateTemp(l.root, ".dingodocs-ready-*")
	if err != nil {
		return err
	}
	name := f.Name()
	closeErr := f.Close()
	removeErr := os.Remove(name)
	return errors.Join(closeErr, removeErr)
}
