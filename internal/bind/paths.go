package bind

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

var (
	ErrOutsideRoots = errors.New("path is outside the configured roots")
	errInvalidPath  = errors.New("invalid file path")
	errPathType     = errors.New("unexpected file type")
	errSymlinkLimit = errors.New("too many symbolic links")
)

type Instance struct {
	cfg             Config
	read            rootSet
	write           rootSet
	runner          commandRunner
	masterSourceKey [32]byte
}

// Open pins the approved directories. Unavailable roots remain visible to
// Probe so that missing path rights do not hide the rest of the setup report.
func Open(cfg Config) (*Instance, error) {
	cfg, err := cfg.resolved()
	if err != nil {
		return nil, err
	}
	instance := &Instance{
		cfg:    cfg,
		read:   openRoots(cfg.ReadRoots),
		write:  openRoots(cfg.WriteRoots),
		runner: defaultRunner,
	}
	rand.Read(instance.masterSourceKey[:])
	return instance, nil
}

func (b *Instance) Close() error {
	return errors.Join(b.read.close(), b.write.close())
}

// OpenRead opens a regular file beneath a read root. BIND resolves relative
// includes against its working directory at the point of the include.
func (b *Instance) OpenRead(workingDir, name string) (file *os.File, resolvedPath string, err error) {
	path, err := b.read.resolve(workingDir, name)
	if err != nil {
		return nil, "", err
	}
	file, err = path.openRead()
	if err != nil {
		return nil, "", err
	}
	return file, path.absolute(), nil
}

func (path resolvedPath) openRead() (*os.File, error) {
	if !path.info.Mode().IsRegular() {
		return nil, errPathType
	}
	// A file replaced with a FIFO must not make the service wait for a writer.
	file, err := path.root.dir.OpenFile(path.rel, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.Join(err, errPathType)
	}
	return file, nil
}

// OpenWriteDir opens a directory under the write grants for a caller to
// create or replace files through the returned, directory-scoped handle.
func (b *Instance) OpenWriteDir(workingDir, name string) (*os.Root, error) {
	path, err := b.write.resolve(workingDir, name)
	if err != nil {
		return nil, err
	}
	return path.openDir()
}

type allowedRoot struct {
	path string
	real string
	dir  *os.Root
	err  error
}

type rootSet []allowedRoot

func openRoots(paths []string) rootSet {
	roots := make(rootSet, 0, len(paths))
	for _, path := range paths {
		root := allowedRoot{path: path}
		root.real, root.err = filepath.EvalSymlinks(path)
		if root.err == nil {
			root.dir, root.err = os.OpenRoot(root.real)
		}
		roots = append(roots, root)
	}
	return roots
}

func (roots rootSet) close() error {
	var err error
	for _, root := range roots {
		if root.dir != nil {
			err = errors.Join(err, root.dir.Close())
		}
	}
	return err
}

type resolvedPath struct {
	root *allowedRoot
	rel  string
	info fs.FileInfo
}

func (p resolvedPath) absolute() string {
	return filepath.Join(p.root.real, p.rel)
}

func (p resolvedPath) openDir() (*os.Root, error) {
	if !p.info.IsDir() {
		return nil, errPathType
	}
	return p.root.dir.OpenRoot(p.rel)
}

func (roots rootSet) resolve(workingDir, name string) (resolvedPath, error) {
	return roots.resolvePath(workingDir, name, false)
}

// resolvePath can return an absent leaf with nil info. Its parent and every
// symlink on the path must still resolve within the approved roots.
func (roots rootSet) resolvePath(workingDir, name string, allowAbsent bool) (resolvedPath, error) {
	if !validPath(name) {
		return resolvedPath{}, errInvalidPath
	}
	if !filepath.IsAbs(name) {
		if !filepath.IsAbs(workingDir) || !validPath(workingDir) {
			return resolvedPath{}, errInvalidPath
		}
		name = workingDir + "/" + name
	}
	root, pending, err := roots.locate(pathParts(name))
	if err != nil {
		return resolvedPath{}, err
	}

	// Walk within pinned roots. An absolute symlink or a relative path
	// crossing between grants must match another root before any lookup.
	var parts []string
	links := 0
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		switch part {
		case ".":
			continue
		case "..":
			if len(parts) != 0 {
				parts = parts[:len(parts)-1]
				continue
			}
			root, pending, err = roots.locate(parentParts(root.real, pending))
			if err != nil {
				return resolvedPath{}, err
			}
			continue
		}

		rel := strings.Join(append(parts, part), "/")
		info, err := root.dir.Lstat(rel)
		if allowAbsent && len(pending) == 0 && errors.Is(err, fs.ErrNotExist) {
			return resolvedPath{root: root, rel: rel}, nil
		}
		if err != nil {
			return resolvedPath{}, err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			if len(pending) == 0 {
				return resolvedPath{root: root, rel: rel, info: info}, nil
			}
			if !info.IsDir() {
				return resolvedPath{}, errPathType
			}
			parts = append(parts, part)
			continue
		}
		links++
		if links > 40 {
			return resolvedPath{}, errSymlinkLimit
		}
		target, err := root.dir.Readlink(rel)
		if err != nil {
			return resolvedPath{}, err
		}
		if !validPath(target) {
			return resolvedPath{}, errInvalidPath
		}
		targetParts := pathParts(target)
		if filepath.IsAbs(target) {
			var remainder []string
			root, remainder, err = roots.locate(targetParts)
			if err != nil {
				return resolvedPath{}, err
			}
			parts = nil
			targetParts = remainder
		}
		pending = slices.Concat(targetParts, pending)
	}

	rel := strings.Join(parts, "/")
	if rel == "" {
		rel = "."
	}
	info, err := root.dir.Stat(rel)
	return resolvedPath{root: root, rel: rel, info: info}, err
}

func pathParts(path string) []string {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	if path != "/" && strings.HasSuffix(path, "/") {
		parts = append(parts, ".")
	}
	return parts
}

func parentParts(current string, pending []string) []string {
	dir := filepath.Dir(current)
	for len(pending) > 0 && (pending[0] == "." || pending[0] == "..") {
		if pending[0] == ".." {
			dir = filepath.Dir(dir)
		}
		pending = pending[1:]
	}
	return append(pathParts(dir), pending...)
}

func (roots rootSet) locate(parts []string) (*allowedRoot, []string, error) {
	var best *allowedRoot
	var rest []string
	bestLength := -1
	for i := range roots {
		root := &roots[i]
		for _, path := range []string{root.path, root.real} {
			if path == "" {
				continue
			}
			prefix := pathParts(path)
			if len(prefix) <= bestLength {
				continue
			}
			if remainder, ok := trimPathPrefix(parts, prefix); ok {
				best, rest, bestLength = root, remainder, len(prefix)
			}
		}
	}
	if best == nil {
		return nil, nil, ErrOutsideRoots
	}
	return best, rest, best.err
}

func trimPathPrefix(parts, prefix []string) ([]string, bool) {
	for _, part := range prefix {
		for len(parts) > 0 && parts[0] == "." {
			parts = parts[1:]
		}
		if len(parts) == 0 || parts[0] != part {
			return nil, false
		}
		parts = parts[1:]
	}
	return parts, true
}
