package upgrade

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
)

// Bundles are verified and unpacked without being held in memory (0.9.17-r03).
// Reading one used to keep it three times over (the file, the signed inner
// archive and every file it holds): about 600 MB for a 175 MB bundle, enough
// to run a loaded 4 GB appliance out of memory during an install. Now:
//
//   - the bundle file is mapped read-only, so its pages are the page cache's,
//     which the kernel can drop and read again, not the process's own memory;
//   - the signature is checked over the mapped inner archive, and each file
//     is hashed as it streams out of it, so nothing is copied or kept;
//   - an install unpacks into a staging directory (Extract), checking the
//     file's SHA-256 and every file against the manifest verified at Open.
//
// The format is unchanged: older versions read these bundles and these
// versions read theirs.

// maxManifest bounds manifest.json.
const maxManifest = 4 << 20

// maxOuter bounds the bundle file: its members (MaxBundleSize) plus tar
// headers and padding.
const maxOuter = MaxBundleSize + 1<<20

// source gives a bundle's bytes again: a file mapped read-only, or (Read)
// bytes in memory.
type source struct {
	path string
	mem  []byte
}

func (s source) load() ([]byte, func(), error) {
	if s.path == "" {
		return s.mem, func() {}, nil
	}
	return mapFile(s.path)
}

// mapFile maps a bundle file read-only.
func mapFile(p string) ([]byte, func(), error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close() // the mapping outlives the descriptor
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalid, p)
	}
	size := st.Size()
	if size > maxOuter {
		return nil, nil, fmt.Errorf("%w: bundle too large", ErrInvalid)
	}
	if size == 0 {
		return nil, func() {}, nil
	}
	data, err := syscall.Mmap(int(f.Fd()), 0, int(size), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, nil, fmt.Errorf("mapping %s: %w", p, err)
	}
	return data, func() { syscall.Munmap(data) }, nil
}

// guarded runs fn on mapped bytes: if the file is cut short while mapped,
// reading past its end faults, and that becomes an error, not a crash of
// ngfwd or fwctl.
func guarded(fn func() error) (err error) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if r := recover(); r != nil {
			// SetPanicOnFault's panics carry the faulting address.
			re, ok := r.(interface {
				runtime.Error
				Addr() uintptr
			})
			if !ok {
				panic(r)
			}
			err = fmt.Errorf("%w: the bundle file changed while it was read (%v)", ErrInvalid, re)
		}
	}()
	return fn()
}

// Open verifies the bundle file at p against keys (signature, manifest,
// every file's hash) without loading it into memory. It does not check
// versions; see CheckVersion.
func Open(p string, keys []PublicKey) (*Bundle, error) {
	data, done, err := mapFile(p)
	if err != nil {
		return nil, err
	}
	defer done()
	b, err := verify(data, keys)
	if err != nil {
		return nil, err
	}
	b.src = source{path: p}
	return b, nil
}

// Read verifies a bundle read from r. It holds the bundle in memory, so it
// is for tests and small bundles; the appliance uses Open on a file.
func Read(r io.Reader, keys []PublicKey) (*Bundle, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxOuter+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if len(data) > maxOuter {
		return nil, fmt.Errorf("%w: bundle too large", ErrInvalid)
	}
	b, err := verify(data, keys)
	if err != nil {
		return nil, err
	}
	b.src = source{mem: data}
	return b, nil
}

// verify checks a whole bundle held in data (mapped or in memory).
func verify(data []byte, keys []PublicKey) (*Bundle, error) {
	var b *Bundle
	err := guarded(func() error {
		sum := sha256.Sum256(data)
		inner, sig, err := outerMembers(data)
		if err != nil {
			return err
		}
		var signer string
		for _, k := range keys {
			if ed25519.Verify(k.Key, inner, sig) {
				signer = k.Name
				break
			}
		}
		if signer == "" {
			return fmt.Errorf("%w: signature does not match any trusted key", ErrInvalid)
		}
		m, size, err := walkInner(inner, nil, func(File, io.Reader) error { return nil })
		if err != nil {
			return err
		}
		b = &Bundle{Manifest: m, KeyName: signer, SHA256: hex.EncodeToString(sum[:]), Unpacked: size}
		return nil
	})
	return b, err
}

// outerMembers finds bundle.tar.gz and bundle.sig in the outer tar and
// returns them as slices of data, uncopied.
func outerMembers(data []byte) (inner, sig []byte, err error) {
	br := bytes.NewReader(data)
	tr := tar.NewReader(br)
	n := 0
	var total int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if h.Typeflag != tar.TypeReg {
			return nil, nil, fmt.Errorf("%w: %s: not a regular file", ErrInvalid, h.Name)
		}
		total += h.Size
		if h.Size < 0 || total > MaxBundleSize {
			return nil, nil, fmt.Errorf("%w: bundle too large", ErrInvalid)
		}
		// tar reads whole 512-byte header blocks and nothing more, so the
		// reader now sits at the start of this member's data.
		off, _ := br.Seek(0, io.SeekCurrent)
		if off+h.Size > int64(len(data)) {
			return nil, nil, fmt.Errorf("%w: %s is cut short", ErrInvalid, h.Name)
		}
		body := data[off : off+h.Size : off+h.Size]
		n++
		switch h.Name {
		case "bundle.tar.gz":
			if inner != nil {
				return nil, nil, fmt.Errorf("%w: %s appears twice", ErrInvalid, h.Name)
			}
			inner = body
		case "bundle.sig":
			if sig != nil {
				return nil, nil, fmt.Errorf("%w: %s appears twice", ErrInvalid, h.Name)
			}
			sig = body
		}
	}
	if inner == nil || sig == nil || n != 2 {
		return nil, nil, fmt.Errorf("%w: expected bundle.tar.gz and bundle.sig", ErrInvalid)
	}
	return inner, sig, nil
}

// walkInner streams the signed inner archive: manifest.json first (as Build
// writes it), then files/<path> for each manifest entry. It validates the
// manifest, hashes every file as each consumes it, and returns the manifest
// and the files' total size. With trusted set (Extract), the archive's
// manifest must equal it, so hashes are checked against what Open verified.
func walkInner(inner []byte, trusted *Manifest, each func(File, io.Reader) error) (Manifest, int64, error) {
	var m Manifest
	bad := func(format string, a ...any) (Manifest, int64, error) {
		return Manifest{}, 0, fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, a...)...)
	}
	gz, err := gzip.NewReader(bytes.NewReader(inner))
	if err != nil {
		return bad("%v", err)
	}
	tr := tar.NewReader(gz)
	h, err := tr.Next()
	if err != nil {
		return bad("manifest: %v", err)
	}
	if h.Name != "manifest.json" || h.Typeflag != tar.TypeReg {
		return bad("manifest.json must come first (found %s)", h.Name)
	}
	if h.Size > maxManifest {
		return bad("manifest too large")
	}
	mj, err := io.ReadAll(tr)
	if err != nil {
		return bad("manifest: %v", err)
	}
	if err := json.Unmarshal(mj, &m); err != nil {
		return bad("manifest: %v", err)
	}
	if _, err := ParseVersion(m.Version); err != nil {
		return bad("%v", err)
	}
	if len(m.Files) == 0 {
		return bad("no files")
	}
	if trusted != nil && !reflect.DeepEqual(m, *trusted) {
		return bad("the manifest changed since the bundle was verified")
	}
	listed := make(map[string]File, len(m.Files))
	for _, mf := range m.Files {
		if !Allowed(mf.Path) {
			return bad("%s: a bundle may not write there", mf.Path)
		}
		if _, dup := listed[mf.Path]; dup {
			return bad("%s listed twice", mf.Path)
		}
		listed[mf.Path] = mf
	}
	seen := make(map[string]bool, len(m.Files))
	total := h.Size
	var unpacked int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return bad("%v", err)
		}
		if h.Typeflag != tar.TypeReg {
			return bad("%s: not a regular file", h.Name)
		}
		total += h.Size
		if h.Size < 0 || total > MaxBundleSize {
			return bad("bundle too large")
		}
		mf, ok := listed[strings.TrimPrefix(h.Name, "files/")]
		if !ok || !strings.HasPrefix(h.Name, "files/") {
			return bad("files not listed in the manifest")
		}
		if seen[mf.Path] {
			return bad("%s appears twice", h.Name)
		}
		seen[mf.Path] = true
		hs := sha256.New()
		if err := each(mf, io.TeeReader(tr, hs)); err != nil {
			return Manifest{}, 0, err
		}
		if _, err := io.Copy(hs, tr); err != nil { // whatever each left
			return bad("%s: %v", mf.Path, err)
		}
		if hex.EncodeToString(hs.Sum(nil)) != mf.SHA256 {
			return bad("%s: checksum mismatch", mf.Path)
		}
		unpacked += h.Size
	}
	for _, mf := range m.Files {
		if !seen[mf.Path] {
			return bad("%s missing", mf.Path)
		}
	}
	return m, unpacked, nil
}

// Extract unpacks the bundle's files into dir (created, root-only; it must
// not exist) as dir/<path>. It works from the same file Open verified:
// that file's SHA-256 must not have changed, and every file is hashed
// against the verified manifest as it is written. On any error dir is
// removed.
func (b *Bundle) Extract(dir string) (err error) {
	if _, err := os.Lstat(dir); err == nil {
		return fmt.Errorf("staging %s: already exists", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dir)
		}
	}()
	data, done, err := b.src.load()
	if err != nil {
		return err
	}
	defer done()
	return guarded(func() error {
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != b.SHA256 {
			return fmt.Errorf("%w: the bundle file changed since it was verified", ErrInvalid)
		}
		inner, _, err := outerMembers(data)
		if err != nil {
			return err
		}
		_, _, err = walkInner(inner, &b.Manifest, func(mf File, r io.Reader) error {
			return writeFileFrom(filepath.Join(dir, filepath.FromSlash(mf.Path)), r, 0o600)
		})
		if err != nil {
			return err
		}
		// Modes go on once each file's hash is checked.
		for _, mf := range b.Manifest.Files {
			if err := os.Chmod(filepath.Join(dir, filepath.FromSlash(mf.Path)), os.FileMode(mf.Mode).Perm()); err != nil {
				return err
			}
		}
		return nil
	})
}

// writeFileFrom writes r to a new file at p (making its directory), synced.
func writeFileFrom(p string, r io.Reader, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
