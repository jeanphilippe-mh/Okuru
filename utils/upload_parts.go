package utils

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"filippo.io/age"
)

const uploadPartPrefix = ".okuru-parts-"
const maxUploadParts = 2048

func UploadPatchLimit() int64 {
	const maxChunkMB = 100
	const bytesPerMB = 1_000_000
	raw := os.Getenv("OKURU_UPLOAD_CHUNKS_SIZE")
	if raw == "" {
		return maxChunkMB * bytesPerMB
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 1 || n > maxChunkMB {
		return 0
	}
	return n * bytesPerMB
}

type uploadPart struct {
	index      int
	start, end int64
	name       string
}
type uploadPartSet struct {
	guard      *StoragePathGuard
	root       *os.Root
	info       os.FileInfo
	generation string
	identity   *age.HybridIdentity
	marker     *os.File
	files      [][]uploadPart
	count      int
	pending    *uploadPart
}

var uploadParts = struct {
	sync.Mutex
	sets map[string]*uploadPartSet
}{sets: make(map[string]*uploadPartSet)}

func init() {
	SetUploadSessionPartsCleanup(ReleaseUploadParts)
}

func localPartSet(id string) *uploadPartSet {
	uploadParts.Lock()
	defer uploadParts.Unlock()
	return uploadParts.sets[id]
}

// Coordinate the lifetime of staging ownership with service shutdown.
var partAdmission sync.Mutex

// The caller holds the session lock and has reserved space for the first block.
func prepareUploadPartsLocked(ctx context.Context, s *UploadSession) (*uploadPartSet, error) {
	partAdmission.Lock()
	defer partAdmission.Unlock()
	if set := localPartSet(s.ID); set != nil {
		return set, nil
	}
	ok, err := UploadSessionOwnsParts(ctx, s.ID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, uploadSessionError("not_ready")
	}
	name := uploadPartPrefix + s.ID
	if !validUploadID(s.ID) || !filepath.IsLocal(name) || filepath.Base(name) != name {
		return nil, uploadSessionError("invalid_id")
	}
	storage, err := stagingRoot(FILEFOLDER)
	if err != nil {
		return nil, ErrStorageCapacity
	}
	parentGuard, err := AcquireStoragePathGuard(storage)
	if err != nil {
		return nil, ErrStorageCapacity
	}
	defer parentGuard.Close()
	disk, err := openRuntimeArchiveRoot(storage)
	if err != nil {
		return nil, ErrStorageCapacity
	}
	defer disk.Close()

	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, err
	}
	if err := disk.Mkdir(name, 0700); err != nil {
		return nil, ErrStorageCapacity
	}
	info, err := disk.Lstat(name)
	if err != nil || !info.IsDir() {
		return nil, ErrStorageCapacity
	}
	set := &uploadPartSet{info: info, generation: sessionGeneration(), identity: identity, files: make([][]uploadPart, len(s.Metadata.Files))}
	handedOff := false
	defer func() {
		if !handedOff {
			set.closeHandles()
			if current, err := disk.Lstat(name); err == nil && os.SameFile(info, current) {
				_ = disk.RemoveAll(name)
			}
		}
	}()
	set.guard, err = AcquireStoragePathGuard(filepath.Join(storage, name))
	if err != nil {
		return nil, ErrStorageCapacity
	}
	set.root, err = disk.OpenRoot(name)
	if err != nil {
		return nil, ErrStorageCapacity
	}
	if opened, err := set.root.Stat("."); err != nil || !os.SameFile(info, opened) {
		return nil, ErrStorageCapacity
	}
	set.marker, err = set.root.OpenFile("owner", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, ErrStorageCapacity
	}
	locked, err := quotaTryLock(set.marker)
	if err != nil || !locked {
		return nil, ErrStorageCapacity
	}
	uploadParts.Lock()
	uploadParts.sets[s.ID] = set
	uploadParts.Unlock()
	handedOff = true
	return set, nil
}

// Caller owns the session lock. Directory names are canonical UUIDs in the
// private storage root. Redis ownership is checked by the caller for recovery.
func ReleaseUploadParts(id string) error {
	if !validUploadID(id) {
		return uploadSessionError("invalid_id")
	}
	root, err := stagingRoot(FILEFOLDER)
	if err != nil {
		return err
	}
	disk, err := openRuntimeArchiveRoot(root)
	if err != nil {
		return err
	}
	defer disk.Close()
	dir := uploadPartPrefix + id
	set := localPartSet(id)
	info, err := disk.Lstat(dir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if info != nil {
		if !info.IsDir() || (set != nil && !os.SameFile(set.info, info)) {
			if set != nil {
				// Keep the identity for future cleanup checks, not the
				// handles or encrypted block state of the retired session.
				set.closeHandles()
				set.identity, set.files, set.pending = nil, nil, nil
			}
			return ErrStorageCapacity
		}
		if set == nil {
			marker, e := disk.OpenFile(filepath.Join(dir, "owner"), os.O_RDWR, 0)
			if e != nil && !os.IsNotExist(e) {
				return ErrStorageCapacity
			}
			if marker != nil {
				locked, e := quotaTryLock(marker)
				_ = marker.Close()
				if e != nil || !locked {
					return uploadSessionError("busy")
				}
			}
		}
	}
	if set != nil {
		// Windows cannot remove the directory while its handles are open.
		set.closeHandles()
	}
	if info != nil {
		if err := disk.RemoveAll(dir); err != nil {
			return ErrStorageCapacity
		}
	}
	if set != nil {
		uploadParts.Lock()
		delete(uploadParts.sets, id)
		uploadParts.Unlock()
	}
	return nil
}

func SweepUploadParts(ctx context.Context) error {
	if sessionGeneration() == "" {
		return uploadSessionError("unavailable")
	}
	root, err := stagingRoot(FILEFOLDER)
	if err != nil {
		return err
	}
	disk, err := openRuntimeArchiveRoot(root)
	if err != nil {
		return err
	}
	defer disk.Close()
	d, err := disk.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	var cleanupErr error
	for {
		entries, err := d.ReadDir(128)
		for _, entry := range entries {
			if !strings.HasPrefix(entry.Name(), uploadPartPrefix) {
				continue
			}
			id := strings.TrimPrefix(entry.Name(), uploadPartPrefix)
			if !validUploadID(id) {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			unlock, e := LockUploadSession(id)
			if e != nil {
				if _, code := UploadSessionHTTPError(e); code == "busy" {
					continue
				}
				return e
			}
			owns, e := UploadSessionOwnsParts(ctx, id)
			if e != nil {
				unlock()
				return errors.Join(cleanupErr, e)
			}
			if !owns {
				if e := ReleaseUploadParts(id); e != nil && cleanupErr == nil {
					// One unavailable directory must not prevent other
					// abandoned sessions from releasing their storage.
					cleanupErr = e
				}
			}
			unlock()
		}
		if errors.Is(err, io.EOF) {
			return cleanupErr
		}
		if err != nil {
			return errors.Join(cleanupErr, err)
		}
	}
}

// Recognize both the router's transport limit and a manifest size mismatch.
func uploadReadError(err error) error {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return uploadSessionError("too_large")
	}
	return uploadSessionError("invalid_request")
}

// CloseUploadPartOwners drops volatile identities after the HTTP server has
// drained. The next owner reconciles Redis before reclaiming these directories.
func CloseUploadPartOwners() {
	partAdmission.Lock()
	defer partAdmission.Unlock()
	uploadParts.Lock()
	sets := uploadParts.sets
	uploadParts.sets = make(map[string]*uploadPartSet)
	uploadParts.Unlock()
	for _, set := range sets {
		set.closeHandles()
	}
}

func (set *uploadPartSet) closeHandles() {
	if set.root != nil {
		_ = set.root.Close()
		set.root = nil
	}
	if set.marker != nil {
		_ = quotaUnlock(set.marker)
		_ = set.marker.Close()
		set.marker = nil
	}
	if set.guard != nil {
		_ = set.guard.Close()
		set.guard = nil
	}
}
