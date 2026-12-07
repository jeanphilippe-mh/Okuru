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
	path       string
}
type uploadPartSet struct {
	guard      *StoragePathGuard
	dir        string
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
	root, err := stagingRoot(FILEFOLDER)
	if err != nil {
		return nil, ErrStorageCapacity
	}
	handedOff := false
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(root, uploadPartPrefix+s.ID)
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, ErrStorageCapacity
	}
	defer func() {
		if !handedOff {
			_ = os.RemoveAll(dir)
		}
	}()
	guard, err := AcquireStoragePathGuard(dir)
	if err != nil {
		return nil, ErrStorageCapacity
	}
	defer func() {
		if !handedOff {
			_ = guard.Close()
		}
	}()
	marker, err := os.OpenFile(filepath.Join(dir, "owner"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, ErrStorageCapacity
	}
	locked, err := quotaTryLock(marker)
	if err != nil || !locked {
		_ = marker.Close()
		return nil, ErrStorageCapacity
	}
	set := &uploadPartSet{dir: dir, guard: guard, generation: sessionGeneration(), identity: identity, marker: marker, files: make([][]uploadPart, len(s.Metadata.Files))}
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
		if !info.IsDir() {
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
		} else if set.marker != nil {
			_ = quotaUnlock(set.marker)
			_ = set.marker.Close()
			set.marker = nil
		}
		if set != nil && set.guard != nil {
			_ = set.guard.Close()
			set.guard = nil
		}
		if err := disk.RemoveAll(dir); err != nil {
			return ErrStorageCapacity
		}
	}
	if set != nil {
		if set.marker != nil {
			_ = set.marker.Close()
		}
		if set.guard != nil {
			_ = set.guard.Close()
		}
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
			if e == nil && !owns {
				e = ReleaseUploadParts(id)
			}
			unlock()
			if e != nil {
				return e
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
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
		if set.marker != nil {
			_ = quotaUnlock(set.marker)
			_ = set.marker.Close()
		}
		if set.guard != nil {
			_ = set.guard.Close()
		}
	}
}
