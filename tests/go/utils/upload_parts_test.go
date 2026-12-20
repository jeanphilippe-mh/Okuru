package utils

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestUploadPatchLimit(t *testing.T) {
	for _, tc := range []struct {
		setting string
		want    int64
	}{
		{"", 100_000_000}, {"100", 100_000_000}, {"37", 37_000_000}, {"1", 1_000_000},
		{"0", 0}, {"-1", 0}, {"101", 0}, {"100000000", 0}, {"1.5", 0}, {"invalid", 0},
		{"9223372036854775807", 0}, {"9223372036854775808", 0},
	} {
		t.Setenv("OKURU_UPLOAD_CHUNKS_SIZE", tc.setting)
		if got := UploadPatchLimit(); got != tc.want {
			t.Errorf("setting %q: got %d bytes, want %d", tc.setting, got, tc.want)
		}
	}
}

func TestUploadPartsEncryptedStorageAndCleanup(t *testing.T) {
	c, r, m := sessionTestSetup(t)
	prev := FILEFOLDER
	FILEFOLDER = t.TempDir()
	t.Cleanup(func() { FILEFOLDER = prev })
	t.Setenv("OKURU_STORAGE_MIN_FREE_BYTES", "1")
	ctx := context.Background()
	m.Metadata.Files = []DirectFileSpec{{Name: "private.txt", Size: 17}, {Name: "empty", Size: 0}}
	id, bearer := uuid.NewString(), newUploadSecret()
	s, _, err := PrepareFileUploadSession(ctx, r, id, bearer, m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ReleaseUploadParts(id) })
	if _, err = AppendUploadPart(ctx, s, bearer, 0, 0, 16, 20, strings.NewReader("short")); err == nil {
		t.Fatal("accepted truncated PATCH")
	}
	if n, err := AppendUploadPart(ctx, s, bearer, 0, 0, -1, 20, strings.NewReader("private-plaintext")); err != nil || n != 17 {
		t.Fatal(n, err)
	}
	if offset, err := ConfirmedUploadOffset(ctx, id, bearer, 0); err != nil || offset != 17 {
		t.Fatal(offset, err)
	}
	set := localPartSet(id)
	if set == nil || set.root == nil {
		t.Fatal("Staging session must retain its directory handle")
	}
	chunkRoot := set.root
	stagingPath := filepath.Join(FILEFOLDER, uploadPartPrefix+id)
	files, err := os.ReadDir(stagingPath)
	if err != nil || len(files) != 2 {
		t.Fatal("unexpected staging contents", len(files), err)
	}
	data, err := chunkRoot.ReadFile(set.files[0][0].name)
	if err != nil || !bytes.HasPrefix(data, []byte("age-encryption.org/v1")) || bytes.Contains(data, []byte("private-plaintext")) {
		t.Fatal("plaintext or missing age envelope")
	}
	if !bytes.Contains(data, []byte("\n-> mlkem768x25519 ")) || bytes.Contains(data, []byte("\n-> X25519 ")) {
		t.Fatal("upload block did not use an exclusively hybrid age recipient")
	}
	if err := CleanupStaleStagingDirs(FILEFOLDER); err != nil {
		t.Fatal(err)
	}
	sources, err := UploadPartSources(ctx, s, bearer)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"private-plaintext", ""} {
		in, err := sources[i].Open()
		if err != nil {
			t.Fatal(err)
		}
		got, readErr := io.ReadAll(in)
		if closeErr := in.Close(); closeErr != nil || readErr != nil || string(got) != want {
			t.Fatal("incorrect stream", i, readErr, closeErr)
		}
	}
	data[len(data)-1] ^= 1
	if err = chunkRoot.WriteFile(set.files[0][0].name, data, 0600); err != nil {
		t.Fatal(err)
	}
	in, err := sources[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, in)
	_ = in.Close()
	if err == nil {
		t.Fatal("accepted damaged ciphertext")
	}
	key, _ := UploadSessionRedisKeys(id)
	if _, err = c.Do("HSET", key, "until", time.Now().Add(-time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if err = SweepUploadParts(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(stagingPath); !errors.Is(err, os.ErrNotExist) || localPartSet(id) != nil {
		t.Fatal("expired storage or reservation retained")
	}
	if _, err := chunkRoot.Stat("."); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Staging directory handle was not closed: %v", err)
	}
	if err = ReleaseUploadParts(id); err != nil {
		t.Fatal("duplicate cleanup", err)
	}
}

func TestUploadPartsReservationFailure(t *testing.T) {
	_, r, m := sessionTestSetup(t)
	prev := FILEFOLDER
	FILEFOLDER = t.TempDir()
	t.Cleanup(func() { FILEFOLDER = prev })
	t.Setenv("OKURU_STORAGE_MIN_FREE_BYTES", "1")
	t.Setenv("OKURU_STORAGE_QUOTA_BYTES", "1048576")
	id, bearer := uuid.NewString(), newUploadSecret()
	s, _, err := PrepareFileUploadSession(t.Context(), r, id, bearer, m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = AppendUploadPart(t.Context(), s, bearer, 0, 0, 1, 1, strings.NewReader("a")); !errors.Is(err, ErrStorageCapacity) {
		t.Fatal("expected an admission refusal", err)
	}
	if _, err = os.Stat(filepath.Join(FILEFOLDER, uploadPartPrefix+id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unreserved staging directory exists")
	}
	if offset, err := ConfirmedUploadOffset(t.Context(), s.ID, bearer, 0); err != nil || offset != 0 {
		t.Fatalf("storage refusal changed the session: offset %d, error %v", offset, err)
	}
	t.Setenv("OKURU_STORAGE_QUOTA_BYTES", "2097152")
	t.Cleanup(func() { _ = ReleaseUploadParts(id) })
	if offset, err := AppendUploadPart(t.Context(), s, bearer, 0, 0, 1, 1, strings.NewReader("a")); err != nil || offset != 1 {
		t.Fatalf("retry after storage becomes available: offset %d, error %v", offset, err)
	}
}

func TestUploadPartsBudgetFollowsActualWrites(t *testing.T) {
	_, req, manifest := sessionTestSetup(t)
	prev := FILEFOLDER
	FILEFOLDER = t.TempDir()
	t.Cleanup(func() { FILEFOLDER = prev })
	t.Setenv("OKURU_STORAGE_MIN_FREE_BYTES", "1")
	t.Setenv("OKURU_STORAGE_QUOTA_BYTES", "2097152")

	MaxFileSize = 128 << 20
	manifest.Metadata.Files = []DirectFileSpec{{Name: "large.bin", Size: MaxFileSize}}
	id, bearer := uuid.NewString(), newUploadSecret()
	session, _, err := PrepareFileUploadSession(t.Context(), req, id, bearer, manifest)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ReleaseUploadParts(id) })
	if offset, err := AppendUploadPart(t.Context(), session, bearer, 0, 0, 0, 1024, strings.NewReader("")); err != nil || offset != 0 {
		t.Fatalf("Empty PATCH: offset %d, error %v", offset, err)
	}
	if localPartSet(id) != nil {
		t.Fatal("No-data session allocated an upload part set")
	}
	if _, err := os.Stat(filepath.Join(FILEFOLDER, uploadPartPrefix+id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("No-data session left a staging directory: %v", err)
	}
	part := strings.Repeat("x", minUploadPartBytes)
	if offset, err := AppendUploadPart(t.Context(), session, bearer, 0, 0, int64(len(part)), 1_000_000, strings.NewReader(part)); err != nil || offset != int64(len(part)) {
		t.Fatalf("Small block within quota: offset %d, error %v", offset, err)
	}
	// The unfinished large file must not monopolize capacity. Only its sealed
	// block and encryption overhead now count against the quota.
	next, err := ReserveFinalArchiveStorage(FILEFOLDER, 1024, 1)
	if err != nil {
		t.Fatalf("Small independent archive lost capacity: %v", err)
	}
	next.Release()
}

func TestUploadPartsReadEmptyFilesWithoutStaging(t *testing.T) {
	_, req, manifest := sessionTestSetup(t)
	prev := FILEFOLDER
	FILEFOLDER = t.TempDir()
	t.Cleanup(func() { FILEFOLDER = prev })
	manifest.Metadata.Files = []DirectFileSpec{{Name: "empty.txt", Size: 0}}
	id, bearer := uuid.NewString(), newUploadSecret()
	session, _, err := PrepareFileUploadSession(t.Context(), req, id, bearer, manifest)
	if err != nil {
		t.Fatal(err)
	}
	sources, err := UploadPartSources(t.Context(), session, bearer)
	if err != nil || len(sources) != 1 || sources[0].Filename != "empty.txt" || sources[0].Size != 0 {
		t.Fatalf("Unexpected empty file sources: %d, error %v", len(sources), err)
	}
	in, err := sources[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	n, readErr := in.Read(make([]byte, 1))
	closeErr := in.Close()
	if n != 0 || !errors.Is(readErr, io.EOF) || closeErr != nil || localPartSet(id) != nil {
		t.Fatalf("Empty file opened staging or returned data: %d, %v, %v", n, readErr, closeErr)
	}
}

func TestUploadPartSweepCleansUnrelatedAbandonedSessions(t *testing.T) {
	_, _, _ = sessionTestSetup(t)
	prev := FILEFOLDER
	FILEFOLDER = t.TempDir()
	t.Cleanup(func() { FILEFOLDER = prev })

	lockedPath := filepath.Join(FILEFOLDER, uploadPartPrefix+uuid.NewString())
	abandonedPath := filepath.Join(FILEFOLDER, uploadPartPrefix+uuid.NewString())
	for _, path := range []string{lockedPath, abandonedPath} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	marker, err := os.OpenFile(filepath.Join(lockedPath, "owner"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer marker.Close()
	locked, err := quotaTryLock(marker)
	if err != nil || !locked {
		t.Fatalf("Could not hold the staging ownership lock: %v", err)
	}
	defer quotaUnlock(marker)
	if _, code := UploadSessionHTTPError(SweepUploadParts(t.Context())); code != "busy" {
		t.Fatalf("Expected the locked staging directory to be reported as busy, got %q", code)
	}
	if _, err := os.Stat(lockedPath); err != nil {
		t.Fatalf("Active storage must be preserved: %v", err)
	}
	if _, err := os.Stat(abandonedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Unrelated abandoned storage was not removed: %v", err)
	}
}
