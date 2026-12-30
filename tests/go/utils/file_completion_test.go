package utils

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/gomodule/redigo/redis"
	"github.com/google/uuid"
	"github.com/jeanphilippe-mh/Okuru/models"
)

func TestDownloadCapacityRefusalRestoresTheReservedView(t *testing.T) {
	admin := cleanupTest(t)
	link, httpErr := SetFile(archiveTestIdentity(t), 60, 2, false, false, "", ArchiveFormatAgeHybrid)
	if httpErr != nil {
		t.Fatal(httpErr)
	}
	count, err := redis.Int64(admin.Do("DBSIZE"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OKURU_REDIS_SECRET_MAX_KEYS", strconv.FormatInt(count, 10))
	file := &models.File{FileKey: link}
	claim, httpErr := ClaimFileDownload(file)
	if httpErr != nil {
		t.Fatal(httpErr)
	}
	t.Cleanup(func() { _ = ReleaseFileDownloadClaim(claim) })
	etag := "\"" + strings.Repeat("a", 64) + "\""
	if cookie, _, err := CreateClaimedDownloadSession(file, "fixture-secret", 10, claim, etag); cookie != "" || !errors.Is(err, ErrRedisSecretCapacity) {
		t.Fatalf("Claimed download admitted at capacity: %v", err)
	}
	if _, _, err := CreateDownloadSession(file, "fixture-secret", 10); !errors.Is(err, ErrRedisSecretCapacity) {
		t.Fatalf("Legacy download constructor did not enforce capacity: %v", err)
	}
	if err := ReleaseFileDownloadClaim(claim); err != nil {
		t.Fatal(err)
	}
	if httpErr := GetFile(file); httpErr != nil || file.Views != 2 {
		t.Fatalf("The existing share lost a view: views=%d, error=%v", file.Views, httpErr)
	}
	if n, err := redis.Int64(admin.Do("DBSIZE")); err != nil || n != count {
		t.Fatalf("A download record was added at capacity: count=%d, error=%v", n, err)
	}
	t.Setenv("OKURU_REDIS_SECRET_MAX_KEYS", strconv.FormatInt(count+1, 10))
	retry, httpErr := ClaimFileDownload(file)
	if httpErr != nil {
		t.Fatal(httpErr)
	}
	t.Cleanup(func() { _ = ReleaseFileDownloadClaim(retry) })
	if cookie, _, err := CreateClaimedDownloadSession(file, "fixture-secret", 10, retry, etag); cookie == "" || err != nil {
		t.Fatalf("Download was unavailable once capacity returned: %v", err)
	}
}

func startClaimForCompletionTest(t *testing.T, file *models.File, claim *FileDownloadClaim, etag string) (string, *DownloadSession) {
	t.Helper()
	cookie, _, err := CreateClaimedDownloadSession(file, "test-password", 10, claim, etag)
	if err != nil {
		t.Fatal(err)
	}
	_, tracker, httpErr := StartTrackedFileDownload(file, cookie)
	if httpErr != nil {
		t.Fatal(httpErr)
	}
	return cookie, tracker
}

// An ACL denial for the linked password must not partially delete the file
// record or its encrypted archive. Normal reconciliation retries after access
// is restored, without weakening the production Redis user's privileges.
func TestCompletedCleanupACLFailurePreservesRelatedRecordsAndRetries(t *testing.T) {
	admin := cleanupTest(t)
	secretLink, httpErr := SetPassword("test-password", 60, 1, false)
	if httpErr != nil {
		t.Fatal(httpErr)
	}
	secretID := strings.Split(secretLink, TOKEN_SEPARATOR)[0]
	fileLink, httpErr := SetFile("test-password", 60, 1, false, true, secretID, ArchiveFormatAgeUserPassword)
	if httpErr != nil {
		t.Fatal(httpErr)
	}
	fileID := strings.Split(fileLink, TOKEN_SEPARATOR)[0]
	path := cleanupArchive(t, fileID)
	f := &models.File{FileKey: fileLink}
	claim, httpErr := ClaimFileDownload(f)
	if httpErr != nil {
		t.Fatal(httpErr)
	}
	defer ReleaseFileDownloadClaim(claim)
	etag := `"` + strings.Repeat("a", 64) + `"`
	cookie, tracker := startClaimForCompletionTest(t, f, claim, etag)
	fileKey := REDIS_PREFIX + "file_" + fileID
	secretKey := REDIS_PREFIX + secretID
	sessionKey := downloadSessionKey(fileID, cookie)
	username := "okuru_finish_acl_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Do("ACL", "SETUSER", username, "on", ">temporary-test-password", "~"+fileKey, "~"+sessionKey, "+@all"); err != nil {
		t.Fatal(err)
	}
	defer admin.Do("ACL", "DELUSER", username)
	originalDial := redisDialContext
	defer func() { CloseRedisPool(); redisDialContext = originalDial }()
	CloseRedisPool()
	redisDialContext = func(ctx context.Context, network, address string, options ...redis.DialOption) (redis.Conn, error) {
		options = append(options, redis.DialUsername(username), redis.DialPassword("temporary-test-password"))
		return redis.DialContext(ctx, network, address, options...)
	}
	if err := RecordDownloadProgress(tracker, 0, 10, true, true); err == nil {
		t.Fatal("restricted finalization succeeded")
	}
	for _, key := range []string{fileKey, secretKey, sessionKey} {
		if n, err := redis.Int(admin.Do("EXISTS", key)); err != nil || n != 1 {
			t.Fatalf("metadata lost after denied finalization: %d %v", n, err)
		}
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("archive lost after denied finalization: %v", err)
	}
	CloseRedisPool()
	redisDialContext = originalDial
	if err := CleanupExpiredArchives(context.Background()); err != nil {
		t.Fatalf("reconciliation failed after ACL repair: %v", err)
	}
	for _, key := range []string{fileKey, secretKey, sessionKey} {
		if n, err := redis.Int(admin.Do("EXISTS", key)); err != nil || n != 0 {
			t.Fatalf("metadata retained after retry: %d %v", n, err)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("archive retained after authorized retry")
	}
}

// Dry-run suppresses reconciliation but does not alter the explicit
// finalization performed in response to a successfully completed download.
func TestCompletedCleanupDryRunDoesNotMutateDuringReconciliation(t *testing.T) {
	c := cleanupTest(t)
	fileLink, httpErr := SetFile(archiveTestIdentity(t), 60, 1, false, false, "", ArchiveFormatAgeHybrid)
	if httpErr != nil {
		t.Fatal(httpErr)
	}
	fileID := strings.Split(fileLink, TOKEN_SEPARATOR)[0]
	path := cleanupArchive(t, fileID)
	f := &models.File{FileKey: fileLink}
	claim, httpErr := ClaimFileDownload(f)
	if httpErr != nil {
		t.Fatal(httpErr)
	}
	defer ReleaseFileDownloadClaim(claim)
	etag := `"` + strings.Repeat("a", 64) + `"`
	_, tracker := startClaimForCompletionTest(t, f, claim, etag)
	// Simulate a completed response awaiting a previous interrupted session.
	other := "pending_" + strings.Repeat("b", 32)
	if _, err := c.Do("HSET", tracker.fileKey, other, "1"); err != nil {
		t.Fatal(err)
	}
	if err := RecordDownloadProgress(tracker, 0, 10, true, true); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do("HDEL", tracker.fileKey, other); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OKURU_CLEANUP_DRY_RUN", "true")
	if err := CleanupExpiredArchives(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("dry-run removed archive: %v", err)
	}
	if n, err := redis.Int(c.Do("EXISTS", tracker.fileKey)); err != nil || n != 1 {
		t.Fatalf("dry-run removed metadata: %d %v", n, err)
	}
	t.Setenv("OKURU_CLEANUP_DRY_RUN", "false")
	if err := CleanupExpiredArchives(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("archive retained after dry-run disabled")
	}
}

func TestSuccessfulDownloadFinalizationRemainsActiveDuringDryRun(t *testing.T) {
	cleanupTest(t)
	t.Setenv("OKURU_CLEANUP_DRY_RUN", "true")
	fileLink, httpErr := SetFile(archiveTestIdentity(t), 60, 1, false, false, "", ArchiveFormatAgeHybrid)
	if httpErr != nil {
		t.Fatal(httpErr)
	}
	fileID := strings.Split(fileLink, TOKEN_SEPARATOR)[0]
	path := cleanupArchive(t, fileID)
	f := &models.File{FileKey: fileLink}
	claim, httpErr := ClaimFileDownload(f)
	if httpErr != nil {
		t.Fatal(httpErr)
	}
	defer ReleaseFileDownloadClaim(claim)
	etag := `"` + strings.Repeat("a", 64) + `"`
	_, tracker := startClaimForCompletionTest(t, f, claim, etag)
	if err := RecordDownloadProgress(tracker, 0, 10, true, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("completed download was not finalized")
	}
}
