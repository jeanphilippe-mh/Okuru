package controllers

import (
	"bytes"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gomodule/redigo/redis"
	u "github.com/jeanphilippe-mh/Okuru/utils"
	"github.com/labstack/echo/v5"
)

func TestDownloadRejectsUnsupportedMetadataBeforeReservingView(t *testing.T) {
	conn := configureCompatibilityRedis(t)
	e, token, _, _ := resumeFixture(t, conn, u.ArchiveFormatAgeHybrid, false)
	id, _, _ := u.ParseToken(token)
	key := u.REDIS_PREFIX + "file_" + id
	for _, format := range []string{"", "age-v1", "unknown-v99"} {
		if _, err := conn.Do("HSET", key, "archive_format", format); err != nil {
			t.Fatal(err)
		}
		rec, err := downloadCompatibilityFile(t, e, token, "")
		if err != nil || rec.Code != http.StatusNotFound {
			t.Fatalf("unsupported format %q: %d %v", format, rec.Code, err)
		}
		if used, err := redis.Int(conn.Do("HGET", key, "views_count")); err != nil || used != 0 {
			t.Fatal("unsupported archive consumed a view")
		}
	}
}

func TestDedicatedResumeRejectsClassicArchiveMetadataWithoutChangingSession(t *testing.T) {
	conn := configureCompatibilityRedis(t)
	e, token, _, plain := resumeFixture(t, conn, u.ArchiveFormatAgeHybrid, false)
	cookie, prefix, etag := interruptedSession(t, conn, e, token, 11)
	id, _ := finalizationArchive(t, token)
	fileKey := u.REDIS_PREFIX + "file_" + id
	sessionKey := u.REDIS_PREFIX + "download_session_" + id + "_" + downloadSessionDigest(cookie.Value)
	before, err := redis.StringMap(conn.Do("HGETALL", sessionKey))
	if err != nil || before["session_version"] != "3" {
		t.Fatalf("dedicated session unavailable: %v", err)
	}
	deadline, err := redis.Int64(conn.Do("PEXPIRETIME", sessionKey))
	if err != nil || deadline <= 0 {
		t.Fatalf("session expiration unavailable: %d %v", deadline, err)
	}

	// Simulate the retired parent format while retaining the authenticated session.
	if _, err := conn.Do("HSET", fileKey, "archive_format", "age-x25519-v1"); err != nil {
		t.Fatal(err)
	}
	const validRange = "bytes=11-"
	for _, value := range []string{validRange, "bytes=1-a"} {
		rec, err := getResume(e, token, cookie, value, etag)
		if err != nil || rec.Code != http.StatusNotFound || rec.Body.Len() != 0 ||
			rec.Header().Get("Content-Range") != "" || rec.Header().Get("ETag") != "" {
			t.Fatalf("retired archive range %q: status=%d range=%q bytes=%d error=%v", value, rec.Code, rec.Header().Get("Content-Range"), rec.Body.Len(), err)
		}
	}
	after, err := redis.StringMap(conn.Do("HGETALL", sessionKey))
	if err != nil || !maps.Equal(before, after) {
		t.Fatalf("retired archive changed session fields: %v", err)
	}
	if expiry, err := redis.Int64(conn.Do("PEXPIRETIME", sessionKey)); err != nil || expiry != deadline {
		t.Fatalf("retired archive changed session expiration from %d to %d: %v", deadline, expiry, err)
	}
	if views, err := redis.Int(conn.Do("HGET", fileKey, "views_count")); err != nil || views != 1 {
		t.Fatalf("retired archive changed views: %d %v", views, err)
	}

	if _, err := conn.Do("HSET", fileKey, "archive_format", u.ArchiveFormatAgeHybrid); err != nil {
		t.Fatal(err)
	}
	rec, err := getResume(e, token, cookie, validRange, etag)
	if err != nil || rec.Code != http.StatusPartialContent || rec.Header().Get("ETag") != etag ||
		!bytes.Equal(append(prefix, rec.Body.Bytes()...), plain) {
		t.Fatalf("restored hybrid archive did not resume: status=%d error=%v", rec.Code, err)
	}
}

func TestArchiveAdmissionRejectsInvalidTrustedForwarding(t *testing.T) {
	t.Setenv("OKURU_TRUSTED_PROXY_CIDRS", "127.0.0.1/32")
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "unavailable")

	release, err := admitArchiveDownload(e.NewContext(req, httptest.NewRecorder()), "archive.zip")
	fault, ok := errors.AsType[*echo.HTTPError](err)
	if release != nil || !ok || fault.Code != http.StatusBadRequest {
		t.Fatalf("unexpected archive admission result: %v", err)
	}
}

func TestArchiveCapacityPreservesViewsAndContinuation(t *testing.T) {
	conn := configureCompatibilityRedis(t)
	e, token, _, plain := resumeFixture(t, conn, u.ArchiveFormatAgeHybrid, false)
	id, _, err := u.ParseToken(token)
	if err != nil {
		t.Fatal(err)
	}
	capacityRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	capacityRequest.RemoteAddr = "127.0.0.1:1234"
	archiveName, err := archiveNameFromToken(token)
	if err != nil {
		t.Fatal(err)
	}
	reserveArchive := func() func() {
		t.Helper()
		var releases []func()
		for range maxDownloadsPerArchive {
			release, err := archiveDownloads.TryAcquire(capacityRequest, archiveName)
			if err != nil || release == nil {
				t.Fatalf("could not reserve download capacity: %v", err)
			}
			releases = append(releases, release)
		}
		return func() {
			for _, release := range releases {
				release()
			}
		}
	}

	release := reserveArchive()
	post, postErr := postDownload(t, e, token, "")
	release()
	if fault, found := errors.AsType[*echo.HTTPError](postErr); !found || fault.Code != http.StatusServiceUnavailable || post.Header().Get("Retry-After") != "1" {
		t.Fatalf("download authorization at capacity: %v %v", postErr, post.Header())
	}
	fileKey := u.REDIS_PREFIX + "file_" + id
	if views, err := redis.Int(conn.Do("HGET", fileKey, "views_count")); err != nil || views != 0 {
		t.Fatalf("rejected authorization recorded a view: %d %v", views, err)
	}

	cookie, _, etag := interruptedSession(t, conn, e, token, 5)
	release = reserveArchive()
	refused, _ := getResume(e, token, cookie, "bytes=5-", etag)
	release()
	if refused.Code != http.StatusServiceUnavailable || refused.Header().Get("Retry-After") != "1" {
		t.Fatalf("continuation at capacity: %d %v", refused.Code, refused.Header())
	}
	sessionKey := u.REDIS_PREFIX + "download_session_" + id + "_" + downloadSessionDigest(cookie.Value)
	if requests, err := redis.Int(conn.Do("HGET", sessionKey, "requests")); err != nil || requests != 0 {
		t.Fatalf("rejected continuation consumed a request: %d %v", requests, err)
	}
	resumed, err := getResume(e, token, cookie, "bytes=5-", etag)
	if err != nil || resumed.Code != http.StatusPartialContent || !bytes.Equal(resumed.Body.Bytes(), plain[5:]) {
		t.Fatalf("continuation after capacity returned: %d %v", resumed.Code, err)
	}
}
