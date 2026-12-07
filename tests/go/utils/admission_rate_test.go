package utils

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomodule/redigo/redis"
	"github.com/google/uuid"
)

func admissionTestRedis(t *testing.T) redis.Conn {
	t.Helper()
	address := os.Getenv("OKURU_TEST_REDIS_ADDR")
	if address == "" {
		t.Skip("set OKURU_TEST_REDIS_ADDR to an isolated Redis")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		t.Fatal("admission tests require an isolated loopback Redis address")
	}
	oldHost, oldPort, oldDB, oldPassword, oldPrefix := REDIS_HOST, REDIS_PORT, REDIS_DB, REDIS_PASSWORD, REDIS_PREFIX
	REDIS_HOST, REDIS_PORT, REDIS_DB, REDIS_PASSWORD = host, port, "0", ""
	REDIS_PREFIX = "admission_test_" + time.Now().Format("150405.000000000") + "_"
	t.Cleanup(func() {
		_ = CloseRedisPool()
		REDIS_HOST, REDIS_PORT, REDIS_DB, REDIS_PASSWORD, REDIS_PREFIX = oldHost, oldPort, oldDB, oldPassword, oldPrefix
	})
	conn, err := redis.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestAdmissionLimitsRemainAtomicAcrossConcurrentClients(t *testing.T) {
	conn := admissionTestRedis(t)
	var accepted, failed atomic.Int32
	var group sync.WaitGroup
	for i := 0; i < 32; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			ok, err := AllowIdentityAction("192.0.2.5", "test_atomic", 3, 20, time.Minute)
			if err != nil {
				failed.Add(1)
			} else if ok {
				accepted.Add(1)
			}
		}()
	}
	group.Wait()
	if failed.Load() != 0 || accepted.Load() != 3 {
		t.Fatalf("accepted=%d failed=%d, want 3 and 0", accepted.Load(), failed.Load())
	}
	keys, err := redis.Strings(conn.Do("KEYS", REDIS_PREFIX+"admission_test_atomic_*"))
	if err != nil || len(keys) != 2 {
		t.Fatalf("counter keys=%v err=%v", keys, err)
	}
	for _, key := range keys {
		if strings.Contains(key, "192.0.2.5") {
			t.Fatal("counter key contains a raw address")
		}
		ttl, err := redis.Int64(conn.Do("PTTL", key))
		if err != nil || ttl <= 0 || ttl > time.Minute.Milliseconds() {
			t.Fatalf("counter TTL=%d err=%v", ttl, err)
		}
	}
}

func TestAdmissionGlobalBudgetAndExpiry(t *testing.T) {
	admissionTestRedis(t)
	for _, identity := range []string{"192.0.2.1", "192.0.2.2"} {
		ok, err := AllowIdentityAction(identity, "test_global", 3, 2, time.Second)
		if err != nil || !ok {
			t.Fatalf("admission denied prematurely: %v %v", ok, err)
		}
	}
	if ok, err := AllowIdentityAction("192.0.2.3", "test_global", 3, 2, time.Second); err != nil || ok {
		t.Fatalf("global budget ignored: %v %v", ok, err)
	}
	time.Sleep(1100 * time.Millisecond)
	if ok, err := AllowIdentityAction("192.0.2.3", "test_global", 3, 2, time.Second); err != nil || !ok {
		t.Fatalf("budget did not expire: %v %v", ok, err)
	}
}

func TestAdmissionChecksDoNotCreateOrDebitCounters(t *testing.T) {
	conn := admissionTestRedis(t)
	request := httptest.NewRequest("POST", "/", nil)
	request.RemoteAddr = "192.0.2.5:12345"

	ok, err := CheckClientAction(request, "test_preview", 2, 2, time.Minute)
	if err != nil || !ok {
		t.Fatal("empty budget check failed", ok, err)
	}
	globalKey := REDIS_PREFIX + "admission_test_preview_global"
	if exists, err := redis.Bool(conn.Do("EXISTS", globalKey)); exists || err != nil {
		t.Fatal("read-only check created a global counter", exists, err)
	}
	if ok, err := AllowClientAction(request, "test_preview", 2, 2, time.Minute); err != nil || !ok {
		t.Fatal("first debit failed", ok, err)
	}
	if ok, err := CheckIdentityAction("192.0.2.5", "test_preview", 2, 2, time.Minute); err != nil || !ok {
		t.Fatal("remaining budget check failed", ok, err)
	}
	if n, err := redis.Int(conn.Do("GET", globalKey)); n != 1 || err != nil {
		t.Fatal("read-only check changed the counter", n, err)
	}
	if ok, err := AllowClientAction(request, "test_preview", 2, 2, time.Minute); err != nil || !ok {
		t.Fatal("second debit failed", ok, err)
	}
	if ok, err := CheckClientAction(request, "test_preview", 2, 2, time.Minute); err != nil || ok {
		t.Fatal("read-only check ignored an exhausted budget", ok, err)
	}
}

func TestAdmissionRejectsUnboundedOrInvalidInputs(t *testing.T) {
	for _, tc := range []struct {
		identity, action string
		per, global      int
		window           time.Duration
	}{
		{"", "test", 1, 1, time.Minute},
		{"client", "test:*", 1, 1, time.Minute},
		{"client", "test", 0, 1, time.Minute},
		{"client", "test", 1, 1, 0},
		{"client", "test", 1, 1, 25 * time.Hour},
	} {
		if ok, err := AllowIdentityAction(tc.identity, tc.action, tc.per, tc.global, tc.window); err == nil || ok {
			t.Fatalf("invalid admission accepted: %+v", tc)
		}
	}
}

func TestAdmissionRejectsCorruptOrPersistentCounters(t *testing.T) {
	conn := admissionTestRedis(t)
	identity := "192.0.2.70"
	digest := sha256.Sum256([]byte(identity))
	key := REDIS_PREFIX + "admission_test_corrupt_" + hex.EncodeToString(digest[:])
	for _, raw := range []string{"not-a-number", "1"} {
		// Both malformed values and numeric keys lacking an expiry must fail
		// closed, without allocating the global counter.
		if _, err := conn.Do("SET", key, raw); err != nil {
			t.Fatal(err)
		}
		if ok, err := CheckIdentityAction(identity, "test_corrupt", 3, 5, time.Minute); err == nil || ok {
			t.Fatalf("read-only check accepted invalid counter %q", raw)
		}
		if ok, err := AllowIdentityAction(identity, "test_corrupt", 3, 5, time.Minute); err == nil || ok {
			t.Fatalf("invalid counter %q was accepted", raw)
		}
		exists, err := redis.Int(conn.Do("EXISTS", REDIS_PREFIX+"admission_test_corrupt_global"))
		if err != nil || exists != 0 {
			t.Fatalf("global counter modified on error: %d, %v", exists, err)
		}
	}
}

func TestAdmissionSharedProxyUsesGlobalBudgetAndIgnoresSpoofedHeaders(t *testing.T) {
	admissionTestRedis(t)
	t.Setenv("OKURU_TRUSTED_PROXY_CIDRS", "")
	for i := 0; i < 4; i++ {
		r := httptest.NewRequest("POST", "/", nil)
		r.RemoteAddr = "127.0.0.1:8000"
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
		ok, err := AllowClientAction(r, "test_shared", 1, 3, time.Minute)
		if err != nil || ok != (i < 3) {
			t.Fatalf("attempt %d: allowed=%v err=%v", i, ok, err)
		}
	}
}

func TestPreparedFileCreationChargesRetriesOnce(t *testing.T) {
	conn, r, m := sessionTestSetup(t)
	t.Setenv("OKURU_FILE_CREATION_BURST", "1")
	ctx := t.Context()
	m.Mode = "multipart"
	id, bearer := uuid.NewString(), newUploadSecret()
	if _, _, err := PrepareFileUploadSession(ctx, r, id, bearer, m); err != nil {
		t.Fatal(err)
	}
	per, global := admissionKeys("1.1.1.1", "file_create")
	global += "_v2"
	t.Cleanup(func() { _, _ = conn.Do("DEL", per, global) })
	var first int64
	for attempt := 0; attempt < 3; attempt++ {
		if err := BeginMultipartAttempt(ctx, id, bearer, 7); err != nil {
			t.Fatal(err)
		}
		if err := BeginUploadPublication(ctx, id, bearer); err != nil {
			t.Fatal(err)
		}
		delay, err := PreparedFileCreationDelay(r, id, bearer)
		if delay != 0 || err != nil {
			t.Fatalf("attempt %d: delay=%v err=%v", attempt, delay, err)
		}
		tat, err := redis.Int64(conn.Do("GET", global))
		if err != nil || (attempt > 0 && tat != first) {
			t.Fatalf("prepared retry spent a second global slot: attempt %d, err=%v", attempt, err)
		}
		first = tat
		if err := RevertUploadPublication(ctx, id, bearer); err != nil {
			t.Fatal(err)
		}
	}
	if delay, err := FileCreationDelay(r); err != nil || delay <= 0 {
		t.Fatal("native uploads should still consume the same budget", delay, err)
	}
	if n, err := redis.Int(conn.Do("GET", per)); err != nil || n != 1 {
		t.Fatal("expected exactly one individual debit", n, err)
	}
}

func TestCreationBudgetsReplenishOnePlaceAndIgnoreLegacyGlobal(t *testing.T) {
	conn := admissionTestRedis(t)
	t.Setenv("OKURU_TRUSTED_PROXY_CIDRS", "")
	for _, tc := range []struct {
		action, env string
		admit       func(*http.Request) (time.Duration, error)
	}{
		{"file_create", "OKURU_FILE_CREATION_", FileCreationDelay},
		{"secret_create", "OKURU_SECRET_CREATION_", SecretCreationDelay},
	} {
		t.Run(tc.action, func(t *testing.T) {
			t.Setenv(tc.env+"BURST", "2")
			t.Setenv(tc.env+"REFILL_SECONDS", "60")
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req.RemoteAddr = "127.0.0.1:1234"
			_, legacy := admissionKeys("shared", tc.action)
			bucket := legacy + "_v2"
			t.Cleanup(func() { _, _ = conn.Do("DEL", legacy, bucket) })
			if _, err := conn.Do("SET", legacy, 400, "EX", 86400); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				if delay, err := tc.admit(req); err != nil || delay != 0 {
					t.Fatalf("initial allowance at %d: delay=%v err=%v", i, delay, err)
				}
			}
			before, err := redis.Int64(conn.Do("GET", bucket))
			if err != nil {
				t.Fatal(err)
			}
			if delay, err := tc.admit(req); err != nil || delay <= 0 || delay > time.Minute {
				t.Fatalf("full bucket recovery: delay=%v err=%v", delay, err)
			}
			after, err := redis.Int64(conn.Do("GET", bucket))
			if err != nil || after != before {
				t.Fatalf("denied admission moved the replenishment time: before=%d after=%d err=%v", before, after, err)
			}
			// Construct the equivalent Redis state after one refill interval.
			if _, err := conn.Do("SET", bucket, before-60_000, "EX", 60); err != nil {
				t.Fatal(err)
			}
			if delay, err := tc.admit(req); err != nil || delay != 0 {
				t.Fatalf("replenished place unavailable: delay=%v err=%v", delay, err)
			}
			if delay, err := tc.admit(req); err != nil || delay <= 0 {
				t.Fatalf("one refill admitted more than one creation: delay=%v err=%v", delay, err)
			}
			keys, err := redis.Strings(conn.Do("KEYS", REDIS_PREFIX+"admission_"+tc.action+"_*"))
			if err != nil || len(keys) != 2 {
				t.Fatalf("shared proxy should create no individual key: %d keys, err=%v", len(keys), err)
			}
		})
	}
}

func TestCreationBudgetRemainsAtomicAcrossWorkers(t *testing.T) {
	conn := admissionTestRedis(t)
	t.Setenv("OKURU_FILE_CREATION_BURST", "3")
	t.Setenv("OKURU_FILE_CREATION_REFILL_SECONDS", "60")
	per, global := admissionKeys("192.0.2.1", "file_create")
	t.Cleanup(func() { _, _ = conn.Do("DEL", per, global+"_v2") })
	var accepted, failed atomic.Int32
	var group sync.WaitGroup
	for i := 0; i < 8; i++ {
		group.Go(func() {
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			delay, err := FileCreationDelay(req)
			if err != nil {
				failed.Add(1)
			} else if delay == 0 {
				accepted.Add(1)
			}
		})
	}
	group.Wait()
	if got, errors := accepted.Load(), failed.Load(); got != 3 || errors != 0 {
		t.Fatalf("accepted=%d errors=%d, want 3 and 0", got, errors)
	}
}

func TestCreationBudgetRejectsInvalidSettingsOrState(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	for _, tc := range []struct{ burst, interval string }{
		{"0", "864"}, {"101", "864"}, {"10", "0"}, {"10", "3601"}, {"100", "865"},
	} {
		t.Run(tc.burst+"/"+tc.interval, func(t *testing.T) {
			t.Setenv("OKURU_FILE_CREATION_BURST", tc.burst)
			t.Setenv("OKURU_FILE_CREATION_REFILL_SECONDS", tc.interval)
			if _, err := FileCreationDelay(req); !errors.Is(err, ErrAdmissionUnavailable) {
				t.Fatalf("invalid settings did not fail closed: %v", err)
			}
		})
	}
	conn := admissionTestRedis(t)
	per, global := admissionKeys("192.0.2.1", "file_create")
	global += "_v2"
	t.Cleanup(func() { _, _ = conn.Do("DEL", per, global) })
	if _, err := conn.Do("SET", global, "invalid", "EX", 60); err != nil {
		t.Fatal(err)
	}
	if _, err := FileCreationDelay(req); !errors.Is(err, ErrAdmissionUnavailable) {
		t.Fatalf("invalid Redis state did not fail closed: %v", err)
	}
	if n, err := redis.Int(conn.Do("EXISTS", per)); err != nil || n != 0 {
		t.Fatal("invalid global state should not debit the client", n, err)
	}
}
