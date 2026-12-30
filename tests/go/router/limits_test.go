package router

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeanphilippe-mh/Okuru/utils"
	"github.com/labstack/echo/v5"
)

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	readDeadlines  []time.Time
	writeDeadlines []time.Time
}

// Protocol and timeout tests inject a no-op lease; separate Redis-backed tests
// exercise the actual multi-process admission and its integration below.
func testRequestLimits(idle, read, write time.Duration) echo.MiddlewareFunc {
	return requestLimitsWithUploadLease(idle, read, write, func(*http.Request, time.Duration) (func(), error) {
		return func() {}, nil
	}, allowTestMultipartStorage)
}

func allowTestMultipartStorage(*http.Request) (bool, error) { return true, nil }

func (r *deadlineRecorder) SetReadDeadline(deadline time.Time) error {
	r.readDeadlines = append(r.readDeadlines, deadline)
	return nil
}

func (r *deadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	r.writeDeadlines = append(r.writeDeadlines, deadline)
	return nil
}

func TestSmallRequestLimitPrecedesLaterMiddleware(t *testing.T) {
	for _, unknownLength := range []bool{false, true} {
		e := echo.New()
		e.Use(testRequestLimits(time.Minute, time.Hour, time.Hour))
		called := false
		e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
			return func(c *echo.Context) error { called = true; return next(c) }
		})
		e.POST("/", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", maxSmallRequestBytes+1)))
		if unknownLength {
			req.ContentLength = -1
		}
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge || called {
			t.Fatalf("unknownLength=%v status=%d later middleware=%v", unknownLength, rec.Code, called)
		}
	}
}

func TestSmallBodyIsPreservedForHandler(t *testing.T) {
	e := echo.New()
	e.Use(testRequestLimits(time.Minute, time.Hour, time.Hour))
	e.POST("/api/v2/secrets", func(c *echo.Context) error {
		body, err := io.ReadAll(c.Request().Body)
		if err != nil {
			return err
		}
		return c.String(http.StatusOK, string(body))
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v2/secrets", strings.NewReader(`{"password":"secret"}`))
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"password":"secret"}` {
		t.Fatalf("request was changed: status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestSmallBodyAdmissionRejectsInvalidTrustedForwarding(t *testing.T) {
	t.Setenv("OKURU_TRUSTED_PROXY_CIDRS", "127.0.0.1/32")
	e := echo.New()
	e.Use(testRequestLimits(time.Minute, time.Hour, time.Hour))
	e.POST("/submit", func(c *echo.Context) error { return c.NoContent(http.StatusNoContent) })

	for _, tc := range []struct {
		address string
		status  int
	}{
		{"unavailable", http.StatusBadRequest},
		{"203.0.113.8", http.StatusNoContent},
	} {
		req := httptest.NewRequest(http.MethodPost, "/submit", strings.NewReader("message=example"))
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("X-Forwarded-For", tc.address)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("forwarding %q returned status %d, want %d", tc.address, rec.Code, tc.status)
		}
	}
}

func TestSmallBodyCapacityLeavesShortRoutesAvailable(t *testing.T) {
	e := echo.New()
	e.Use(testRequestLimits(time.Minute, time.Hour, time.Hour))
	e.GET("/preview", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })
	e.POST("/submit", func(c *echo.Context) error { return c.NoContent(http.StatusCreated) })
	capacityRequest := httptest.NewRequest(http.MethodPost, "/submit", nil)
	capacityRequest.RemoteAddr = "127.0.0.1:1234"
	for range maxConcurrentSmallReads {
		release, err := smallBodyReads.TryAcquire(capacityRequest, "")
		if err != nil || release == nil {
			t.Fatalf("could not reserve small-body capacity: %v", err)
		}
		defer release()
	}

	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/preview", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("preview unavailable at capacity: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/submit", strings.NewReader("message=example")))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" || rec.Header().Get("Connection") != "" {
		t.Fatalf("unexpected small-body admission result: %d %v", rec.Code, rec.Header())
	}
}

func TestMultipartUploadKeepsLargerBodyAllowance(t *testing.T) {
	oldFolder := utils.FILEFOLDER
	utils.FILEFOLDER = t.TempDir()
	t.Cleanup(func() { utils.FILEFOLDER = oldFolder })
	e := echo.New()
	e.Use(testRequestLimits(time.Minute, time.Hour, time.Hour))
	e.POST("/file", func(c *echo.Context) error {
		data, err := io.ReadAll(c.Request().Body)
		if err != nil {
			return err
		}
		if len(data) != maxSmallRequestBytes+1 {
			t.Fatalf("body truncated: %d", len(data))
		}
		return c.NoContent(http.StatusOK)
	})
	req := httptest.NewRequest(http.MethodPost, "/file", strings.NewReader(strings.Repeat("x", maxSmallRequestBytes+1)))
	req.Header.Set(echo.HeaderContentType, "multipart/form-data; boundary=test")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload rejected: %d", rec.Code)
	}
}

func TestUploadConcurrencyIsBounded(t *testing.T) {
	oldFolder := utils.FILEFOLDER
	utils.FILEFOLDER = t.TempDir()
	t.Cleanup(func() { utils.FILEFOLDER = oldFolder })
	e := echo.New()
	e.Use(testRequestLimits(time.Minute, time.Hour, time.Hour))
	started := make(chan struct{}, maxConcurrentUploads)
	release := make(chan struct{})
	var wg sync.WaitGroup
	e.POST("/file", func(c *echo.Context) error {
		started <- struct{}{}
		<-release
		return c.NoContent(http.StatusOK)
	})
	for i := 0; i < maxConcurrentUploads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/file", strings.NewReader("--test--\r\n"))
			req.Header.Set(echo.HeaderContentType, "multipart/form-data; boundary=test")
			e.ServeHTTP(httptest.NewRecorder(), req)
		}()
	}
	for i := 0; i < maxConcurrentUploads; i++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			close(release)
			wg.Wait()
			t.Fatal("upload did not start")
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/file", strings.NewReader("--test--\r\n"))
	req.Header.Set(echo.HeaderContentType, "multipart/form-data; boundary=test")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	close(release)
	wg.Wait()
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unexpected status: %d", rec.Code)
	}
}

func TestUploadLeaseAdmissionFailsClosed(t *testing.T) {
	for _, tt := range []struct {
		name   string
		err    error
		status int
	}{
		{"busy", ErrUploadLeaseBusy, http.StatusTooManyRequests},
		{"unavailable", errors.New("simulated outage"), http.StatusServiceUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := echo.New()
			e.Use(requestLimitsWithUploadLease(time.Minute, time.Hour, time.Hour, func(*http.Request, time.Duration) (func(), error) {
				return nil, tt.err
			}, allowTestMultipartStorage))
			called := false
			e.POST("/file", func(c *echo.Context) error { called = true; return c.NoContent(http.StatusOK) })
			req := httptest.NewRequest(http.MethodPost, "/file", strings.NewReader("--test--\r\n"))
			req.Header.Set(echo.HeaderContentType, "multipart/form-data; boundary=test")
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			if rec.Code != tt.status || called {
				t.Fatalf("status=%d called=%v", rec.Code, called)
			}
		})
	}
}

func TestUploadLeaseIsEnforcedByRequestMiddleware(t *testing.T) {
	configureLeaseTestRedis(t)
	oldFolder := utils.FILEFOLDER
	utils.FILEFOLDER = t.TempDir()
	t.Cleanup(func() { utils.FILEFOLDER = oldFolder })
	r := httptest.NewRequest(http.MethodPost, "/file", strings.NewReader("--test--\r\n"))
	r.RemoteAddr = "192.0.2.9:1234"
	r.Header.Set(echo.HeaderContentType, "multipart/form-data; boundary=test")
	release, err := acquireUploadLease(r, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	e := echo.New()
	e.Use(requestLimits(time.Minute, time.Hour, time.Hour))
	e.POST("/file", func(c *echo.Context) error { return c.NoContent(http.StatusNoContent) })
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, r)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("same client should be limited, got %d", rec.Code)
	}
	release()
	r2 := httptest.NewRequest(http.MethodPost, "/file", strings.NewReader("--test--\r\n"))
	r2.RemoteAddr = "192.0.2.9:1235"
	r2.Header.Set(echo.HeaderContentType, "multipart/form-data; boundary=test")
	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, r2)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("released client should be accepted, got %d", rec.Code)
	}
}

func TestUploadQuotaRejectsBeforeStaging(t *testing.T) {
	oldFolder := utils.FILEFOLDER
	utils.FILEFOLDER = t.TempDir()
	t.Cleanup(func() { utils.FILEFOLDER = oldFolder })
	t.Setenv("OKURU_STORAGE_QUOTA_BYTES", "1")
	e := echo.New()
	e.Use(testRequestLimits(time.Minute, time.Hour, time.Hour), secureMultipart)
	called := false
	e.POST("/file", func(c *echo.Context) error { called = true; return c.NoContent(http.StatusOK) })
	body, contentType := makeMultipartBody(t, "test-token", 1)
	req := httptest.NewRequest(http.MethodPost, "/file", body)
	req.Header.Set(echo.HeaderContentType, contentType)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusInsufficientStorage || called {
		t.Fatalf("quota status=%d, handler called=%v", rec.Code, called)
	}
	entries, err := os.ReadDir(utils.FILEFOLDER)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".okuru-multipart-") {
			t.Fatalf("Quota denial created a staging directory: %s", entry.Name())
		}
	}
}

func TestInvalidMultipartSkipsStorageAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, contentType, body string
		wantLeases              int
	}{
		{name: "missing boundary", contentType: "multipart/form-data", body: "invalid"},
		{name: "invalid boundary", contentType: `multipart/form-data; boundary="invalid@delimiter"`, body: "invalid"},
		{name: "empty body", contentType: "multipart/form-data; boundary=test"},
		{name: "incomplete form", contentType: "multipart/form-data; boundary=test", body: "incomplete", wantLeases: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leases := 0
			e := echo.New()
			e.Use(requestLimitsWithUploadLease(time.Minute, time.Hour, time.Hour, func(*http.Request, time.Duration) (func(), error) {
				leases++
				return func() {}, nil
			}, func(*http.Request) (bool, error) {
				t.Fatal("Invalid multipart input reached storage admission")
				return false, nil
			}), secureMultipart)
			e.POST("/file", func(*echo.Context) error {
				t.Fatal("Invalid multipart input reached the upload handler")
				return nil
			})
			req := httptest.NewRequest(http.MethodPost, "/file", strings.NewReader(tc.body))
			req.Header.Set(echo.HeaderContentType, tc.contentType)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || leases != tc.wantLeases {
				t.Fatalf("Status = %d, leases = %d. Want %d, %d", rec.Code, leases, http.StatusBadRequest, tc.wantLeases)
			}
		})
	}
}

func TestMultipartStorageAdmissionRefusalSkipsFilesystem(t *testing.T) {
	oldFolder := utils.FILEFOLDER
	utils.FILEFOLDER = t.TempDir()
	t.Cleanup(func() { utils.FILEFOLDER = oldFolder })
	for _, tc := range []struct {
		name   string
		err    error
		status int
	}{
		{name: "budget exhausted", status: http.StatusTooManyRequests},
		{name: "budget unavailable", err: errors.New("simulated outage"), status: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := echo.New()
			e.Use(requestLimitsWithUploadLease(time.Minute, time.Hour, time.Hour, func(*http.Request, time.Duration) (func(), error) {
				return func() {}, nil
			}, func(*http.Request) (bool, error) {
				return false, tc.err
			}), secureMultipart)
			e.POST("/file", func(*echo.Context) error {
				t.Fatal("Refused multipart input reached the upload handler")
				return nil
			})
			body, contentType := makeMultipartBody(t, "test-token", 1)
			req := httptest.NewRequest(http.MethodPost, "/file", body)
			req.Header.Set(echo.HeaderContentType, contentType)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("Status = %d. Want %d", rec.Code, tc.status)
			}
			if tc.status == http.StatusTooManyRequests && rec.Header().Get(echo.HeaderRetryAfter) == "" {
				t.Fatal("Rate-limited response lacks Retry-After")
			}
			entries, err := os.ReadDir(utils.FILEFOLDER)
			if err != nil || len(entries) != 0 {
				t.Fatalf("Refused request wrote to upload storage: %v, %v", entries, err)
			}
		})
	}
}

func TestIdleDeadlineNeverExtendsAbsoluteDeadline(t *testing.T) {
	absolute := time.Now().Add(time.Second)
	b := idleDeadlineBody{timeout: time.Hour, absolute: absolute}
	w := idleDeadlineWriter{timeout: time.Hour, absolute: absolute}
	if !b.deadline().Equal(absolute) || !w.deadline().Equal(absolute) {
		t.Fatal("idle timeout extended the absolute deadline")
	}
}

func TestUploadRateDeadlineUsesCumulativeProgress(t *testing.T) {
	start := time.Now().Add(-2 * time.Second)
	b := idleDeadlineBody{
		timeout:   time.Hour,
		absolute:  time.Now().Add(time.Hour),
		rateStart: start,
		rateGrace: time.Second,
		minRate:   1024,
	}
	if got := b.deadline(); got.After(time.Now()) {
		t.Fatalf("zero progress received an extended deadline: %v", got)
	}
	b.bytesRead = 4096
	want := start.Add(5 * time.Second)
	if got := b.deadline(); !got.Equal(want) {
		t.Fatalf("rate deadline = %v, want %v", got, want)
	}
	b.absolute = start.Add(3 * time.Second)
	if got := b.deadline(); !got.Equal(b.absolute) {
		t.Fatalf("rate deadline exceeded absolute deadline: %v", got)
	}
}

func TestUploadRateDeadlineStopsTricklingBody(t *testing.T) {
	result := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		body := &idleDeadlineBody{
			ReadCloser: r.Body,
			controller: http.NewResponseController(w),
			timeout:    5 * time.Second,
			absolute:   start.Add(5 * time.Second),
			rateStart:  start,
			rateGrace:  100 * time.Millisecond,
			minRate:    1024,
		}
		_, err := io.Copy(io.Discard, body)
		result <- err
		w.WriteHeader(http.StatusRequestTimeout)
	}))
	defer server.Close()
	reader, writer := io.Pipe()
	defer writer.Close()
	req, err := http.NewRequest(http.MethodPost, server.URL, reader)
	if err != nil {
		t.Fatal(err)
	}
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		response, requestErr := server.Client().Do(req)
		if requestErr == nil {
			_ = response.Body.Close()
		}
	}()
	go func() { _, _ = writer.Write([]byte("x")) }()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("trickling upload unexpectedly finished without timeout")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("trickling upload was not stopped by its rate deadline")
	}
	_ = writer.Close()
	<-clientDone
}

func TestRejectedBodyHasReadDeadlineBeforeAnyRead(t *testing.T) {
	e := echo.New()
	e.Use(testRequestLimits(time.Minute, time.Hour, time.Hour))
	e.POST("/", func(c *echo.Context) error { t.Fatal("handler should not run"); return nil })
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", maxSmallRequestBytes+1)))
	rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || len(rec.readDeadlines) == 0 || rec.readDeadlines[0].IsZero() {
		t.Fatalf("body rejection did not retain a read deadline: status=%d deadlines=%v", rec.Code, rec.readDeadlines)
	}
}

func TestCompletedBodyClearsItsReadDeadline(t *testing.T) {
	e := echo.New()
	e.Use(testRequestLimits(time.Minute, time.Hour, time.Hour))
	e.POST("/", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("field=value"))
	rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || len(rec.readDeadlines) < 2 || !rec.readDeadlines[len(rec.readDeadlines)-1].IsZero() {
		t.Fatalf("finished body retained a deadline: status=%d deadlines=%v", rec.Code, rec.readDeadlines)
	}
}
func TestUploadWorkUsesLocalAdmissionBeforeRedis(t *testing.T) {
	for _, path := range []string{preparedFilePath, "/api/v2/uploads/session/files/0", "/api/v2/uploads/session/complete"} {
		t.Run(path, func(t *testing.T) {
			e := echo.New()
			calls := 0
			e.Use(requestLimitsWithUploadLease(time.Minute, time.Hour, time.Hour, func(*http.Request, time.Duration) (func(), error) {
				calls++
				return func() {}, nil
			}, nil))
			handler := func(c *echo.Context) error { return c.NoContent(http.StatusNoContent) }
			e.POST(preparedFilePath, handler)
			e.PATCH(tusResource, handler)
			e.POST(uploadCompletePath, handler)
			request := func() *httptest.ResponseRecorder {
				var r *http.Request
				switch path {
				case preparedFilePath:
					r = httptest.NewRequest(http.MethodPost, path, strings.NewReader("multipart bytes"))
					r.Header.Set(echo.HeaderContentType, "multipart/form-data; boundary=b")
				case "/api/v2/uploads/session/files/0":
					r = httptest.NewRequest(http.MethodPatch, path, strings.NewReader("fragment bytes"))
				default:
					r = httptest.NewRequest(http.MethodPost, path, nil)
				}
				rec := httptest.NewRecorder()
				e.ServeHTTP(rec, r)
				return rec
			}
			for range cap(uploadSlots) {
				uploadSlots <- struct{}{}
			}
			rec := request()
			for range cap(uploadSlots) {
				<-uploadSlots
			}
			if rec.Code != http.StatusServiceUnavailable || calls != 0 {
				t.Fatalf("Busy upload performed Redis admission: status=%d calls=%d", rec.Code, calls)
			}
			if rec := request(); rec.Code != http.StatusNoContent || calls != 1 {
				t.Fatalf("Upload did not obtain a lease: status=%d calls=%d", rec.Code, calls)
			}
		})
	}
}
