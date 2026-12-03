package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"
)

func TestHTTPTimeoutDefaultsAndOverrides(t *testing.T) {
	for _, name := range []string{"OKURU_HTTP_READ_TIMEOUT", "OKURU_HTTP_WRITE_TIMEOUT", "OKURU_HTTP_IDLE_TIMEOUT", "OKURU_HTTP_TRANSFER_IDLE_TIMEOUT"} {
		t.Setenv(name, "")
	}
	got, err := loadHTTPTimeouts()
	if err != nil {
		t.Fatal(err)
	}
	if got.read != 2*time.Hour || got.write != 2*time.Hour || got.idle != 90*time.Second || got.transferIdle != 2*time.Minute {
		t.Fatalf("unexpected timeout defaults: %+v", got)
	}
	t.Setenv("OKURU_HTTP_READ_TIMEOUT", "3h")
	got, err = loadHTTPTimeouts()
	if err != nil || got.read != 3*time.Hour {
		t.Fatalf("override ignored: %+v %v", got, err)
	}
	for _, invalid := range []string{"0", "-1s", "bad"} {
		t.Setenv("OKURU_HTTP_READ_TIMEOUT", invalid)
		if _, err := loadHTTPTimeouts(); err == nil {
			t.Fatalf("accepted unsafe timeout %q", invalid)
		}
	}
}

type bodyDeadlineRecorder struct {
	*httptest.ResponseRecorder
	readDeadlines []time.Time
	firstResponse time.Time
}

func (w *bodyDeadlineRecorder) SetReadDeadline(deadline time.Time) error {
	w.readDeadlines = append(w.readDeadlines, deadline)
	return nil
}

func (w *bodyDeadlineRecorder) recordResponse() {
	if w.firstResponse.IsZero() {
		w.firstResponse = time.Now()
	}
}

func (w *bodyDeadlineRecorder) WriteHeader(status int) {
	if status >= 200 {
		w.recordResponse()
		w.ResponseRecorder.WriteHeader(status)
	}
}

func (w *bodyDeadlineRecorder) Write(p []byte) (int, error) {
	w.recordResponse()
	return w.ResponseRecorder.Write(p)
}

func (w *bodyDeadlineRecorder) Flush() {
	w.recordResponse()
	w.ResponseRecorder.Flush()
}

func TestHTTP1GuardStopsUnreadBodiesOnFinalResponse(t *testing.T) {
	for _, tt := range []struct {
		name    string
		handler func(*testing.T, http.ResponseWriter, *http.Request)
	}{
		{"status", func(_ *testing.T, w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}},
		{"write", func(_ *testing.T, w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "response")
		}},
		{"flush", func(t *testing.T, w http.ResponseWriter, _ *http.Request) {
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Fatal(err)
			}
		}},
		{"close and return", func(t *testing.T, w http.ResponseWriter, r *http.Request) {
			if err := r.Body.Close(); err != nil {
				t.Fatal(err)
			}
			if w.Header().Get("Connection") != "close" {
				t.Fatal("Handler-side close did not schedule connection closure")
			}
		}},
		{"implicit return", func(*testing.T, http.ResponseWriter, *http.Request) {}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := &bodyDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("ordinary request body"))
			handler := protectHTTP1RequestBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tt.handler(t, w, r)
			}))
			handler.ServeHTTP(w, r)

			if len(w.readDeadlines) == 0 || w.readDeadlines[0].IsZero() || w.readDeadlines[0].After(time.Now()) {
				t.Fatalf("Expected an elapsed transport read deadline, got %v", w.readDeadlines)
			}
			if !w.firstResponse.IsZero() && w.readDeadlines[0].After(w.firstResponse) {
				t.Fatal("The deadline must be set before the response is sent")
			}
			if got := w.Header().Get("Connection"); got != "close" {
				t.Fatalf("Expected Connection: close, got %q", got)
			}
		})
	}
}

func TestHTTP1GuardPreservesFullyReadBodies(t *testing.T) {
	for _, length := range []int64{7, -1} {
		w := &bodyDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		r := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader("content"))
		r.ContentLength = length
		handler := protectHTTP1RequestBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusEarlyHints)
			if got := w.Header().Get("Connection"); got != "" {
				t.Fatalf("Informational status must not close the connection, got %q", got)
			}
			p, err := io.ReadAll(r.Body)
			if err != nil || string(p) != "content" {
				t.Fatalf("Could not read the wrapped body: %q, %v", p, err)
			}
			if err := r.Body.Close(); err != nil {
				t.Fatal(err)
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		handler.ServeHTTP(w, r)
		if len(w.readDeadlines) != 0 || w.Header().Get("Connection") != "" || w.Code != http.StatusNoContent {
			t.Fatalf("Unexpected handling of Content-Length %d: status %d, headers %v, deadlines %v", length, w.Code, w.Header(), w.readDeadlines)
		}
	}
}

func TestHTTP1GuardKeepsConnectionAfterCompleteRequests(t *testing.T) {
	server := httptest.NewServer(protectHTTP1RequestBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := io.ReadAll(r.Body)
		if err != nil || string(p) != "content" {
			http.Error(w, "Unexpected test body", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second

	for i, body := range []io.Reader{
		strings.NewReader("content"),
		// The wrapper hides the length so the client sends a chunked body.
		struct{ io.Reader }{strings.NewReader("content")},
		strings.NewReader("content"),
	} {
		req, err := http.NewRequest(http.MethodPost, server.URL, body)
		if err != nil {
			t.Fatal(err)
		}
		var reused bool
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
		}))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent || resp.Close || reused != (i != 0) {
			t.Fatalf("Request %d did not preserve the connection: status=%d close=%t reused=%t", i, resp.StatusCode, resp.Close, reused)
		}
	}
}

func TestHTTP1GuardSkipsBodylessRequestsAndHTTP2(t *testing.T) {
	h2 := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("content"))
	h2.Proto, h2.ProtoMajor, h2.ProtoMinor = "HTTP/2.0", 2, 0
	for _, r := range []*http.Request{httptest.NewRequest(http.MethodGet, "/", nil), h2} {
		w := &bodyDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		handler := protectHTTP1RequestBody(http.HandlerFunc(func(inner http.ResponseWriter, _ *http.Request) {
			if inner != w {
				t.Fatal("The writer was wrapped outside the HTTP/1 body guard")
			}
			inner.WriteHeader(http.StatusNoContent)
		}))
		handler.ServeHTTP(w, r)
		if len(w.readDeadlines) != 0 || w.Header().Get("Connection") != "" {
			t.Fatalf("An unaffected request received deadlines or close headers: %v, %v", w.readDeadlines, w.Header())
		}
	}
}
