package main

import (
	"io"
	"net/http"
	"time"
)

// protectHTTP1RequestBody must run before readiness checks and all routing.
// net/http keeps the original body and may drain it on the first write or on
// handler return, even after a middleware replaces r.Body.
func protectHTTP1RequestBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 || r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}

		response := &http1BodyResponse{ResponseWriter: w}
		r.Body = &http1TrackedBody{ReadCloser: r.Body, response: response}
		defer response.beforeFinalResponse()
		next.ServeHTTP(response, r)
	})
}

type http1TrackedBody struct {
	io.ReadCloser
	response *http1BodyResponse
}

func (b *http1TrackedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.response.bodyComplete = true
	}
	return n, err
}

func (b *http1TrackedBody) Close() error {
	b.response.stopUnreadBody()
	return b.ReadCloser.Close()
}

type http1BodyResponse struct {
	http.ResponseWriter
	bodyComplete bool
	final        bool
}

func (w *http1BodyResponse) stopUnreadBody() {
	if w.bodyComplete || w.final {
		return
	}
	// Connection: close skips the pre-write drain. An expired read deadline
	// also prevents the original body from blocking during final cleanup.
	w.Header().Set("Connection", "close")
	_ = http.NewResponseController(w.ResponseWriter).SetReadDeadline(time.Now())
}

func (w *http1BodyResponse) beforeFinalResponse() {
	w.stopUnreadBody()
	w.final = true
}

func (w *http1BodyResponse) WriteHeader(status int) {
	if status >= 200 || status == http.StatusSwitchingProtocols {
		w.beforeFinalResponse()
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *http1BodyResponse) Write(p []byte) (int, error) {
	w.beforeFinalResponse()
	return w.ResponseWriter.Write(p)
}

func (w *http1BodyResponse) Flush() {
	_ = w.FlushError()
}

func (w *http1BodyResponse) FlushError() error {
	w.beforeFinalResponse()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *http1BodyResponse) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
