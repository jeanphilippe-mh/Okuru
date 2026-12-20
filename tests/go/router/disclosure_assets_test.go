package router

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/labstack/echo/v5"
)

func TestSignedDisclosureAndPublicKeyAreServed(t *testing.T) {
	public, err := filepath.Abs("../public")
	if err != nil {
		t.Fatal(err)
	}
	signed, err := os.ReadFile(filepath.Join(public, ".well-known", "security.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(signed, []byte("-----BEGIN PGP SIGNED MESSAGE-----")) {
		t.Fatal("The disclosure file must retain its cleartext signature")
	}
	var keyURL *url.URL
	for line := range strings.SplitSeq(string(signed), "\n") {
		if value, ok := strings.CutPrefix(line, "Encryption: "); ok {
			keyURL, err = url.Parse(strings.TrimSpace(value))
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if keyURL == nil || keyURL.Scheme != "https" || !strings.HasPrefix(keyURL.Path, "/.well-known/publickey.") {
		t.Fatal("The disclosure file must link to the public OpenPGP key")
	}
	key, err := os.ReadFile(filepath.Join(public, ".well-known", filepath.Base(keyURL.Path)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(key, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
		t.Fatal("The linked asset must be an armored public key")
	}
	e := echo.New()
	e.Use(publicAssets(public))
	for _, tc := range []struct {
		name, path string
		want       []byte
	}{
		{"signed disclosure", "/.well-known/security.txt", signed},
		{"public key from signed URL", keyURL.EscapedPath(), key},
		{"public key with literal at sign", keyURL.Path, key},
	} {
		t.Run(tc.name, func(t *testing.T) {
			get := httptest.NewRecorder()
			e.ServeHTTP(get, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if get.Code != http.StatusOK || !bytes.Equal(get.Body.Bytes(), tc.want) {
				t.Fatalf("GET %s returned HTTP %d and %d bytes", tc.path, get.Code, get.Body.Len())
			}
			head := httptest.NewRecorder()
			e.ServeHTTP(head, httptest.NewRequest(http.MethodHead, tc.path, nil))
			if head.Code != http.StatusOK || head.Body.Len() != 0 ||
				head.Header().Get("Content-Length") != get.Header().Get("Content-Length") {
				t.Fatalf("HEAD %s returned HTTP %d and %d bytes", tc.path, head.Code, head.Body.Len())
			}
		})
	}
}
