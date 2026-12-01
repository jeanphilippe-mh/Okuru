package utils

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"testing"

	"filippo.io/age"
	"github.com/gomodule/redigo/redis"
	"github.com/google/uuid"
	"github.com/jeanphilippe-mh/Okuru/models"
)

func TestFileMetadataSecretSeparatesArchivePassword(t *testing.T) {
	const password = "example user-selected password"
	for _, format := range []string{"", "age-v1", "age-x25519-v1", "unknown"} {
		if _, err := fileMetadataSecret(password, true, format); err == nil {
			t.Fatalf("unsupported archive format accepted: %q", format)
		}
		if _, err := SetFile(password, 60, 1, false, true, uuid.NewString(), format); err == nil || err.Code != http.StatusBadRequest {
			t.Fatalf("unsupported file record accepted: %q", format)
		}
	}
	first, err := fileMetadataSecret(password, true, ArchiveFormatAgeUserPassword)
	if err != nil {
		t.Fatal(err)
	}
	second, err := fileMetadataSecret(password, true, ArchiveFormatAgeUserPassword)
	if err != nil {
		t.Fatal(err)
	}
	if first == password || second == password || first == second || len(first) != 50 || len(second) != 50 {
		t.Fatal("new file metadata did not use an independent fresh random secret")
	}
	for _, input := range []struct {
		password string
		provided bool
	}{{password, false}, {"", true}} {
		if _, err := fileMetadataSecret(input.password, input.provided, ArchiveFormatAgeUserPassword); !errors.Is(err, errArchivePasswordRequired) {
			t.Fatalf("invalid v2 input accepted: %v", err)
		}
	}
	if _, err := SetFile(password, 60, 1, false, true, "not-an-id", ArchiveFormatAgeUserPassword); err == nil || err.Code != http.StatusBadRequest {
		t.Fatalf("invalid password-link identifier accepted: %v", err)
	}
	if _, err := SetFile(password, 60, 1, false, false, uuid.NewString(), ArchiveFormatAgeUserPassword); err == nil || err.Code != http.StatusBadRequest {
		t.Fatalf("unprotected file accepted with protected format: %v", err)
	}
}

func TestDecryptArchiveProducedByPreviousAgeVersion(t *testing.T) {
	// This ZIP fixture was encrypted with filippo.io/age v1.3.2 at scrypt work factor 18.
	const fixture = "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdCBEamwwQ1NKRDlCVlFQNEprd09zZld3IDE4Cl" +
		"ZWNmZwdlROdkNNS1ZXNVpEYXNKdzVXVVFGQW9BeEtxa2RiZktqYnNkdmcKLS0tIDZjWm1idFR4T0VW" +
		"QmdySTcvN1hLT1lqUWdCOG8wWG9FeStQSUZWelBKUkkK4SaEdydEZPPs89N+1Of6nyfCiEE0Fnbwf8" +
		"9IjMGY5i4PIJ9K1FIN5k8VBAnEnnZ9zKp3P25zkUkBX9it+66L8XEtN7mgA7TE0UrQxFmWdSKbHdd0" +
		"8CZIHNCoV8VzwTK3IE7J9wmLHnONSrrUW0NU3Eh0A9MFX3sPJE5EQUBf4EURyC2f6T9Ui49EMcI2NT" +
		"buyheWOMD1CkElnjlu7Sgfc3lxTcSd7nnbO5HKusY8nvNbzTKyI/40SHaBGDX/mHDLPEKbK8hkiYEk" +
		"LHr7KcVjeLRlZjKtH48bxFgsIlMYb+o4EgApFtr1vZuD6IfQiv777CQ="
	const password = "synthetic previous-version archive password"
	const wantContent = "Password-protected archive from Okuru's previous age release.\n"

	oldFileFolder := FILEFOLDER
	FILEFOLDER = t.TempDir()
	t.Cleanup(func() { FILEFOLDER = oldFileFolder })

	sealed, err := base64.StdEncoding.DecodeString(fixture)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := DecryptArchive(t.Context(), bytes.NewReader(sealed), password)
	if err != nil {
		t.Fatalf("decrypt previous archive as a stream: %v", err)
	}
	streamedZIP, err := io.ReadAll(stream)
	if err != nil {
		t.Fatal(err)
	}
	seekable, size, err := DecryptArchiveReaderAt(t.Context(), bytes.NewReader(sealed), int64(len(sealed)), password)
	if err != nil {
		t.Fatalf("decrypt previous archive with ReaderAt: %v", err)
	}
	seekableZIP, err := io.ReadAll(io.NewSectionReader(seekable, 0, size))
	if err != nil || !bytes.Equal(seekableZIP, streamedZIP) {
		t.Fatalf("stream and ReaderAt produced different ZIP data: %v", err)
	}
	archive, err := zip.NewReader(seekable, size)
	if err != nil {
		t.Fatal(err)
	}
	if len(archive.File) != 1 || archive.File[0].Name != "compatibility.txt" {
		t.Fatal("previous archive has unexpected ZIP entries")
	}
	entry, err := archive.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer entry.Close()
	content, err := io.ReadAll(entry)
	if err != nil || string(content) != wantContent {
		t.Fatalf("previous archive has unexpected ZIP contents: %q, %v", content, err)
	}
}

func TestArchivePasswordErrorClassification(t *testing.T) {
	oldFileFolder := FILEFOLDER
	FILEFOLDER = t.TempDir()
	t.Cleanup(func() { FILEFOLDER = oldFileFolder })
	// Use a small work factor only in this isolated test fixture.
	r, err := age.NewScryptRecipient("correct fixture password")
	if err != nil {
		t.Fatal(err)
	}
	r.SetWorkFactor(10)
	var encrypted bytes.Buffer
	w, err := age.Encrypt(&encrypted, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, "private fixture data"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = DecryptArchive(context.Background(), bytes.NewReader(encrypted.Bytes()), "wrong fixture password")
	if !IsArchivePasswordError(err) {
		t.Fatalf("incorrect passphrase was not identified: %v", err)
	}
	_, err = DecryptArchive(context.Background(), bytes.NewReader([]byte("invalid archive")), "correct fixture password")
	if err == nil || IsArchivePasswordError(err) {
		t.Fatalf("corrupt archive was mistaken for an incorrect passphrase: %v", err)
	}
}

func TestFileMetadataSecretForHybridRequiresValidPasswordlessIdentity(t *testing.T) {
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	classic, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if ValidFileArchiveFormat("age-x25519-v1", false) {
		t.Fatal("classic passwordless archive format accepted")
	}
	secret, err := fileMetadataSecret(identity.String(), false, ArchiveFormatAgeHybrid)
	if err != nil || secret != identity.String() {
		t.Fatalf("valid unprotected identity rejected: %v", err)
	}
	if _, err := SetFile(identity.String(), 60, 1, false, false, uuid.NewString(), ArchiveFormatAgeHybrid); err == nil || err.Code != http.StatusBadRequest {
		t.Fatalf("unexpected associated password key accepted: %v", err)
	}
	for _, input := range []struct {
		identity string
		provided bool
	}{{"", false}, {"invalid identity", false}, {classic.String(), false}, {identity.String(), true}} {
		if _, err := fileMetadataSecret(input.identity, input.provided, ArchiveFormatAgeHybrid); !errors.Is(err, errArchiveIdentityRequired) {
			t.Fatalf("invalid identity or provided flag accepted: %v", err)
		}
		if _, err := SetFile(input.identity, 60, 1, false, input.provided, "", ArchiveFormatAgeHybrid); err == nil || err.Code != http.StatusBadRequest {
			t.Fatalf("invalid identity or provided flag reached storage: %v", err)
		}
	}
}

func TestFileMetadataPasswordIsolationInRedis(t *testing.T) {
	c := cleanupTest(t)
	const password = "test user's separate archive password"
	passwordLink, httpErr := SetPassword(password, 60, 2, false)
	if httpErr != nil {
		t.Fatal(httpErr)
	}
	passwordID, passwordKey, err := ParseToken(passwordLink)
	if err != nil {
		t.Fatal(err)
	}
	newLink, httpErr := SetFile(password, 60, 2, false, true, passwordID, ArchiveFormatAgeUserPassword)
	if httpErr != nil {
		t.Fatal(httpErr)
	}
	fileID, fileKey, err := ParseToken(newLink)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := redis.Bytes(c.Do("HGET", REDIS_PREFIX+"file_"+fileID, "token"))
	if err != nil {
		t.Fatal(err)
	}
	fileSecret, err := Decrypt(raw, fileKey, 0)
	if err != nil || fileSecret == password || len(fileSecret) != 50 {
		t.Fatal("file-link metadata decrypts to the archive password")
	}
	f := &models.File{FileKey: newLink}
	if err := GetFile(f); err != nil || f.ArchiveFormat != ArchiveFormatAgeUserPassword || f.Password != fileSecret {
		t.Fatalf("new file-link authentication failed: %v", err)
	}
	raw, err = redis.Bytes(c.Do("HGET", REDIS_PREFIX+passwordID, "token"))
	if err != nil {
		t.Fatal(err)
	}
	separatePassword, err := Decrypt(raw, passwordKey, 0)
	if err != nil || separatePassword != password {
		t.Fatal("separate password link no longer recovers the password")
	}
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	keyLink, httpErr := SetFile(identity.String(), 60, 2, false, false, "", ArchiveFormatAgeHybrid)
	if httpErr != nil {
		t.Fatal(httpErr)
	}
	keyFile := &models.File{FileKey: keyLink}
	if err := GetFile(keyFile); err != nil || keyFile.Password != identity.String() || keyFile.ArchiveFormat != ArchiveFormatAgeHybrid {
		t.Fatalf("unprotected identity link changed: %v", err)
	}
}

func archiveTestIdentity(t *testing.T) string {
	t.Helper()
	identity, err := GenerateArchiveIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return identity
}
