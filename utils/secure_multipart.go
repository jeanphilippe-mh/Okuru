package utils

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"sync"

	"filippo.io/age"
)

// SecureMultipartFile is a bounded multipart file encrypted with a key that
// exists only in the request process. Names and file contents are never used
// as temporary filenames.
type SecureMultipartFile struct {
	Filename string
	Size     int64
	name     string
	identity *age.HybridIdentity
	owner    *SecureMultipart
}

func (f *SecureMultipartFile) Open() (io.ReadCloser, error) {
	if f == nil || f.owner == nil {
		return nil, errors.New("Multipart file has no owner")
	}
	if err := f.owner.acquireReader(); err != nil {
		return nil, err
	}
	handedOff := false
	defer func() {
		if !handedOff {
			f.owner.releaseReader()
		}
	}()
	guard, err := AcquireStoragePathGuard(f.owner.stage.Path)
	if err != nil {
		return nil, err
	}
	in, err := openStorageFileAt(f.owner.stageRoot, guard, f.name)
	if err != nil {
		_ = guard.Close()
		return nil, err
	}
	plain, err := age.Decrypt(in, f.identity)
	if err != nil {
		_ = in.Close()
		_ = guard.Close()
		return nil, err
	}
	handedOff = true
	return &secureMultipartReader{Reader: plain, file: in, guard: guard, owner: f.owner}, nil
}

type secureMultipartReader struct {
	io.Reader
	file  io.Closer
	guard *StoragePathGuard
	owner *SecureMultipart
	once  sync.Once
	err   error
}

func (r *secureMultipartReader) Close() error {
	r.once.Do(func() {
		r.err = errors.Join(r.file.Close(), r.guard.Close())
		if r.err == nil {
			r.owner.releaseReader()
		}
	})
	return r.err
}

type secureMultipartContextKey struct{}
type multipartStagingAdmissionKey struct{}

// WithMultipartStagingAdmission installs a check before the first file can
// create an encrypted staging directory or write any bytes to storage.
func WithMultipartStagingAdmission(r *http.Request, admit func() error) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), multipartStagingAdmissionKey{}, admit))
}

type SecureMultipart struct {
	Files          []*SecureMultipartFile
	DirectMetadata *DirectFileMetadata
	stage          *LockedStagingDir
	stageRoot      *os.Root
	mu             sync.Mutex
	readers        int
	closed         bool
	closeErr       error
}

func (f *SecureMultipart) Close() error {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return f.closeErr
	}
	if f.readers != 0 {
		return errors.New("Multipart readers are still open")
	}
	f.closed = true
	if f.stageRoot != nil {
		f.closeErr = f.stageRoot.Close()
	}
	if f.stage != nil {
		f.closeErr = errors.Join(f.closeErr, f.stage.Close())
	}
	return f.closeErr
}

func (f *SecureMultipart) acquireReader() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.stageRoot == nil {
		return errors.New("Multipart form is closed")
	}
	f.readers++
	return nil
}

func (f *SecureMultipart) releaseReader() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.readers--
}

func GetSecureMultipart(r *http.Request) *SecureMultipart {
	f, _ := r.Context().Value(secureMultipartContextKey{}).(*SecureMultipart)
	return f
}

var ErrSecureMultipart = errors.New("Invalid multipart upload")
var ErrSecureMultipartTooLarge = errors.New("Multipart upload exceeds its limit")
var ErrSecureMultipartFilename = errors.New("Invalid or duplicate file name")
var ErrSecureMultipartFileCount = fmt.Errorf("%w: too many files", ErrSecureMultipart)
var ErrSecureMultipartFileSize = fmt.Errorf("%w: total file size", ErrSecureMultipartTooLarge)

// Keep the existing multipart error for consumers outside the browser form.
// Only the form translates these two causes into distinct public messages.
type uploadFilenameError string

const (
	ErrInvalidUploadFilename   uploadFilenameError = "Invalid file name."
	ErrDuplicateUploadFilename uploadFilenameError = "Duplicate file name."
	UploadFilenameErrorCode                        = "file_name_error"
)

func (uploadFilenameError) Error() string { return ErrSecureMultipartFilename.Error() }
func (uploadFilenameError) Unwrap() error { return ErrSecureMultipartFilename }

// UploadFilenameErrorMessage returns fixed display text for a classified
// filename error, without exposing user input or other wrapped error details.
func UploadFilenameErrorMessage(err error) string {
	var failure uploadFilenameError
	if errors.As(err, &failure) {
		return string(failure)
	}
	return ""
}

// ParseSecureMultipart never invokes net/http's form parser, which would spill
// plaintext to os.TempDir. It consumes the body once before CSRF extraction.
// Independent random public-key encryption bounds memory and permits any
// order of file, password, and CSRF fields without persisting plaintext.
func ParseSecureMultipart(r *http.Request, storageDir string, maxFileBytes int64, maxFiles int) (*SecureMultipart, error) {
	return parseSecureMultipart(r, storageDir, maxFileBytes, maxFiles, false, nil)
}

// ParseDirectFileMultipart requires a validated JSON manifest followed by its
// files in order. It shares encrypted staging and cleanup with the HTML form.
func ParseDirectFileMultipart(r *http.Request, storageDir string, maxFileBytes int64, maxFiles int) (*SecureMultipart, error) {
	return parseSecureMultipart(r, storageDir, maxFileBytes, maxFiles, true, nil)
}

// ParsePreparedMultipart accepts only the ordered binary entries of an authenticated manifest.
func ParsePreparedMultipart(r *http.Request, storageDir string, maxFileBytes int64, manifest *DirectFileMetadata) (*SecureMultipart, error) {
	if manifest == nil || len(manifest.Files) == 0 {
		return nil, ErrSecureMultipart
	}
	return parseSecureMultipart(r, storageDir, maxFileBytes, len(manifest.Files), true, manifest)
}

func parseSecureMultipart(r *http.Request, storageDir string, maxFileBytes int64, maxFiles int, direct bool, manifest *DirectFileMetadata) (_ *SecureMultipart, resultErr error) {
	if existing := GetSecureMultipart(r); existing != nil {
		if direct != (existing.DirectMetadata != nil) {
			return nil, ErrSecureMultipart
		}
		return existing, nil
	}
	if r.MultipartForm != nil || r.Form != nil || maxFileBytes <= 0 || maxFiles <= 0 {
		return nil, ErrSecureMultipart
	}
	var directBody *directMultipartBody
	if direct {
		if r.Body == nil {
			return nil, ErrSecureMultipart
		}
		directBody = &directMultipartBody{ReadCloser: r.Body}
		r.Body = directBody
		defer func() {
			r.Body = directBody.ReadCloser
			if resultErr != nil && directBody.readErr != nil && !errors.Is(resultErr, directBody.readErr) {
				resultErr = errors.Join(resultErr, directBody.readErr)
			}
		}()
	}
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, ErrSecureMultipart
	}
	form := &SecureMultipart{}
	nextPart := mr.NextPart
	if direct {
		nextPart = mr.NextRawPart
		form.DirectMetadata = manifest
		if manifest == nil {
			form.DirectMetadata, err = readDirectFileMetadata(r, mr, maxFileBytes, maxFiles)
		}
		if err != nil {
			return nil, err
		}
	}
	defer func() {
		if resultErr != nil {
			_ = form.Close()
		}
	}()
	values := make(url.Values)
	seenNames := make(map[string]struct{})
	var identity *age.HybridIdentity
	var total int64
	var fieldBytes int64
	fieldCount := 0
	for {
		part, err := nextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.Join(ErrSecureMultipart, err)
		}
		name, filename := part.FormName(), part.FileName()
		limit := maxFileBytes - total
		if direct {
			specs := form.DirectMetadata.Files
			if len(form.Files) >= len(specs) {
				return nil, ErrSecureMultipart
			}
			spec := specs[len(form.Files)]
			if name != "files" || filename == "" || !directPartMatches(part, spec.Name) {
				return nil, ErrSecureMultipart
			}
			limit = spec.Size
		}
		if len(name) == 0 || len(name) > 128 {
			return nil, ErrSecureMultipart
		}
		if filename == "" {
			fieldCount++
			if fieldCount > 32 {
				return nil, ErrSecureMultipart
			}
			value, err := io.ReadAll(io.LimitReader(part, MaxSecretBytes+1))
			fieldBytes += int64(len(value))
			if len(value) > MaxSecretBytes || fieldBytes > 128<<10 {
				return nil, errors.Join(ErrSecureMultipartTooLarge, err)
			}
			if err != nil {
				return nil, errors.Join(ErrSecureMultipart, err)
			}
			if err := part.Close(); err != nil {
				return nil, errors.Join(ErrSecureMultipart, err)
			}
			values[name] = append(values[name], string(value))
			continue
		}
		if name != "files" {
			return nil, ErrSecureMultipart
		}
		if len(filename) > 255 {
			if direct {
				return nil, ErrSecureMultipart
			}
			return nil, errors.Join(ErrSecureMultipart, ErrInvalidUploadFilename)
		}
		if len(form.Files) >= maxFiles {
			return nil, ErrSecureMultipartFileCount
		}
		key, valid := UploadFilenameKey(filename)
		if !valid {
			return nil, errors.Join(ErrSecureMultipart, ErrInvalidUploadFilename)
		}
		if _, duplicate := seenNames[key]; duplicate {
			return nil, errors.Join(ErrSecureMultipart, ErrDuplicateUploadFilename)
		}
		seenNames[key] = struct{}{}
		if identity == nil {
			if admit, _ := r.Context().Value(multipartStagingAdmissionKey{}).(func() error); admit != nil {
				if err := admit(); err != nil {
					return nil, err
				}
			}
			identity, err = age.GenerateHybridIdentity()
			if err != nil {
				return nil, ErrSecureMultipart
			}
			form.stage, err = CreateLockedStagingDir(storageDir, ".okuru-multipart-")
			if err != nil {
				return nil, ErrSecureMultipart
			}
			form.stageRoot, err = os.OpenRoot(form.stage.Path)
			if err != nil {
				return nil, ErrSecureMultipart
			}
		}
		stagedName := fmt.Sprintf("%03d.age", len(form.Files))
		out, err := form.stageRoot.OpenFile(stagedName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil, ErrSecureMultipart
		}
		encrypted, err := age.Encrypt(out, identity.Recipient())
		if err != nil {
			_ = out.Close()
			return nil, ErrSecureMultipart
		}
		n, copyErr := io.Copy(encrypted, io.LimitReader(part, limit))
		finishErr := errors.Join(encrypted.Close(), out.Close())
		if copyErr != nil || finishErr != nil {
			return nil, errors.Join(ErrSecureMultipart, copyErr, finishErr)
		}
		if direct && n != limit {
			return nil, ErrSecureMultipart
		}
		if n == limit {
			// Probe one byte without encrypting it or draining an oversized part.
			var probe [1]byte
			_, probeErr := io.ReadFull(part, probe[:])
			if probeErr == nil {
				if direct && limit < maxFileBytes-total {
					return nil, ErrSecureMultipart
				}
				return nil, ErrSecureMultipartFileSize
			}
			if probeErr != io.EOF {
				return nil, errors.Join(ErrSecureMultipart, probeErr)
			}
		}
		// io.Copy reached the part's actual EOF, so Close cannot drain a
		// rejected or stalled request. Never close a partially read part.
		if err := part.Close(); err != nil {
			return nil, errors.Join(ErrSecureMultipart, err)
		}
		total += n
		form.Files = append(form.Files, &SecureMultipartFile{Filename: filename, Size: n, name: stagedName, identity: identity, owner: form})
	}
	if direct {
		if directBody.readErr != nil {
			return nil, errors.Join(ErrSecureMultipart, directBody.readErr)
		}
		if len(form.Files) != len(form.DirectMetadata.Files) {
			return nil, ErrSecureMultipart
		}
	}
	// Populate the net/http cache, so CSRF and downstream handlers cannot
	// reparse the original body with the standard disk-spilling parser.
	r.PostForm = values
	r.Form = make(url.Values, len(values))
	for k, v := range values {
		r.Form[k] = append([]string(nil), v...)
	}
	for k, v := range r.URL.Query() {
		r.Form[k] = append(r.Form[k], v...)
	}
	r.MultipartForm = &multipart.Form{Value: values, File: make(map[string][]*multipart.FileHeader)}
	*r = *r.WithContext(context.WithValue(r.Context(), secureMultipartContextKey{}, form))
	return form, nil
}
