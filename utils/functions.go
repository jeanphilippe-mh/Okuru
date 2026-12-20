package utils

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/fernet/fernet-go"
	"github.com/gomodule/redigo/redis"
	"github.com/google/uuid"
	"github.com/jeanphilippe-mh/Okuru/models"
	"github.com/labstack/echo/v5"
	log "github.com/sirupsen/logrus"
)

/**
 * Return url with http or https based on NO_SSL env value.
 */
func GetBaseUrl(context *echo.Context) string {
	r := context.Request()
	currentURL := context.Scheme() + "://" + r.Host
	var url string
	if !NO_SSL && context.Scheme() == "http" {
		url = strings.ReplaceAll(currentURL, "http", "https")
	} else {
		url = currentURL
	}
	return url
}

/**
 * Transform TTL from form to seconds.
 */
func GetTtlSeconds(ttl int) int {
	if ttl >= 1 && ttl <= 24 {
		ttl = ttl * 3600
	} else if ttl > 24 && ttl <= 30 {
		ttl = (ttl - 23) * 86400
	}
	return ttl
}

/*
 * Transform TTL to text.
 */
func GetTTLText(ttl int) (ttlText string) {
	if ttl <= 3600 {
		ttlText = "one more hour"
	} else if ttl > 3600 && ttl <= 86400 {
		cttl := ttl / 3600
		ttlText = strings.Split(strconv.Itoa(cttl), ".")[0] + " more hours"
	} else if ttl == 86400 {
		ttlText = "one more day"
	} else {
		cttl := ttl / 86400
		ttlText = strings.Split(strconv.Itoa(cttl), ".")[0] + " more days"
	}
	return
}

/*
 * Transform Views to text.
 */
func GetViewsText(ttlViews int) (viewsText string) {
	if ttlViews == 0 {
		viewsText = "0 view"
	} else if ttlViews == 1 {
		viewsText = "1 view"
	} else if ttlViews > 1 && ttlViews <= 100 {
		cttlViews := ttlViews / 1
		viewsText = strings.Split(strconv.Itoa(cttlViews), ".")[0] + " views"
	}
	return
}

/*
 * Transform Downloads to text.
 */
func GetDownloadsText(ttlViews int) (viewsDownload string) {
	if ttlViews == 0 {
		viewsDownload = "0 download"
	} else if ttlViews == 1 {
		viewsDownload = "1 download"
	} else if ttlViews > 1 && ttlViews <= 100 {
		cttlViews := ttlViews / 1
		viewsDownload = strings.Split(strconv.Itoa(cttlViews), ".")[0] + " downloads"
	}
	return
}

func GetMaxFileSizeText() string {
	size := MaxFileSize / 1024 / 1024
	var text string
	if size >= 1024 {
		text = strconv.FormatInt(size/1024, 10) + " GB"
	} else {
		text = strconv.FormatInt(size, 10) + " MB"
	}
	return text
}

// ParseToken splits a share token at the end of its canonical UUID.
func ParseToken(token string) (string, string, error) {
	const uuidTextLen = 36
	if len(token) < uuidTextLen || TOKEN_SEPARATOR == "" {
		return "", "", errors.New("Invalid token")
	}
	key, found := strings.CutPrefix(token[uuidTextLen:], TOKEN_SEPARATOR)
	if !found || key == "" {
		return "", "", errors.New("Invalid token")
	}
	// Identifiers never contain resource prefixes. In particular a password
	// route must not accept file_<UUID> and read file metadata from Redis.
	id, err := uuid.Parse(token[:uuidTextLen])
	if err != nil || id.String() != token[:uuidTextLen] {
		return "", "", errors.New("Invalid token identifier")
	}
	// A custom separator can also occur in the UUID or the encoded key.
	// Only a canonical Fernet key can make a formerly ambiguous token valid.
	if strings.Index(token, TOKEN_SEPARATOR) != uuidTextLen || strings.Contains(key, TOKEN_SEPARATOR) {
		if len(key) != base64.URLEncoding.EncodedLen(len(fernet.Key{})) {
			return "", "", errors.New("Invalid token")
		}
		decoded, err := fernet.DecodeKey(key)
		if err != nil || decoded.Encode() != key {
			return "", "", errors.New("Invalid token")
		}
	}
	return id.String(), key, nil
}

// logStorageFailure records only caller-supplied constants. Redis replies and
// decoding errors can contain credentials or user data and must not be logged.
func logStorageFailure(event, operation, message string) {
	log.WithFields(log.Fields{"event": event, "operation": operation}).Error(message)
}

/*
*
Take a password string, encrypt it with Fernet symmetric encryption and return the result (bytes), with the decryption key (bytes).
* @param password
*/
func Encrypt(password string) ([]byte, string, error) {
	var k fernet.Key
	err := k.Generate()
	if err != nil {
		log.WithFields(log.Fields{"event": "crypto.operation_failed", "operation": "generate_key"}).Error("Could not generate an encryption key")
		return nil, "", err
	}

	tok, err := fernet.EncryptAndSign([]byte(password), &k)
	if err != nil {
		log.WithFields(log.Fields{"event": "crypto.operation_failed", "operation": "encrypt_token"}).Error("Could not encrypt a token")
		return nil, "", err
	}

	return tok, k.Encode(), err
}

/**
 * Decrypt a password (bytes) using the provided key (bytes) and return the plain-text password (bytes).
 * @param password
 * @param decryption_key
 */
func Decrypt(password []byte, decryptionKey string, ttl int) (string, error) {
	k, err := fernet.DecodeKeys(decryptionKey)
	if err != nil {
		return "", err
	}
	// Redis expiry is checked when the record is read. Its remaining TTL is
	// not the token's maximum age, which would expire it halfway through.
	message := fernet.VerifyAndDecrypt(password, 0, k)
	if message == nil {
		return "", errors.New("Invalid encrypted token")
	}
	return string(message), nil
}

/**
 * Encrypt and store the password for the specified lifetime.
 * Returns a token comprised of the key where the encrypted password is stored, and the decryption key.
 * @param {string} password
 * @param {number} ttl
 * @param {number} views
 * @param {boolean} deletable
 * @return {string, error} token, error
 */
func SetPassword(password string, ttl, views int, deletable bool) (string, *echo.HTTPError) {
	if ttl <= 0 || ttl > maxSecretTTLSeconds {
		return "", echo.NewHTTPError(http.StatusBadRequest, http.StatusText(http.StatusBadRequest))
	}
	if err := ValidateSecretLength(password); err != nil {
		return "", echo.NewHTTPError(http.StatusRequestEntityTooLarge, http.StatusText(http.StatusRequestEntityTooLarge))
	}
	maxKeys, err := redisShareCreationMaxKeys()
	if err != nil {
		log.Error("Invalid secret creation capacity configuration")
		return "", echo.NewHTTPError(http.StatusServiceUnavailable, "Secret storage is temporarily unavailable")
	}
	pool := NewPool()
	c := pool.Get()
	defer c.Close()
	if !Ping(c) {
		return "", echo.NewHTTPError(http.StatusServiceUnavailable, "Secret storage is temporarily unavailable")
	}

	storageKey := uuid.New()

	encryptedPassword, encryptionKey, err := Encrypt(password)
	if err != nil {
		return "", echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	err = createExpiringHashWithKeyLimit(c, REDIS_PREFIX+storageKey.String(), ttl, maxKeys,
		"token", encryptedPassword,
		"views", views,
		"views_count", 0,
		"deletable", deletable)
	if err != nil {
		log.Error("Could not create expiring password metadata")
		return "", echo.NewHTTPError(http.StatusServiceUnavailable, "Secret storage is temporarily unavailable")
	}

	return storageKey.String() + TOKEN_SEPARATOR + encryptionKey, nil
}

func RetrievePassword(p *models.Password) *echo.HTTPError {
	storageKey, decryptionKey, err := ParseToken(p.PasswordKey)
	if err != nil {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}

	if decryptionKey == "" {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}
	pool := NewPool()
	c := pool.Get()
	defer c.Close()
	if !Ping(c) {
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	record, remaining, ttl, password, err := authenticateAndConsumeAttempt(c, REDIS_PREFIX+storageKey, decryptionKey, true)
	if err == redis.ErrNil {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}
	if err = redis.ScanStruct(record, p); err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}
	p.Views = remaining
	p.TTL = ttl

	p.Password = password

	return nil
}

/*
* Get a password from the Redis store.
Source: https://gist.github.com/pohzipohzi/a202f8fb7cc30e33176dd97a9def5aac.
Source: https://www.alexedwards.net/blog/working-with-redis.
*/
func GetPassword(p *models.Password) *echo.HTTPError {
	storageKey, decryptionKey, err := ParseToken(p.PasswordKey)
	if err != nil {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}

	if decryptionKey == "" {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}
	pool := NewPool()
	c := pool.Get()
	defer c.Close()
	if !Ping(c) {
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	v, err := redis.Values(c.Do("HGETALL", REDIS_PREFIX+storageKey))
	if err != nil {
		logStorageFailure("redis.command_failed", "secret.preview_read", "Redis operation failed")
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	err = redis.ScanStruct(v, p)
	if err != nil {
		logStorageFailure("storage.record_decode_failed", "secret.preview_decode", "Could not decode stored metadata")
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	if len(p.Token) == 0 {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}

	if _, err := Decrypt(p.Token, decryptionKey, 0); err != nil {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}

	vc := p.ViewsCount
	vcLeft := p.Views - vc
	if vcLeft <= 0 {
		vcLeft = 0
	}

	p.TTL, err = redis.Int(c.Do("TTL", REDIS_PREFIX+storageKey))
	if err != nil {
		logStorageFailure("redis.command_failed", "secret.preview_ttl", "Redis operation failed")
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}
	p.Views = vcLeft

	return nil
}

/**
 * Remove a password from the Redis store. If an error occur we return a not found.
 */
func RemovePassword(p *models.Password) *echo.HTTPError {
	storageKey, decryptionKey, err := ParseToken(p.PasswordKey)
	if err != nil {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}

	if storageKey == "" {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}
	pool := NewPool()
	c := pool.Get()
	defer c.Close()
	if !Ping(c) {
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	v, err := redis.Values(c.Do("HGETALL", REDIS_PREFIX+storageKey))
	if err != nil {
		logStorageFailure("redis.command_failed", "secret.delete_read", "Redis operation failed")
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	err = redis.ScanStruct(v, p)
	if err != nil {
		logStorageFailure("storage.record_decode_failed", "secret.delete_decode", "Could not decode stored metadata")
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	if _, err := Decrypt(p.Token, decryptionKey, 0); err != nil {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}

	if !p.Deletable {
		return echo.NewHTTPError(http.StatusUnauthorized, http.StatusText(http.StatusUnauthorized))
	}

	_, err = c.Do("DEL", REDIS_PREFIX+storageKey)
	if err != nil {
		logStorageFailure("redis.command_failed", "secret.delete", "Redis operation failed")
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}

	return nil
}

func CleanFile(fileName string) error {
	if !canonicalArchiveID(fileName) {
		return errors.New("Invalid archive identifier")
	}
	guard, err := AcquireStoragePathGuard(FILEFOLDER)
	if err != nil {
		return err
	}
	defer guard.Close()
	root, err := openRuntimeArchiveRoot(FILEFOLDER)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	filePathName := fileName + ".zip"
	info, err := root.Lstat(filePathName)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("Archive is not a regular file")
	}
	if err := root.Remove(filePathName); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

/**
 * GenerateRandomString. Source: https://gist.github.com/dopey/c69559607800d2f2f90b1b1ed4e550fb
 */
func GenerateRandomString(n int) (string, error) {
	const letters = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-"
	b := make([]byte, n)
	for i := 0; i < n; i++ {
		num, err := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		if err != nil {
			return "", err
		}
		b[i] = letters[num.Int64()]
	}

	return string(b), nil
}

/**
 * Encrypt and store the password for the specified lifetime.
 * Returns a token comprised of the key where the encrypted password is stored, and the decryption key.
 * @param {string} password
 * @param {number} ttl
 * @param {number} views
 * @param {boolean} deletable
 * @return {string} token
 */
func SetFile(password string, ttl, views int, deletable, provided bool, providedKey string, format string) (string, *echo.HTTPError) { //done
	if ttl <= 0 {
		return "", echo.NewHTTPError(http.StatusBadRequest, http.StatusText(http.StatusBadRequest))
	}
	if err := ValidateSecretLength(password); err != nil {
		return "", echo.NewHTTPError(http.StatusRequestEntityTooLarge, http.StatusText(http.StatusRequestEntityTooLarge))
	}
	if !ValidFileArchiveFormat(format, provided) {
		return "", echo.NewHTTPError(http.StatusBadRequest, http.StatusText(http.StatusBadRequest))
	}
	if format == ArchiveFormatAgeUserPassword && !canonicalArchiveID(providedKey) {
		return "", echo.NewHTTPError(http.StatusBadRequest, http.StatusText(http.StatusBadRequest))
	}
	if format == ArchiveFormatAgeHybrid && providedKey != "" {
		return "", echo.NewHTTPError(http.StatusBadRequest, http.StatusText(http.StatusBadRequest))
	}
	metadataSecret, err := fileMetadataSecret(password, provided, format)
	if err != nil {
		if errors.Is(err, errArchivePasswordRequired) || errors.Is(err, errArchiveIdentityRequired) {
			return "", echo.NewHTTPError(http.StatusBadRequest, http.StatusText(http.StatusBadRequest))
		}
		return "", echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}
	maxKeys, err := redisShareCreationMaxKeys()
	if err != nil {
		return "", echo.NewHTTPError(http.StatusServiceUnavailable, "File storage is temporarily unavailable")
	}
	pool := NewPool()
	c := pool.Get()
	defer c.Close()
	if !Ping(c) {
		return "", echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	storageKey := uuid.New()

	encryptedPassword, encryptionKey, err := Encrypt(metadataSecret)
	if err != nil {
		return "", echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	err = createExpiringHashWithKeyLimit(c, REDIS_PREFIX+"file_"+storageKey.String(), ttl, maxKeys,
		"token", encryptedPassword,
		"views", views,
		"views_count", 0,
		"deletable", deletable,
		"provided", provided,
		"provided_key", providedKey,
		"archive_format", format)

	if err != nil {
		if errors.Is(err, ErrRedisSecretCapacity) {
			return "", echo.NewHTTPError(http.StatusServiceUnavailable, "File storage is temporarily unavailable")
		}
		log.Error("Could not create expiring file metadata")
		return "", echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	return storageKey.String() + TOKEN_SEPARATOR + encryptionKey, nil
}

func RetrieveFilePassword(f *models.File) *echo.HTTPError {
	storageKey, decryptionKey, err := ParseToken(f.FileKey)
	if err != nil {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}

	if decryptionKey == "" {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}
	pool := NewPool()
	c := pool.Get()
	defer c.Close()
	if !Ping(c) {
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	// Keep exhausted file metadata until expiry so the last response can
	// stream its archive safely. Further reservations are rejected atomically.
	record, remaining, ttl, password, err := authenticateAndConsumeAttempt(c, REDIS_PREFIX+"file_"+storageKey, decryptionKey, false)
	if err == redis.ErrNil {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}
	if err = redis.ScanStruct(record, f); err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}
	f.Views = remaining
	f.TTL = ttl

	f.Password = password

	return nil
}

func GetFile(f *models.File) *echo.HTTPError { return getFile(f, true) }

// Deletion only requires valid, unexpired metadata and its link key.
func GetFileForDeletion(f *models.File) *echo.HTTPError { return getFile(f, false) }

func getFile(f *models.File, forDownload bool) *echo.HTTPError {
	storageKey, decryptionKey, err := ParseToken(f.FileKey)
	if err != nil {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}

	if decryptionKey == "" {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}
	pool := NewPool()
	c := pool.Get()
	defer c.Close()
	if !Ping(c) {
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	// Preview is read-only: it must not reserve and then undo a download.
	record, err := redis.Values(c.Do("HGETALL", REDIS_PREFIX+"file_"+storageKey))
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}
	if err = redis.ScanStruct(record, f); err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}
	if len(f.Token) == 0 || (forDownload && (!ValidFileArchiveFormat(f.ArchiveFormat, f.PasswordProvided) || f.ViewsCount >= f.Views)) {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}
	f.TTL, err = redis.Int(c.Do("TTL", REDIS_PREFIX+"file_"+storageKey))
	if err != nil {
		logStorageFailure("redis.command_failed", "file.preview_ttl", "Redis operation failed")
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}
	if f.TTL < 0 {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}
	f.Views -= f.ViewsCount

	password, err := Decrypt(f.Token, decryptionKey, f.TTL)
	if err != nil {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}
	f.Password = password

	return nil
}

func RemoveFile(f *models.File) *echo.HTTPError {
	storageKey, decryptionKey, err := ParseToken(f.FileKey)
	if err != nil {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}

	if storageKey == "" {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}
	guard, err := AcquireStoragePathGuard(FILEFOLDER)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}
	defer guard.Close()
	pool := NewPool()
	c := pool.Get()
	defer c.Close()

	if !Ping(c) {
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	v, err := redis.Values(c.Do("HGETALL", REDIS_PREFIX+"file_"+storageKey))
	if err != nil {
		logStorageFailure("redis.command_failed", "file.delete_read", "Redis operation failed")
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	err = redis.ScanStruct(v, f)
	if err != nil {
		logStorageFailure("storage.record_decode_failed", "file.delete_decode", "Could not decode stored metadata")
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	if _, err := Decrypt(f.Token, decryptionKey, 0); err != nil {
		return echo.NewHTTPError(http.StatusNotFound, http.StatusText(http.StatusNotFound))
	}

	if !f.Deletable {
		return echo.NewHTTPError(http.StatusUnauthorized, http.StatusText(http.StatusUnauthorized))
	}

	fileKey := REDIS_PREFIX + "file_" + storageKey
	passwordKey := fileKey
	if f.PasswordProvided {
		if !canonicalArchiveID(f.PasswordProvidedKey) {
			return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
		}
		passwordKey = REDIS_PREFIX + f.PasswordProvidedKey
	}
	if err := deleteAuthenticatedFileMetadata(c, fileKey, passwordKey, REDIS_PREFIX+"download_session_"+storageKey+"_", f.Token, f.PasswordProvidedKey, f.PasswordProvided); err != nil {
		log.Error("Could not delete file metadata")
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	// The metadata is already gone. Reconciliation retries failed archive
	// cleanup, but a failed removal must not be reported as complete.
	if err := CleanFile(storageKey); err != nil {
		log.Error("Could not remove archive")
		return echo.NewHTTPError(http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
	}

	return nil
}

// DEL checks authorization for all keys before changing any of them. The
// script also ties deletion to the exact token and association authenticated.
var deleteFileMetadataScript = redis.NewScript(2, `
if redis.call('HGET', KEYS[1], 'token') ~= ARGV[1] then return 0 end
local deletable = redis.call('HGET', KEYS[1], 'deletable') or '0'
if deletable ~= '1' and deletable ~= 'true' then return 0 end
local provided = redis.call('HGET', KEYS[1], 'provided') or '0'
if provided == 'true' then provided = '1' elseif provided == 'false' then provided = '0' end
local associated = redis.call('HGET', KEYS[1], 'provided_key') or ''
if provided ~= ARGV[2] or associated ~= ARGV[3] then return 0 end
-- Validate the bounded index before deleting anything; never allow a corrupt
-- record to redirect deletion to arbitrary Redis keys.
local index = redis.call('HGET', KEYS[1], 'download_sessions') or ''
if string.len(index) > 6500 then return redis.error_reply('invalid session index') end
local keys = {KEYS[1], KEYS[2]}
local rebuilt = ''
for digest in string.gmatch(index, '([^,]+)') do
    if string.len(digest) ~= 64 or string.find(digest, '[^0-9a-f]') then
        return redis.error_reply('invalid session index')
    end
    rebuilt = rebuilt .. digest .. ','
    keys[#keys + 1] = ARGV[4] .. digest
end
if rebuilt ~= index then return redis.error_reply('invalid session index') end
-- A single DEL makes Redis check ACLs for every key before deleting any.
redis.call('DEL', unpack(keys))
return 1
`)

func deleteAuthenticatedFileMetadata(c redis.Conn, fileKey, passwordKey, sessionPrefix string, token []byte, associatedKey string, provided bool) error {
	flag := "0"
	if provided {
		flag = "1"
	}
	n, err := redis.Int(deleteFileMetadataScript.Do(c, fileKey, passwordKey, token, flag, associatedKey, sessionPrefix))
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("File metadata changed")
	}
	return nil
}
