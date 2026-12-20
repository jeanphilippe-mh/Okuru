package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	log "github.com/sirupsen/logrus"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/gomodule/redigo/redis"
	"github.com/google/uuid"
)

var (
	errPublicationIsolated          = errors.New("publication destination already exists")
	errPublicationRejected          = errors.New("publication failed Redis admission")
	errPublicationUnsupportedFormat = errors.New("publication archive format is unsupported")
	errPublicationOverdue           = errors.New("publication exceeded archive retention")
)

const journalDirName = ".okuru-publications"
const intentFileName = "intent.json"
const witnessName = "archive"

// Before the intent is durable, recovery has no session ID. A FileID-scoped
// lock distinguishes this journal's live creator from unrelated transfers.
var formingPublications sync.Map

func lockPublicationJournal(id string) (func(), bool) {
	if _, busy := formingPublications.LoadOrStore(id, struct{}{}); busy {
		return nil, false
	}
	return func() { formingPublications.Delete(id) }, true
}

// The intent contains only identifiers, already-encrypted Redis fields and
// the creator-encrypted result. Recovery does not need any client secret.
type UploadPublication struct {
	Session, FileID, PasswordID, Format                    string
	FileCipher, PasswordCipher, Result, ConfirmationDigest []byte
	TTLSeconds, Views                                      int
	Deletable                                              bool
}

func PrepareUploadRecords(session string, options *DirectFileMetadata, secret, format string) (*UploadPublication, string, string, error) {
	if !canonicalArchiveID(session) || options == nil || ValidateAPILimits(options.TTLSeconds, options.Views) != nil {
		return nil, "", "", errors.New("invalid publication options")
	}
	p := &UploadPublication{Session: session, FileID: uuid.NewString(), TTLSeconds: options.TTLSeconds, Views: options.Views, Deletable: options.Deletable, Format: format}
	value, err := fileMetadataSecret(secret, options.Password != "", format)
	if err != nil {
		return nil, "", "", err
	}
	var key string
	p.FileCipher, key, err = Encrypt(value)
	if err != nil {
		return nil, "", "", err
	}
	fileToken := p.FileID + TOKEN_SEPARATOR + key
	var passwordToken string
	if options.Password != "" {
		p.PasswordID = uuid.NewString()
		p.PasswordCipher, key, err = Encrypt(options.Password)
		if err != nil {
			return nil, "", "", err
		}
		passwordToken = p.PasswordID + TOKEN_SEPARATOR + key
	}
	return p, fileToken, passwordToken, nil
}

// The hard link already exists under a private witness when this transaction
// executes. Check all types/keys before writes: Redis scripts do not roll back.
var commitUploadPublication = redis.NewScript(4, UploadReadyLua+`
local session,idx,file,password=unpack(KEYS)
local sid,fid,ttl,views,deletable,format,fileToken,pid,passToken,result,digest,maxkeys=unpack(ARGV)
local state=checkUploadReady(session,fid)
if state=='already_ready' then return 2 end
if state then return -1 end
local it=redis.call('TYPE',idx).ok
if it~='none' and it~='zset' then return -2 end
if redis.call('EXISTS',file)~=0 or (pid~='' and redis.call('EXISTS',password)~=0) then return -2 end
local keyCount=1
if pid~='' then keyCount=keyCount+1 end
if it=='none' then keyCount=keyCount+1 end
if redis.call('DBSIZE')>tonumber(maxkeys)-keyCount then return -3 end
local t=redis.call('TIME')
local now=t[1]*1000+math.floor(t[2]/1000)
local expires=now+tonumber(ttl)*1000
local newKeys={file}
if pid~='' then newKeys[2]=password end
-- The keys were checked absent in this script. Probe DEL before writing
-- so a Redis ACL cannot prevent cleanup of a partial publication.
redis.call('DEL',unpack(newKeys))
local function rollback()
 local removed=redis.pcall('DEL',unpack(newKeys))
 if type(removed)~='number' then return redis.error_reply('publication rollback failed') end
 return redis.error_reply('publication commit failed')
end
local function createExpiringRecord(key,...)
 local created=redis.pcall('HSET',key,...)
 return type(created)=='number' and redis.pcall('PEXPIREAT',key,expires)==1
end
if not createExpiringRecord(file,'token',fileToken,'views',views,'views_count',0,'deletable',deletable,'provided',pid~='' and '1' or '0','provided_key',pid,'archive_format',format,'confirmation_digest',digest) then
 return rollback()
end
if pid~='' and not createExpiringRecord(password,'token',passToken,'views',views,'views_count',0,'deletable',0) then
 return rollback()
end
local failure=applyUploadReady(session,idx,sid,result,now,expires)
if failure then return rollback() end
return 1`)

func openPublicationStorage() (*os.Root, *os.Root, error) {
	path, err := stagingRoot(FILEFOLDER)
	if err != nil {
		return nil, nil, err
	}
	disk, err := openRuntimeArchiveRoot(path)
	if err != nil {
		return nil, nil, err
	}
	if err := disk.Mkdir(journalDirName, 0700); err != nil && !os.IsExist(err) {
		return nil, nil, errors.Join(err, disk.Close())
	}
	journal, err := openPublicationDirectory(disk, journalDirName)
	if err != nil {
		return nil, nil, errors.Join(err, disk.Close())
	}
	return disk, journal, nil
}

func openPublicationDirectory(parent *os.Root, name string) (*os.Root, error) {
	info, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("invalid private publication directory")
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	current, err := dir.Stat(".")
	if err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	if !os.SameFile(info, current) || current.Mode().Perm()&0077 != 0 {
		return nil, errors.Join(errors.New("invalid private publication directory"), dir.Close())
	}
	return dir, nil
}

func publicationRoot() (string, error) {
	disk, journal, err := openPublicationStorage()
	if err != nil {
		return "", err
	}
	return filepath.Join(disk.Name(), journalDirName), errors.Join(journal.Close(), disk.Close())
}

func removePublicationJournal(id string) error {
	if !canonicalArchiveID(id) {
		return errors.New("invalid publication identifier")
	}
	root, err := openRuntimeArchiveRoot(FILEFOLDER)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.RemoveAll(filepath.Join(journalDirName, id))
}

func syncPublicationDir(root *os.Root) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func (p *UploadPublication) Save(ctx context.Context, bearer, archive string) (bool, error) {
	if !canonicalArchiveID(p.FileID) || !canonicalArchiveID(p.Session) {
		return false, errors.New("invalid publication identifier")
	}
	disk, journal, err := openPublicationStorage()
	if err != nil {
		return false, err
	}
	defer disk.Close()
	defer journal.Close()
	unlock, ok := lockPublicationJournal(p.FileID)
	if !ok {
		return false, uploadSessionError("busy")
	}
	defer unlock()
	if err := journal.Mkdir(p.FileID, 0700); err != nil {
		return false, err
	}
	retained := false
	defer func() {
		if !retained {
			_ = journal.RemoveAll(p.FileID)
		}
	}()
	dir := filepath.Join(disk.Name(), journalDirName, p.FileID)
	if err = p.writeIntent(journal, dir, archive); err != nil {
		return false, err
	}
	// A lost Redis reply has an unknown outcome. Preserve the journal from
	// here until reconciliation can prove the result.
	retained = true
	if err = BindUploadPublication(ctx, p.Session, bearer, p.FileID); err != nil {
		return true, err
	}
	return true, p.finish(ctx, dir)
}

func (p *UploadPublication) writeIntent(journal *os.Root, dir, archive string) (resultErr error) {
	intentDir, err := openPublicationDirectory(journal, p.FileID)
	if err != nil {
		return err
	}
	// Close the child handle before finalization can remove the directory.
	defer func() { resultErr = errors.Join(resultErr, intentDir.Close()) }()
	if err := LinkPublishedArchive(archive, filepath.Join(dir, witnessName)); err != nil {
		return err
	}
	f, err := intentDir.OpenFile("intent.tmp", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	encErr := json.NewEncoder(f).Encode(p)
	if err := errors.Join(encErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := intentDir.Rename("intent.tmp", intentFileName); err != nil {
		return err
	}
	return errors.Join(syncPublicationDir(intentDir), syncPublicationDir(journal))
}

func (p *UploadPublication) finish(ctx context.Context, dir string) error {
	// A delayed Redis recovery must never materialize an expired private
	// witness, even if it runs before the independent disk worker.
	witness := filepath.Join(dir, witnessName)
	info, err := os.Lstat(witness)
	if os.IsNotExist(err) {
		// A disk pass may have retired the journal after it was enumerated.
		if _, dirErr := os.Lstat(dir); os.IsNotExist(dirErr) {
			return nil
		}
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("invalid publication witness")
	}
	if !info.ModTime().After(time.Now().Add(-maxArchiveRetention)) {
		return errPublicationOverdue
	}
	sess, index := UploadSessionRedisKeys(p.Session)
	conn, err := NewPool().GetContext(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	values, err := redis.Strings(redis.DoContext(conn, ctx, "HMGET", sess, "state", "publication_id"))
	if err != nil {
		return err
	}
	if len(values) != 2 {
		return errors.New("invalid publication state")
	}
	if values[1] != p.FileID || values[0] != "finalizing" {
		if values[1] == p.FileID && values[0] == "ready" {
			return removePublicationJournal(p.FileID)
		}
		// The creator receipt can expire earlier than a published share.
		// Confirm the durable encrypted file record before undoing a stale intent.
		stored, lookupErr := redis.Bytes(redis.DoContext(conn, ctx, "HGET", REDIS_PREFIX+"file_"+p.FileID, "token"))
		if lookupErr != nil && !errors.Is(lookupErr, redis.ErrNil) {
			return lookupErr
		}
		if len(stored) > 0 && bytes.Equal(stored, p.FileCipher) {
			return removePublicationJournal(p.FileID)
		}
		// A completed/expired or never-bound intent may only remove the file
		// it can identify by its own still-present hard link.
		if err = removeOwnedPublication(p.FileID); err != nil {
			return err
		}
		return removePublicationJournal(p.FileID)
	}
	// A persisted intent may come from an earlier archive writer. Reject its
	// format before exposing a file or committing new share metadata.
	if !ValidFileArchiveFormat(p.Format, p.PasswordID != "") {
		return p.reject(ctx, errPublicationUnsupportedFormat)
	}
	dest := filepath.Join(FILEFOLDER, p.FileID+".zip")
	if err = os.Link(witness, dest); err != nil {
		if !os.IsExist(err) {
			return err
		}
		same, err := samePublicationFile(witness, dest)
		if err != nil {
			return err
		}
		if !same {
			if err = markPublicationCollision(p.FileID); err != nil {
				return err
			}
			if err = InterruptUploadPublication(ctx, p.Session, p.FileID); err != nil {
				return err
			}
			if err = removePublicationJournal(p.FileID); err != nil {
				return err
			}
			return errPublicationIsolated
		}
	}
	disk, err := openRuntimeArchiveRoot(FILEFOLDER)
	if err != nil {
		return err
	}
	if err = errors.Join(syncPublicationDir(disk), disk.Close()); err != nil {
		return err
	}
	maxKeys, err := redisShareCreationMaxKeys()
	if err != nil {
		return err
	}
	code, err := redis.Int(commitUploadPublication.DoContext(ctx, conn, sess, index, REDIS_PREFIX+"file_"+p.FileID, REDIS_PREFIX+p.PasswordID, p.Session, p.FileID, p.TTLSeconds, p.Views, p.Deletable, p.Format, p.FileCipher, p.PasswordID, p.PasswordCipher, p.Result, p.ConfirmationDigest, maxKeys))
	if err != nil {
		return err
	}
	if code != 1 && code != 2 {
		if code == -2 || code == -3 {
			return p.reject(ctx, errPublicationRejected)
		}
		return errors.New("publication could not commit")
	}
	return removePublicationJournal(p.FileID)
}

func (p *UploadPublication) reject(ctx context.Context, reason error) error {
	if err := InterruptUploadPublication(ctx, p.Session, p.FileID); err != nil {
		return err
	}
	if err := removeOwnedPublication(p.FileID); err != nil {
		return err
	}
	if err := removePublicationJournal(p.FileID); err != nil {
		return err
	}
	return reason
}

func samePublicationFile(a, b string) (bool, error) {
	first, err := os.Lstat(a)
	if err != nil {
		return false, err
	}
	second, err := os.Lstat(b)
	if err != nil {
		return false, err
	}
	return first.Mode().IsRegular() && second.Mode().IsRegular() && os.SameFile(first, second), nil
}

func removeOwnedPublication(id string) error {
	root, err := openRuntimeArchiveRoot(FILEFOLDER)
	if err != nil {
		return err
	}
	defer root.Close()
	dest := id + ".zip"
	current, err := root.Lstat(dest)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	witness, err := root.Lstat(filepath.Join(journalDirName, id, witnessName))
	if err != nil {
		return err
	}
	if !current.Mode().IsRegular() || !witness.Mode().IsRegular() || !os.SameFile(current, witness) {
		return markPublicationCollision(id)
	}
	return root.Remove(dest)
}

func markPublicationCollision(id string) error {
	if !canonicalArchiveID(id) {
		return errors.New("invalid publication identifier")
	}
	disk, journal, err := openPublicationStorage()
	if err != nil {
		return err
	}
	defer disk.Close()
	defer journal.Close()
	f, err := journal.OpenFile("collision-"+id, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close(), syncPublicationDir(journal))
}

// The cleaner calls this after first observing the file, before removing it.
// A witness is created before the public hard link and survives until Redis commit.
func guardedUploadPublication(root *os.Root, id string) (bool, error) {
	for _, name := range []string{id, retiredPublicationPrefix + id, "collision-" + id} {
		_, err := root.Lstat(filepath.Join(journalDirName, name))
		if err == nil {
			return true, nil
		}
		if !os.IsNotExist(err) {
			return false, err
		}
	}
	return false, nil
}

func ReconcileUploadPublications(ctx context.Context) error {
	root, err := publicationRoot()
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !canonicalArchiveID(entry.Name()) {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		f, err := os.Open(filepath.Join(dir, intentFileName))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		var p UploadPublication
		err = json.NewDecoder(io.LimitReader(f, 256<<10)).Decode(&p)
		err = errors.Join(err, f.Close())
		if err != nil || p.FileID != entry.Name() || !canonicalArchiveID(p.Session) || (p.PasswordID != "" && !canonicalArchiveID(p.PasswordID)) {
			return errors.New("invalid publication journal")
		}
		unlock, err := LockUploadSession(p.Session)
		if err != nil {
			_, code := UploadSessionHTTPError(err)
			if code == "busy" {
				continue
			}
			return err
		}
		err = p.finish(ctx, dir)
		unlock()
		if errors.Is(err, errPublicationOverdue) {
			continue // The disk worker owns retirement and never requires Redis.
		}
		if errors.Is(err, errPublicationIsolated) || errors.Is(err, errPublicationRejected) ||
			errors.Is(err, errPublicationUnsupportedFormat) {
			log.WithField("archive", p.FileID).Warn(err.Error())
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}
