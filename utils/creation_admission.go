package utils

import (
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/gomodule/redigo/redis"
)

const creationWindow = 24 * time.Hour

// GCRA stores when the global burst would be fully replenished. Redis TIME
// makes all workers share a clock. Store integral milliseconds, and never
// refresh state or spend a slot for a denied request.
const creationAdmissionLua = `
local perLimit = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local burst = tonumber(ARGV[3])
local interval = tonumber(ARGV[4])
local horizon = burst * interval
local session = KEYS[3]
if session then
    local state, owner, generation, charged = unpack(redis.call('HMGET', session,
        'state', 'creator', 'generation', 'file_create_charged'))
    if state ~= 'finalizing' or owner ~= ARGV[5] or generation ~= ARGV[6] then
        return redis.error_reply('file creation session unavailable')
    end
    if charged == '1' then return 0 end
    if charged and charged ~= '0' then return redis.error_reply('invalid admission marker') end
end
` + admissionReadCounterLua + `
local retry = 0
local per, perTTL
if perLimit > 0 then
    per, perTTL = readCounter(KEYS[1])
    if not per then return redis.error_reply('invalid admission counter') end
    if per >= perLimit then retry = perTTL end
end

local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
local old = redis.call('GET', KEYS[2])
local oldTTL = 0
local tat = now
if old then
    tat = tonumber(old)
    oldTTL = redis.call('PTTL', KEYS[2])
    if not tat or tat ~= math.floor(tat) or tat < 0 or tat > now + window or oldTTL < 0 or oldTTL > window then
        return redis.error_reply('invalid creation budget')
    end
end
local nextTime = math.max(now, tat) + interval
retry = math.max(retry, nextTime - now - horizon)
if retry > 0 then return retry end

-- A prepared upload spends once, even if publication retries. On a
-- partial write failure, restore the previous budget and release the marker.
if session then redis.call('HSET', session, 'file_create_charged', '1') end
local globalWrite = redis.pcall('SET', KEYS[2], string.format('%.0f', nextTime), 'PX', nextTime - now)
if type(globalWrite) == 'table' and globalWrite.err then
    if session then redis.call('HSET', session, 'file_create_charged', '0') end
    return globalWrite
end
if perLimit > 0 then
    local perWrite = redis.pcall('SET', KEYS[1], per + 1, 'PX', perTTL)
    if type(perWrite) == 'table' and perWrite.err then
        if session then redis.call('HSET', session, 'file_create_charged', '0') end
        if old then
            redis.call('SET', KEYS[2], old, 'PX', math.max(1, oldTTL))
        else
            redis.call('DEL', KEYS[2])
        end
        return perWrite
    end
end
return 0
`

var creationAdmission = redis.NewScript(2, creationAdmissionLua)
var preparedCreationAdmission = redis.NewScript(3, creationAdmissionLua)

type creationPolicy struct {
	action, env             string
	perClient, burst, limit int
	refillSeconds           int
}

var fileCreation = creationPolicy{"file_create", "OKURU_FILE_CREATION_", 20, 10, 100, 864}
var secretCreation = creationPolicy{"secret_create", "OKURU_SECRET_CREATION_", 50, 40, 400, 216}

// FileCreationDelay admits a native or direct file creation when the delay is zero.
func FileCreationDelay(r *http.Request) (time.Duration, error) {
	return fileCreation.delay(r, "", "")
}

// PreparedFileCreationDelay shares the file budget and charges a session at most once.
func PreparedFileCreationDelay(r *http.Request, id, bearer string) (time.Duration, error) {
	if !validUploadID(id) || !validUploadSecret(bearer) {
		return 0, ErrAdmissionUnavailable
	}
	return fileCreation.delay(r, id, bearer)
}

// SecretCreationDelay shares a single budget between the web and API routes.
func SecretCreationDelay(r *http.Request) (time.Duration, error) {
	return secretCreation.delay(r, "", "")
}

func creationInt(name string, fallback, maximum int) int {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 || n > maximum {
		return 0
	}
	return n
}

func (policy creationPolicy) delay(r *http.Request, id, bearer string) (time.Duration, error) {
	burst := creationInt(policy.env+"BURST", policy.burst, policy.limit)
	interval := creationInt(policy.env+"REFILL_SECONDS", policy.refillSeconds, 3600)
	if burst == 0 || interval == 0 || burst*interval > int(creationWindow/time.Second) {
		return 0, ErrAdmissionUnavailable
	}
	identity, err := ClientIdentity(r)
	if err != nil {
		return 0, err
	}
	perClient := policy.perClient
	if SharedClientIdentity(identity) {
		// Shared proxy traffic must replenish globally, not hit a second
		// daily limit for visitors who cannot be distinguished safely.
		perClient = 0
	}
	perKey, globalKey := admissionKeys(identity, policy.action)
	conn := NewPool().Get()
	defer conn.Close()
	if conn.Err() != nil {
		return 0, ErrAdmissionUnavailable
	}
	// The legacy daily global counter may exist during migration. Do not
	// interpret it as a timestamp. Preserve the existing per-client keys.
	args := redis.Args{}.Add(perKey, globalKey+"_v2")
	script := creationAdmission
	if id != "" {
		script = preparedCreationAdmission
		key, _ := UploadSessionRedisKeys(id)
		args = args.Add(key)
	}
	args = args.Add(perClient, creationWindow.Milliseconds(), burst, interval*1000)
	if id != "" {
		args = args.Add(uploadDigest(bearer), sessionGeneration())
	}
	ms, err := redis.Int64(script.Do(conn, args...))
	if err != nil || ms < 0 || ms > creationWindow.Milliseconds() {
		return 0, ErrAdmissionUnavailable
	}
	return time.Duration(ms) * time.Millisecond, nil
}
