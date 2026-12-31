package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

func randomID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func randomToken(prefix string) string {
	b := make([]byte, 32)
	rand.Read(b)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// 短链随机码：12 字节随机，base64url 16 字符；服务端只存哈希。
func randomShortCode() string {
	b := make([]byte, 12)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// PIN 慢哈希：sha256 盐 + 多轮迭代，避免引入 bcrypt 依赖。
const pinIterations = 120000

func hashPIN(pin string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	h := pinDigest(pin, salt, pinIterations)
	return fmt.Sprintf("%d$%s$%s", pinIterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(h))
}

func pinDigest(pin string, salt []byte, iter int) []byte {
	h := sha256.Sum256(append(salt, []byte(pin)...))
	for i := 1; i < iter; i++ {
		h = sha256.Sum256(append(h[:], salt...))
	}
	return h[:]
}

func verifyPIN(pin, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 3 {
		return false
	}
	iter, err := strconv.Atoi(parts[0])
	if err != nil || iter < 1 || iter > 1000000 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[1])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil {
		return false
	}
	got := pinDigest(pin, salt, iter)
	return subtle.ConstantTimeCompare(got, want) == 1
}

func validPINFormat(pin string) bool {
	if len(pin) != 6 {
		return false
	}
	for _, c := range pin {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ---- 会话 cookie（HMAC 签名）----

func (a *App) cookieSecret() []byte {
	if len(a.secret) > 0 {
		return a.secret
	}
	s := a.store.getSetting("cookie_secret", "")
	if s == "" {
		s = randomToken("")
		a.store.setSetting("cookie_secret", s)
	}
	a.secret = []byte(s)
	return a.secret
}

func (a *App) makeCookieValue(siteID, credID string, expiry time.Time) string {
	payload := credID + "." + strconv.FormatInt(expiry.Unix(), 10)
	mac := hmac.New(sha256.New, a.cookieSecret())
	mac.Write([]byte(siteID + "|" + payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payload + "." + sig
}

// 返回 credentialID，校验失败返回 ""
func (a *App) parseCookieValue(siteID, value string) string {
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return ""
	}
	credID, expStr, sig := parts[0], parts[1], parts[2]
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return ""
	}
	mac := hmac.New(sha256.New, a.cookieSecret())
	mac.Write([]byte(siteID + "|" + credID + "." + expStr))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
		return ""
	}
	return credID
}

// ---- PIN 失败限流 ----

type rateLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
	locked   map[string]time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{failures: map[string][]time.Time{}, locked: map[string]time.Time{}}
}

// 返回是否处于锁定中
func (r *rateLimiter) isLocked(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	until, ok := r.locked[key]
	if !ok {
		return false
	}
	if time.Now().After(until) {
		delete(r.locked, key)
		return false
	}
	return true
}

// 记录一次失败；1 分钟内满 5 次锁定 5 分钟
func (r *rateLimiter) recordFailure(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-time.Minute)
	kept := r.failures[key][:0]
	for _, t := range r.failures[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	r.failures[key] = kept
	if len(kept) >= 5 {
		r.locked[key] = now.Add(5 * time.Minute)
		r.failures[key] = nil
	}
}

func (r *rateLimiter) recordSuccess(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.failures, key)
	delete(r.locked, key)
}
