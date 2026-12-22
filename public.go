package main

import (
	"fmt"
	"html"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"time"
)

type countingWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *countingWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *countingWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (a *App) clientIP(r *http.Request) string {
	if a.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			// 取最后一段：那是紧邻的受信反代追加的真实来源；
			// 第一段是访客可自填的，拿它做 PIN 限流键会被换着填绕过锁定。
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
		if xri := r.Header.Get("X-Real-IP"); xri != "" {
			return strings.TrimSpace(xri)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func securityHeaders(w http.ResponseWriter, protected bool) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	if protected {
		h.Set("Cache-Control", "private, no-store")
	}
}

func (a *App) PublicHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", a.handlePublic)
	return mux
}

func (a *App) handlePublic(w http.ResponseWriter, r *http.Request) {
	cw := &countingWriter{ResponseWriter: w}
	a.servePublic(cw, r)
}

func (a *App) logAccess(r *http.Request, site *Site, cred *Credential, method string, success bool, reason, filePath string, status int, bytes int64) {
	if site.Mode != "protected" {
		return
	}
	l := &AccessLog{
		TS: time.Now(), SiteID: site.ID, Slug: site.Slug, Method: method,
		Success: success, Reason: reason, IP: a.clientIP(r), UA: r.UserAgent(),
		Referer: stripKeyFromURL(r.Referer()), FilePath: filePath, Status: status, Bytes: bytes,
	}
	if cred != nil {
		l.CredentialID = cred.ID
		l.CredentialLabel = cred.Label
	}
	a.store.insertAccessLog(l)
}

// Referer 里可能带 k，脱敏后再记
func stripKeyFromURL(u string) string {
	if i := strings.Index(u, "k="); i >= 0 {
		rest := u[i+2:]
		if j := strings.IndexAny(rest, "&#"); j >= 0 {
			return u[:i+2] + "***" + rest[j:]
		}
		return u[:i+2] + "***"
	}
	return u
}

func (a *App) servePublic(w *countingWriter, r *http.Request) {
	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	if trimmed == "" || trimmed == "favicon.ico" || trimmed == "robots.txt" {
		securityHeaders(w, false)
		http.NotFound(w, r)
		return
	}
	slug, rest, _ := strings.Cut(trimmed, "/")
	site, err := a.store.siteBySlug(slug)
	if err != nil || site == nil {
		securityHeaders(w, false)
		http.NotFound(w, r) // 不存在的 slug 不记日志，防扫描刷库
		return
	}
	protected := site.Mode == "protected"
	filePath := rest
	if filePath == "" {
		filePath = site.EntryFile
	}
	// /slug -> /slug/ 保证 HTML 相对链接正确（带 k 时在验证后一并跳转）
	if rest == "" && !strings.HasSuffix(r.URL.Path, "/") && r.URL.Query().Get("k") == "" && r.Method == http.MethodGet {
		if !protected || a.cookieCredential(r, site) != nil {
			http.Redirect(w, r, "/"+slug+"/", http.StatusFound)
			return
		}
	}

	if !site.Enabled || (site.ExpiresAt != nil && time.Now().After(*site.ExpiresAt)) {
		reason := "site_disabled"
		if site.Enabled {
			reason = "site_expired"
		}
		securityHeaders(w, protected)
		http.NotFound(w, r)
		a.logAccess(r, site, nil, "none", false, reason, filePath, 404, w.bytes)
		return
	}

	if !protected {
		a.serveFile(w, r, site, filePath, false)
		return
	}

	// ---- 受保护 ----
	// 1) QS / Header 密钥
	key, method := "", ""
	if k := r.URL.Query().Get("k"); k != "" {
		key, method = k, "qs"
	} else if k := r.Header.Get("X-Access-Key"); k != "" {
		key, method = k, "header"
	} else if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		key, method = strings.TrimPrefix(auth, "Bearer "), "header"
	}
	if key != "" {
		cred := a.credentialByQSKey(site.ID, key)
		if cred == nil {
			securityHeaders(w, true)
			a.writePasswordPage(w, r, site, "密钥无效", http.StatusUnauthorized)
			a.logAccess(r, site, nil, method, false, "invalid_key", filePath, w.status, w.bytes)
			return
		}
		if ok, reason := credentialUsable(cred); !ok {
			securityHeaders(w, true)
			a.writePasswordPage(w, r, site, "凭证已失效", http.StatusForbidden)
			a.logAccess(r, site, cred, method, false, reason, filePath, w.status, w.bytes)
			return
		}
		if credentialExhausted(cred) {
			securityHeaders(w, true)
			a.writePasswordPage(w, r, site, "访问次数已用完", http.StatusForbidden)
			a.logAccess(r, site, cred, method, false, "max_uses_reached", filePath, w.status, w.bytes)
			return
		}
		// 文件不存在不消耗次数
		if meta, _ := a.store.getFile(site.ID, filePath); meta == nil {
			securityHeaders(w, true)
			http.NotFound(w, r)
			a.logAccess(r, site, cred, method, false, "file_not_found", filePath, 404, w.bytes)
			return
		}
		a.store.markCredentialUsed(cred.ID)
		a.setSessionCookie(w, r, site, cred)
		raw := r.URL.Query().Get("raw") == "1" || method == "header"
		isNav := strings.Contains(r.Header.Get("Accept"), "text/html")
		if method == "qs" && !raw && isNav {
			// 浏览器导航：跳掉 k 参数，避免密钥留在地址栏/历史/Referer
			target := "/" + slug + "/"
			if rest != "" {
				target = "/" + slug + "/" + rest
			}
			securityHeaders(w, true)
			http.Redirect(w, r, target, http.StatusFound)
			a.logAccess(r, site, cred, method, true, "", filePath, w.status, w.bytes)
			return
		}
		a.serveFile(w, r, site, filePath, true)
		a.logAccess(r, site, cred, method, w.status >= 200 && w.status < 400, "", filePath, w.status, w.bytes)
		return
	}

	// 2) cookie 会话
	if cred := a.cookieCredential(r, site); cred != nil {
		if ok, reason := credentialUsable(cred); !ok {
			securityHeaders(w, true)
			a.writePasswordPage(w, r, site, "凭证已失效", http.StatusForbidden)
			a.logAccess(r, site, cred, "cookie", false, reason, filePath, w.status, w.bytes)
			return
		}
		a.store.touchCredential(cred.ID)
		a.serveFile(w, r, site, filePath, true)
		success := w.status >= 200 && w.status < 400
		reason := ""
		if !success {
			reason = "file_not_found"
		}
		a.logAccess(r, site, cred, "cookie", success, reason, filePath, w.status, w.bytes)
		return
	}

	// 3) PIN 提交
	if r.Method == http.MethodPost {
		a.handlePIN(w, r, site, filePath, rest)
		return
	}

	// 4) 无凭证：密码页
	securityHeaders(w, true)
	a.writePasswordPage(w, r, site, "", http.StatusUnauthorized)
	a.logAccess(r, site, nil, "none", false, "no_credential", filePath, w.status, w.bytes)
}

func (a *App) credentialByQSKey(siteID, key string) *Credential {
	creds, err := a.store.listCredentials(siteID)
	if err != nil {
		return nil
	}
	h := hashToken(key)
	for _, c := range creds {
		if c.qsHash != "" && c.qsHash == h {
			return c
		}
	}
	return nil
}

func (a *App) cookieName(site *Site) string { return "sh_" + site.ID[:8] }

func (a *App) setSessionCookie(w http.ResponseWriter, r *http.Request, site *Site, cred *Credential) {
	hours := a.settings().SessionHours
	expiry := time.Now().Add(time.Duration(hours) * time.Hour)
	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName(site),
		Value:    a.makeCookieValue(site.ID, cred.ID, expiry),
		Path:     "/" + site.Slug,
		Expires:  expiry,
		MaxAge:   hours * 3600,
		HttpOnly: true,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		SameSite: http.SameSiteLaxMode,
	})
}

func (a *App) cookieCredential(r *http.Request, site *Site) *Credential {
	cookie, err := r.Cookie(a.cookieName(site))
	if err != nil {
		return nil
	}
	credID := a.parseCookieValue(site.ID, cookie.Value)
	if credID == "" {
		return nil
	}
	cred, err := a.store.credentialByID(credID)
	if err != nil || cred == nil || cred.SiteID != site.ID {
		return nil
	}
	return cred
}

func (a *App) handlePIN(w *countingWriter, r *http.Request, site *Site, filePath, rest string) {
	securityHeaders(w, true)
	limitKey := a.clientIP(r) + "|" + site.Slug
	if a.limiter.isLocked(limitKey) {
		a.writePasswordPage(w, r, site, "尝试次数过多，请稍后再试", http.StatusTooManyRequests)
		a.logAccess(r, site, nil, "pin", false, "locked", filePath, w.status, w.bytes)
		return
	}
	r.ParseForm()
	pin := strings.TrimSpace(r.FormValue("pin"))
	creds, _ := a.store.listCredentials(site.ID)
	var matched *Credential
	for _, c := range creds {
		if c.pinHash != "" && verifyPIN(pin, c.pinHash) {
			matched = c
			break
		}
	}
	if matched == nil {
		a.limiter.recordFailure(limitKey)
		a.writePasswordPage(w, r, site, "密码不正确", http.StatusUnauthorized)
		a.logAccess(r, site, nil, "pin", false, "invalid_pin", filePath, w.status, w.bytes)
		return
	}
	if ok, reason := credentialUsable(matched); !ok {
		a.writePasswordPage(w, r, site, "凭证已失效", http.StatusForbidden)
		a.logAccess(r, site, matched, "pin", false, reason, filePath, w.status, w.bytes)
		return
	}
	if credentialExhausted(matched) {
		a.writePasswordPage(w, r, site, "访问次数已用完", http.StatusForbidden)
		a.logAccess(r, site, matched, "pin", false, "max_uses_reached", filePath, w.status, w.bytes)
		return
	}
	a.limiter.recordSuccess(limitKey)
	a.store.markCredentialUsed(matched.ID)
	a.setSessionCookie(w, r, site, matched)
	target := "/" + site.Slug + "/"
	if rest != "" {
		target = "/" + site.Slug + "/" + rest
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
	a.logAccess(r, site, matched, "pin", true, "", filePath, w.status, w.bytes)
}

func (a *App) serveFile(w *countingWriter, r *http.Request, site *Site, filePath string, protected bool) {
	securityHeaders(w, protected)
	clean, err := sanitizeFileName(filePath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	meta, err := a.store.getFile(site.ID, clean)
	if err != nil || meta == nil {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(a.store.filePath(site.ID, clean))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", meta.Mime)
	if fileExt(clean) == "doc" {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", path.Base(clean)))
	} else {
		w.Header().Set("Content-Disposition", "inline")
	}
	if !protected {
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("ETag", `"`+meta.SHA256[:16]+`"`)
	}
	http.ServeContent(w, r, path.Base(clean), stat.ModTime(), f)
}

func (a *App) writePasswordPage(w http.ResponseWriter, r *http.Request, site *Site, errMsg string, status int) {
	title := site.Title
	if title == "" {
		title = "受保护的内容"
	}
	errHTML := ""
	if errMsg != "" {
		errHTML = `<p class="err">` + html.EscapeString(errMsg) + `</p>`
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;
background:#f5f6f8;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:16px}
.card{background:#fff;border-radius:16px;padding:32px 28px;width:100%%;max-width:360px;
box-shadow:0 4px 24px rgba(0,0,0,.08);text-align:center}
h1{font-size:18px;margin:0 0 8px;color:#222}p{color:#888;font-size:14px;margin:0 0 20px}
.err{color:#d33;margin-bottom:12px}
input{width:100%%;font-size:28px;letter-spacing:12px;text-align:center;padding:12px;
border:1.5px solid #ddd;border-radius:10px;outline:none}
input:focus{border-color:#4a7dff}
button{width:100%%;margin-top:16px;padding:13px;font-size:16px;border:0;border-radius:10px;
background:#4a7dff;color:#fff;cursor:pointer}
button:active{background:#3a68dd}
</style></head><body>
<div class="card"><h1>%s</h1><p>请输入六位访问密码</p>%s
<form method="post" action="">
<input name="pin" type="password" inputmode="numeric" pattern="[0-9]*" maxlength="6"
 autocomplete="one-time-code" autofocus placeholder="••••••">
<button type="submit">进入</button></form></div>
</body></html>`, html.EscapeString(title), html.EscapeString(title), errHTML)
}
