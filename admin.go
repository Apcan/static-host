package main

import (
	"embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"
)

//go:embed all:web/dist
var adminDist embed.FS

func (a *App) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	dist, _ := fs.Sub(adminDist, "web/dist")
	fileServer := http.FileServer(http.FS(dist))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// React 构建产物（web/dist 已提交进仓库，镜像直接内嵌）；未知路径回退 index.html
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" {
			p = "index.html"
		}
		if _, err := fs.Stat(dist, p); err != nil {
			r.URL.Path = "/"
		}
		fileServer.ServeHTTP(w, r)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/mcp", a.handleMCP)
	mux.HandleFunc("/api/", a.handleAdminAPI)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func writeErr(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}
func decodeJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

func (a *App) handleAdminAPI(w http.ResponseWriter, r *http.Request) {
	// 管理端本身不做登录鉴权：由前面的 tinyauth / 反代负责（见 README）。
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/") // api, ...
	if len(parts) < 2 {
		writeErr(w, 404, fmt.Errorf("not found"))
		return
	}
	switch parts[1] {
	case "sites":
		a.apiSites(w, r, parts[2:])
	case "logs":
		a.apiLogs(w, r, parts[2:])
	case "settings":
		a.apiSettings(w, r)
	case "mcp-tokens":
		a.apiMCPTokens(w, r, parts[2:])
	case "audit":
		logs, err := a.store.listAudit(100)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, logs)
	default:
		writeErr(w, 404, fmt.Errorf("not found"))
	}
}

func (a *App) apiSites(w http.ResponseWriter, r *http.Request, rest []string) {
	// /api/sites
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			sites, err := a.store.listSites()
			if err != nil {
				writeErr(w, 500, err)
				return
			}
			writeJSON(w, 200, sites)
		case http.MethodPost:
			var in SiteInput
			if err := decodeJSON(r, &in); err != nil {
				writeErr(w, 400, err)
				return
			}
			site, err := a.createSite(in)
			if err != nil {
				writeErr(w, 400, err)
				return
			}
			a.store.insertAudit("admin", "create_site", site.Slug)
			writeJSON(w, 201, site)
		default:
			writeErr(w, 405, fmt.Errorf("method not allowed"))
		}
		return
	}
	siteID := rest[0]
	// /api/sites/{id}
	if len(rest) == 1 {
		switch r.Method {
		case http.MethodGet:
			site, err := a.store.siteByID(siteID)
			if err != nil || site == nil {
				writeErr(w, 404, fmt.Errorf("site 不存在"))
				return
			}
			files, _ := a.store.listFiles(siteID)
			creds, _ := a.store.listCredentials(siteID)
			writeJSON(w, 200, map[string]any{"site": site, "files": files, "credentials": creds})
		case http.MethodPut:
			var in SiteInput
			if err := decodeJSON(r, &in); err != nil {
				writeErr(w, 400, err)
				return
			}
			site, err := a.updateSite(siteID, in)
			if err != nil {
				writeErr(w, 400, err)
				return
			}
			a.store.insertAudit("admin", "update_site", site.Slug)
			writeJSON(w, 200, site)
		case http.MethodDelete:
			site, _ := a.store.siteByID(siteID)
			if err := a.store.deleteSite(siteID); err != nil {
				writeErr(w, 500, err)
				return
			}
			if site != nil {
				a.store.insertAudit("admin", "delete_site", site.Slug)
			}
			writeJSON(w, 200, map[string]bool{"ok": true})
		default:
			writeErr(w, 405, fmt.Errorf("method not allowed"))
		}
		return
	}
	switch rest[1] {
	case "files":
		a.apiFiles(w, r, siteID, rest[2:])
	case "credentials":
		a.apiCredentials(w, r, siteID, rest[2:])
	case "versions":
		if r.Method == http.MethodGet {
			versions, err := a.store.listVersions(siteID, r.URL.Query().Get("name"))
			if err != nil {
				writeErr(w, 500, err)
				return
			}
			writeJSON(w, 200, versions)
			return
		}
		if r.Method == http.MethodPost && len(rest) == 3 && rest[2] == "rollback" {
			var in struct {
				VersionID string `json:"version_id"`
			}
			if err := decodeJSON(r, &in); err != nil {
				writeErr(w, 400, err)
				return
			}
			meta, err := a.rollbackFile(siteID, in.VersionID)
			if err != nil {
				writeErr(w, 400, err)
				return
			}
			a.store.insertAudit("admin", "rollback_file", meta.Name)
			writeJSON(w, 200, meta)
			return
		}
		writeErr(w, 405, fmt.Errorf("method not allowed"))
	default:
		writeErr(w, 404, fmt.Errorf("not found"))
	}
}

func (a *App) apiFiles(w http.ResponseWriter, r *http.Request, siteID string, rest []string) {
	if len(rest) == 1 && rest[0] == "text" && r.Method == http.MethodPost {
		var in struct {
			Name    string `json:"name"`
			Content string `json:"content"`
		}
		if err := decodeJSON(r, &in); err != nil {
			writeErr(w, 400, err)
			return
		}
		meta, err := a.saveFile(siteID, in.Name, []byte(in.Content))
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		a.store.insertAudit("admin", "save_text_file", meta.Name)
		writeJSON(w, 200, meta)
		return
	}
	switch r.Method {
	case http.MethodGet:
		files, err := a.store.listFiles(siteID)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, files)
	case http.MethodPost:
		// multipart 上传，字段 file，可带 name 覆盖文件名
		maxBytes := int64(a.settings().MaxUploadMB)*1024*1024 + 1024*1024
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		if err := r.ParseMultipartForm(8 << 20); err != nil {
			writeErr(w, 400, fmt.Errorf("上传解析失败：%v", err))
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			writeErr(w, 400, fmt.Errorf("缺少 file 字段"))
			return
		}
		defer file.Close()
		data, err := io.ReadAll(file)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		name := r.FormValue("name")
		if name == "" {
			name = header.Filename
		}
		meta, err := a.saveFile(siteID, name, data)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		a.store.insertAudit("admin", "upload_file", meta.Name)
		writeJSON(w, 201, meta)
	case http.MethodDelete:
		name := r.URL.Query().Get("name")
		if name == "" {
			writeErr(w, 400, fmt.Errorf("缺少 name 参数"))
			return
		}
		if err := a.store.deleteFile(siteID, name); err != nil {
			writeErr(w, 500, err)
			return
		}
		a.store.insertAudit("admin", "delete_file", name)
		writeJSON(w, 200, map[string]bool{"ok": true})
	default:
		writeErr(w, 405, fmt.Errorf("method not allowed"))
	}
}

func (a *App) apiCredentials(w http.ResponseWriter, r *http.Request, siteID string, rest []string) {
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			creds, err := a.store.listCredentials(siteID)
			if err != nil {
				writeErr(w, 500, err)
				return
			}
			writeJSON(w, 200, creds)
		case http.MethodPost:
			var in CredentialInput
			if err := decodeJSON(r, &in); err != nil {
				writeErr(w, 400, err)
				return
			}
			cred, qsPlain, shortPlain, err := a.createCredential(siteID, in)
			if err != nil {
				writeErr(w, 400, err)
				return
			}
			a.store.insertAudit("admin", "create_credential", cred.Label)
			writeJSON(w, 201, credentialResult(a, cred, qsPlain, shortPlain))
		default:
			writeErr(w, 405, fmt.Errorf("method not allowed"))
		}
		return
	}
	credID := rest[0]
	switch r.Method {
	case http.MethodPut:
		var in CredentialInput
		if err := decodeJSON(r, &in); err != nil {
			writeErr(w, 400, err)
			return
		}
		cred, qsPlain, shortPlain, err := a.updateCredential(credID, in)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		a.store.insertAudit("admin", "update_credential", cred.Label)
		writeJSON(w, 200, credentialResult(a, cred, qsPlain, shortPlain))
	case http.MethodDelete:
		if err := a.store.deleteCredential(credID); err != nil {
			writeErr(w, 500, err)
			return
		}
		a.store.insertAudit("admin", "delete_credential", credID)
		writeJSON(w, 200, map[string]bool{"ok": true})
	default:
		writeErr(w, 405, fmt.Errorf("method not allowed"))
	}
}

// credentialResult 组装创建/重置凭证的返回：明文（QS/短链码）只在这一次出现。
// target_path 是这条凭证指向的完整站内路径（文件级带文件名，空间级带入口文件），
// 前端拼上公开基础 URL 即得可直接复制的访问串。
func credentialResult(a *App, cred *Credential, qsPlain, shortPlain string) map[string]any {
	site, _ := a.store.siteByID(cred.SiteID)
	target := ""
	if site != nil {
		if cred.FileName != "" {
			target = "/" + site.Slug + "/" + cred.FileName
		} else {
			target = "/" + site.Slug + "/"
		}
	}
	shortPath := ""
	if shortPlain != "" {
		shortPath = "/s/" + shortPlain
	}
	return map[string]any{
		"credential": cred, "qs_key": qsPlain,
		"short_code": shortPlain, "short_path": shortPath, "target_path": target,
	}
}

func (a *App) apiLogs(w http.ResponseWriter, r *http.Request, rest []string) {
	if len(rest) == 1 && rest[0] == "cleanup" && r.Method == http.MethodPost {
		var in struct {
			Days int `json:"days"`
		}
		if err := decodeJSON(r, &in); err != nil || in.Days < 0 {
			writeErr(w, 400, fmt.Errorf("days 不合法"))
			return
		}
		n, err := a.store.cleanupAccessLogs(in.Days)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		a.store.insertAudit("admin", "cleanup_logs", strconv.FormatInt(n, 10))
		writeJSON(w, 200, map[string]any{"deleted": n})
		return
	}
	q := r.URL.Query()
	filter := LogFilter{
		SiteID:       q.Get("site_id"),
		CredentialID: q.Get("credential_id"),
		Success:      q.Get("success"),
	}
	if len(rest) == 1 && rest[0] == "export.csv" {
		filter.Page, filter.PageSize = 1, 500
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=access-logs.csv")
		cw := csv.NewWriter(w)
		cw.Write([]string{"time", "slug", "credential", "method", "success", "reason", "ip", "ua", "referer", "file", "status", "bytes"})
		for page := 1; ; page++ {
			filter.Page = page
			logs, total, err := a.store.queryAccessLogs(filter)
			if err != nil || len(logs) == 0 {
				break
			}
			for _, l := range logs {
				cw.Write([]string{
					l.TS.Format(time.RFC3339), l.Slug, l.CredentialLabel, l.Method,
					strconv.FormatBool(l.Success), l.Reason, l.IP, l.UA, l.Referer,
					l.FilePath, strconv.Itoa(l.Status), strconv.FormatInt(l.Bytes, 10),
				})
			}
			if page*filter.PageSize >= total {
				break
			}
		}
		cw.Flush()
		return
	}
	filter.Page, _ = strconv.Atoi(q.Get("page"))
	filter.PageSize, _ = strconv.Atoi(q.Get("page_size"))
	logs, total, err := a.store.queryAccessLogs(filter)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"logs": logs, "total": total, "page": filter.Page})
}

func (a *App) apiSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, a.settings())
	case http.MethodPut:
		var s Settings
		if err := decodeJSON(r, &s); err != nil {
			writeErr(w, 400, err)
			return
		}
		if err := a.saveSettings(s); err != nil {
			writeErr(w, 400, err)
			return
		}
		a.store.insertAudit("admin", "update_settings", "")
		writeJSON(w, 200, a.settings())
	default:
		writeErr(w, 405, fmt.Errorf("method not allowed"))
	}
}

// adminBaseURL 从当前请求推导管理端对外地址（反代后看 X-Forwarded-*）。
func adminBaseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if p := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); p == "https" || p == "http" {
		scheme = p
	}
	host := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0])
	if host == "" {
		host = r.Host
	}
	if host == "" || strings.ContainsAny(host, " /\\") {
		return "http://<管理端域名>"
	}
	return scheme + "://" + host
}

func (a *App) apiMCPTokens(w http.ResponseWriter, r *http.Request, rest []string) {
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			tokens, err := a.store.listMCPTokens()
			if err != nil {
				writeErr(w, 500, err)
				return
			}
			writeJSON(w, 200, tokens)
		case http.MethodPost:
			var in struct {
				Label string `json:"label"`
				Scope string `json:"scope"`
			}
			if err := decodeJSON(r, &in); err != nil {
				writeErr(w, 400, err)
				return
			}
			if in.Scope != "write" {
				in.Scope = "read"
			}
			plain := randomToken("mcp_")
			tok := &MCPToken{ID: randomID(), Label: in.Label, Scope: in.Scope, CreatedAt: time.Now(), tokenHash: hashToken(plain)}
			if err := a.store.insertMCPToken(tok); err != nil {
				writeErr(w, 500, err)
				return
			}
			a.store.insertAudit("admin", "create_mcp_token", in.Label+" ("+in.Scope+")")
			// MCP 在管理端端口上，地址必须用管理端域名（当前请求的 Host），
			// 不能用公开基础 URL——那是 8080 静态端的域名，拼出来连不上。
			adminBase := adminBaseURL(r)
			snippet := map[string]any{
				"mcpServers": map[string]any{
					"static-host": map[string]any{
						"url":     adminBase + "/mcp",
						"headers": map[string]string{"Authorization": "Bearer " + plain},
					},
				},
			}
			writeJSON(w, 201, map[string]any{"token": plain, "scope": in.Scope, "label": in.Label, "config_snippet": snippet})
		default:
			writeErr(w, 405, fmt.Errorf("method not allowed"))
		}
		return
	}
	if r.Method == http.MethodDelete {
		if err := a.store.deleteMCPToken(rest[0]); err != nil {
			writeErr(w, 500, err)
			return
		}
		a.store.insertAudit("admin", "delete_mcp_token", rest[0])
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	writeErr(w, 405, fmt.Errorf("method not allowed"))
}
