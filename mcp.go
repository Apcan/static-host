package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// MCP Streamable HTTP（无状态）：JSON-RPC 2.0，Bearer Token 鉴权。
// 管理端 UI 靠 tinyauth，/mcp 靠 Token —— 反代需让 /mcp 绕过 tinyauth（见 README）。

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func rpcResult(id json.RawMessage, result any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": result}
}
func rpcError(id json.RawMessage, code int, msg string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}}
}

var writeTools = map[string]bool{
	"create_site": true, "update_site": true, "delete_site": true,
	"update_text_file": true, "upload_base64": true, "delete_file": true,
	"create_credential": true, "update_credential": true, "delete_credential": true,
	"update_settings": true,
}

func (a *App) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, 405, fmt.Errorf("MCP 只支持 POST（Streamable HTTP 无状态模式）"))
		return
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		writeErr(w, 401, fmt.Errorf("缺少 Bearer Token"))
		return
	}
	token, err := a.store.mcpTokenByHash(hashToken(strings.TrimPrefix(auth, "Bearer ")))
	if err != nil || token == nil {
		writeErr(w, 401, fmt.Errorf("Token 无效"))
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, 400, rpcError(nil, -32700, "parse error"))
		return
	}
	// 通知类（无 id）直接 202
	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(req.Params, &params)
		version := params.ProtocolVersion
		if version == "" {
			version = "2025-03-26"
		}
		writeJSON(w, 200, rpcResult(req.ID, map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "static-host", "version": "0.1.0"},
		}))
	case "ping":
		writeJSON(w, 200, rpcResult(req.ID, map[string]any{}))
	case "tools/list":
		writeJSON(w, 200, rpcResult(req.ID, map[string]any{"tools": mcpToolDefs()}))
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeJSON(w, 200, rpcError(req.ID, -32602, "invalid params"))
			return
		}
		if writeTools[params.Name] && token.Scope != "write" {
			writeJSON(w, 200, rpcResult(req.ID, toolError("只读 token 不能调用写工具 "+params.Name)))
			return
		}
		result, err := a.callMCPTool(token, params.Name, params.Arguments)
		if err != nil {
			writeJSON(w, 200, rpcResult(req.ID, toolError(err.Error())))
			return
		}
		b, _ := json.Marshal(result)
		writeJSON(w, 200, rpcResult(req.ID, map[string]any{
			"content": []map[string]any{{"type": "text", "text": string(b)}},
		}))
	default:
		writeJSON(w, 200, rpcError(req.ID, -32601, "method not found: "+req.Method))
	}
}

func toolError(msg string) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": msg}},
		"isError": true,
	}
}

func toolDef(name, desc string, props map[string]any, required []string) map[string]any {
	schema := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		schema["required"] = required
	}
	return map[string]any{"name": name, "description": desc, "inputSchema": schema}
}
func prop(t, desc string) map[string]any { return map[string]any{"type": t, "description": desc} }

func mcpToolDefs() []map[string]any {
	return []map[string]any{
		toolDef("list_sites", "列出全部静态地址", map[string]any{}, nil),
		toolDef("get_site", "查看一个地址的详情（文件+凭证，不含密钥明文）",
			map[string]any{"site_id": prop("string", "site id"), "slug": prop("string", "或 slug")}, nil),
		toolDef("create_site", "新建静态地址",
			map[string]any{
				"slug": prop("string", "自定义 path，如 client-a"), "title": prop("string", "标题"),
				"mode":       prop("string", "public 或 protected（默认 protected）"),
				"entry_file": prop("string", "入口文件，默认 index.html"),
				"expires_at": prop("string", "过期时间 RFC3339，可空"),
			}, []string{"slug"}),
		toolDef("update_site", "修改地址（标题/模式/入口/启停/过期）",
			map[string]any{
				"site_id": prop("string", "site id"), "slug": prop("string", "新 slug"),
				"title": prop("string", "标题"), "mode": prop("string", "public/protected"),
				"entry_file": prop("string", "入口文件"), "enabled": prop("boolean", "是否启用"),
				"expires_at": prop("string", "过期时间 RFC3339，空字符串清除"),
			}, []string{"site_id"}),
		toolDef("delete_site", "删除地址及其全部文件/凭证/记录",
			map[string]any{"site_id": prop("string", "site id")}, []string{"site_id"}),
		toolDef("list_files", "列出地址下的文件",
			map[string]any{"site_id": prop("string", "site id")}, []string{"site_id"}),
		toolDef("update_text_file", "用文本内容创建/更新文件（HTML/JSON/YML 等，走上传检验）",
			map[string]any{
				"site_id": prop("string", "site id"), "name": prop("string", "文件名，如 index.html"),
				"content": prop("string", "文件文本内容"),
			}, []string{"site_id", "name", "content"}),
		toolDef("upload_base64", "用 base64 上传二进制文件（图片/PDF 等，走上传检验）",
			map[string]any{
				"site_id": prop("string", "site id"), "name": prop("string", "文件名"),
				"content_base64": prop("string", "base64 内容"),
			}, []string{"site_id", "name", "content_base64"}),
		toolDef("delete_file", "删除文件",
			map[string]any{"site_id": prop("string", "site id"), "name": prop("string", "文件名")},
			[]string{"site_id", "name"}),
		toolDef("list_credentials", "列出地址的访问凭证（不含明文）",
			map[string]any{"site_id": prop("string", "site id")}, []string{"site_id"}),
		toolDef("create_credential", "新建访问凭证：可设六位 PIN、生成 QS 密钥（明文只返回一次）",
			map[string]any{
				"site_id": prop("string", "site id"), "label": prop("string", "备注名，如 客户A"),
				"pin": prop("string", "六位数字 PIN，可空"), "generate_qs": prop("boolean", "是否生成 QS 密钥"),
				"file_name":  prop("string", "只管这个文件时填文件名，空=空间级"),
				"max_uses":   prop("integer", "最大进入次数，0=不限"),
				"expires_at": prop("string", "过期时间 RFC3339，可空"),
			}, []string{"site_id"}),
		toolDef("update_credential", "修改凭证：重置 PIN / 重新生成 QS 密钥（明文只返回一次）/ 启停 / 次数上限",
			map[string]any{
				"credential_id": prop("string", "凭证 id"), "label": prop("string", "备注名"),
				"pin": prop("string", "新 PIN"), "clear_pin": prop("boolean", "清除 PIN"),
				"generate_qs": prop("boolean", "重新生成 QS 密钥"), "clear_qs": prop("boolean", "清除 QS 密钥"),
				"enabled": prop("boolean", "是否启用"), "max_uses": prop("integer", "最大进入次数"),
				"expires_at": prop("string", "过期时间 RFC3339，空字符串清除"),
			}, []string{"credential_id"}),
		toolDef("delete_credential", "删除凭证",
			map[string]any{"credential_id": prop("string", "凭证 id")}, []string{"credential_id"}),
		toolDef("get_access_logs", "查询受保护地址的访问记录（筛选+分页）",
			map[string]any{
				"site_id": prop("string", "按 site 筛选"), "credential_id": prop("string", "按凭证筛选"),
				"success": prop("string", "1=成功 0=失败，空=全部"),
				"page":    prop("integer", "页码"), "page_size": prop("integer", "每页条数"),
			}, nil),
		toolDef("get_settings", "查看全局设置（扩展名白名单等）", map[string]any{}, nil),
		toolDef("update_settings", "修改全局设置",
			map[string]any{
				"allowed_exts":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "扩展名白名单"},
				"max_upload_mb":   prop("integer", "单文件大小上限 MB"),
				"session_hours":   prop("integer", "密码/QS 登录 cookie 时长（小时）"),
				"public_base_url": prop("string", "公开基础 URL，用于拼链接"),
				"admin_title":     prop("string", "管理端左上角名称，空=默认"),
			}, nil),
	}
}

func parseTimeArg(s string) *time.Time {
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil
	}
	return &t
}

func (a *App) resolveSiteID(args map[string]any) (string, error) {
	if id, _ := args["site_id"].(string); id != "" {
		return id, nil
	}
	if slug, _ := args["slug"].(string); slug != "" {
		site, err := a.store.siteBySlug(slug)
		if err != nil || site == nil {
			return "", fmt.Errorf("slug %q 不存在", slug)
		}
		return site.ID, nil
	}
	return "", fmt.Errorf("缺少 site_id 或 slug")
}

func (a *App) callMCPTool(token *MCPToken, name string, rawArgs json.RawMessage) (any, error) {
	args := map[string]any{}
	if len(rawArgs) > 0 {
		json.Unmarshal(rawArgs, &args)
	}
	str := func(k string) string { s, _ := args[k].(string); return s }
	actor := "mcp:" + token.Label
	audit := func(detail string) {
		if writeTools[name] {
			a.store.insertAudit(actor, name, detail)
		}
	}

	switch name {
	case "list_sites":
		return a.store.listSites()
	case "get_site":
		id, err := a.resolveSiteID(args)
		if err != nil {
			return nil, err
		}
		site, err := a.store.siteByID(id)
		if err != nil || site == nil {
			return nil, fmt.Errorf("site 不存在")
		}
		files, _ := a.store.listFiles(id)
		creds, _ := a.store.listCredentials(id)
		return map[string]any{"site": site, "files": files, "credentials": creds}, nil
	case "create_site":
		site, err := a.createSite(SiteInput{
			Slug: str("slug"), Title: str("title"), Mode: str("mode"),
			EntryFile: str("entry_file"), ExpiresAt: parseTimeArg(str("expires_at")),
		})
		if err == nil {
			audit(site.Slug)
		}
		return site, err
	case "update_site":
		id, err := a.resolveSiteID(args)
		if err != nil {
			return nil, err
		}
		in := SiteInput{Slug: str("slug"), Title: str("title"), Mode: str("mode"), EntryFile: str("entry_file")}
		if v, ok := args["enabled"].(bool); ok {
			in.Enabled = &v
		}
		if _, ok := args["expires_at"]; ok {
			in.ExpiresAt = parseTimeArg(str("expires_at"))
			in.ExpiresSet = true
		} else {
			if site, _ := a.store.siteByID(id); site != nil {
				in.ExpiresAt = site.ExpiresAt
			}
		}
		site, err := a.updateSite(id, in)
		if err == nil {
			audit(site.Slug)
		}
		return site, err
	case "delete_site":
		id, err := a.resolveSiteID(args)
		if err != nil {
			return nil, err
		}
		audit(id)
		return map[string]bool{"ok": true}, a.store.deleteSite(id)
	case "list_files":
		id, err := a.resolveSiteID(args)
		if err != nil {
			return nil, err
		}
		return a.store.listFiles(id)
	case "update_text_file":
		id, err := a.resolveSiteID(args)
		if err != nil {
			return nil, err
		}
		meta, err := a.saveFile(id, str("name"), []byte(str("content")))
		if err == nil {
			audit(meta.Name)
		}
		return meta, err
	case "upload_base64":
		id, err := a.resolveSiteID(args)
		if err != nil {
			return nil, err
		}
		data, err := base64.StdEncoding.DecodeString(str("content_base64"))
		if err != nil {
			return nil, fmt.Errorf("base64 解码失败")
		}
		meta, err := a.saveFile(id, str("name"), data)
		if err == nil {
			audit(meta.Name)
		}
		return meta, err
	case "delete_file":
		id, err := a.resolveSiteID(args)
		if err != nil {
			return nil, err
		}
		audit(str("name"))
		return map[string]bool{"ok": true}, a.store.deleteFile(id, str("name"))
	case "list_credentials":
		id, err := a.resolveSiteID(args)
		if err != nil {
			return nil, err
		}
		return a.store.listCredentials(id)
	case "create_credential":
		id, err := a.resolveSiteID(args)
		if err != nil {
			return nil, err
		}
		in := CredentialInput{
			FileName: str("file_name"),
			Label:    str("label"), PIN: str("pin"),
			GenerateQS: args["generate_qs"] == true,
			ExpiresAt:  parseTimeArg(str("expires_at")),
		}
		if v, ok := args["max_uses"].(float64); ok {
			n := int(v)
			in.MaxUses = &n
		}
		cred, qsPlain, shortPlain, err := a.createCredential(id, in)
		if err != nil {
			return nil, err
		}
		audit(cred.Label)
		return credentialResult(a, cred, qsPlain, shortPlain), nil
	case "update_credential":
		credID := str("credential_id")
		existing, _ := a.store.credentialByID(credID)
		if existing == nil {
			return nil, fmt.Errorf("凭证不存在")
		}
		in := CredentialInput{
			Label: str("label"), PIN: str("pin"),
			ClearPIN: args["clear_pin"] == true, GenerateQS: args["generate_qs"] == true,
			ClearQS: args["clear_qs"] == true, ExpiresAt: existing.ExpiresAt,
		}
		if _, ok := args["expires_at"]; ok {
			in.ExpiresAt = parseTimeArg(str("expires_at"))
		}
		if v, ok := args["enabled"].(bool); ok {
			in.Enabled = &v
		}
		if v, ok := args["max_uses"].(float64); ok {
			n := int(v)
			in.MaxUses = &n
		}
		cred, qsPlain, shortPlain, err := a.updateCredential(credID, in)
		if err != nil {
			return nil, err
		}
		audit(cred.Label)
		return credentialResult(a, cred, qsPlain, shortPlain), nil
	case "delete_credential":
		audit(str("credential_id"))
		return map[string]bool{"ok": true}, a.store.deleteCredential(str("credential_id"))
	case "get_access_logs":
		f := LogFilter{SiteID: str("site_id"), CredentialID: str("credential_id"), Success: str("success")}
		if v, ok := args["page"].(float64); ok {
			f.Page = int(v)
		}
		if v, ok := args["page_size"].(float64); ok {
			f.PageSize = int(v)
		}
		logs, total, err := a.store.queryAccessLogs(f)
		if err != nil {
			return nil, err
		}
		return map[string]any{"logs": logs, "total": total}, nil
	case "get_settings":
		return a.settings(), nil
	case "update_settings":
		s := a.settings()
		if v, ok := args["allowed_exts"].([]any); ok {
			s.AllowedExts = nil
			for _, e := range v {
				if es, ok := e.(string); ok {
					s.AllowedExts = append(s.AllowedExts, es)
				}
			}
		}
		if v, ok := args["max_upload_mb"].(float64); ok {
			s.MaxUploadMB = int(v)
		}
		if v, ok := args["session_hours"].(float64); ok {
			s.SessionHours = int(v)
		}
		if _, ok := args["public_base_url"]; ok {
			s.PublicBaseURL = str("public_base_url")
		}
		if _, ok := args["admin_title"]; ok {
			s.AdminTitle = str("admin_title")
		}
		if err := a.saveSettings(s); err != nil {
			return nil, err
		}
		audit("")
		return a.settings(), nil
	default:
		return nil, fmt.Errorf("未知工具 %s", name)
	}
}
