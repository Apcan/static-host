package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type testEnv struct {
	app    *App
	pub    *httptest.Server
	admin  *httptest.Server
	client *http.Client
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	app, err := NewApp(Config{DataDir: t.TempDir(), SessionHours: 24, MaxUploadMB: 50, TrustProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	e := &testEnv{app: app}
	e.pub = httptest.NewServer(app.PublicHandler())
	e.admin = httptest.NewServer(app.AdminHandler())
	t.Cleanup(func() { e.pub.Close(); e.admin.Close() })
	e.client = &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return e
}

func (e *testEnv) adminJSON(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.admin.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	json.Unmarshal(data, &out)
	return resp.StatusCode, out
}

func (e *testEnv) get(t *testing.T, url string, headers map[string]string, cookies []*http.Cookie) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// 建一个受保护 site + index.html + 一条 PIN+QS 凭证，返回 siteID、qs 明文
func (e *testEnv) setupProtected(t *testing.T) (string, string) {
	t.Helper()
	code, site := e.adminJSON(t, "POST", "/api/sites", map[string]any{"slug": "client-a", "title": "客户A页", "mode": "protected"})
	if code != 201 {
		t.Fatalf("create site: %d %v", code, site)
	}
	siteID := site["id"].(string)
	code, _ = e.adminJSON(t, "POST", "/api/sites/"+siteID+"/files/text", map[string]any{
		"name": "index.html", "content": "<!DOCTYPE html><html><body>hello-secret</body></html>",
	})
	if code != 200 {
		t.Fatalf("save file: %d", code)
	}
	code, cred := e.adminJSON(t, "POST", "/api/sites/"+siteID+"/credentials", map[string]any{
		"label": "客户A", "pin": "123456", "generate_qs": true,
	})
	if code != 201 {
		t.Fatalf("create cred: %d %v", code, cred)
	}
	return siteID, cred["qs_key"].(string)
}

func TestProtectedFlowAndLogs(t *testing.T) {
	e := newTestEnv(t)
	siteID, qsKey := e.setupProtected(t)

	// 无凭证 -> 密码页 401
	resp, body := e.get(t, e.pub.URL+"/client-a/", map[string]string{"Accept": "text/html"}, nil)
	if resp.StatusCode != 401 || !strings.Contains(body, "六位访问密码") {
		t.Fatalf("password page: %d %s", resp.StatusCode, body)
	}
	// QS 错误 -> 401
	resp, _ = e.get(t, e.pub.URL+"/client-a/?k=k_wrong", map[string]string{"Accept": "text/html"}, nil)
	if resp.StatusCode != 401 {
		t.Fatalf("wrong qs: %d", resp.StatusCode)
	}
	// QS 正确 + 浏览器导航 -> 302 去掉 k + cookie
	resp, _ = e.get(t, e.pub.URL+"/client-a/?k="+qsKey, map[string]string{"Accept": "text/html"}, nil)
	if resp.StatusCode != 302 || strings.Contains(resp.Header.Get("Location"), "k=") {
		t.Fatalf("qs redirect: %d loc=%s", resp.StatusCode, resp.Header.Get("Location"))
	}
	cookies := resp.Cookies()
	if len(cookies) == 0 {
		t.Fatal("no session cookie")
	}
	// cookie 访问 -> 内容
	resp, body = e.get(t, e.pub.URL+"/client-a/", nil, cookies)
	if resp.StatusCode != 200 || !strings.Contains(body, "hello-secret") {
		t.Fatalf("cookie access: %d %s", resp.StatusCode, body)
	}
	// raw 模式直达
	resp, body = e.get(t, e.pub.URL+"/client-a/?k="+qsKey+"&raw=1", nil, nil)
	if resp.StatusCode != 200 || !strings.Contains(body, "hello-secret") {
		t.Fatalf("raw qs: %d %s", resp.StatusCode, body)
	}
	// Header 密钥直达
	resp, body = e.get(t, e.pub.URL+"/client-a/", map[string]string{"X-Access-Key": qsKey}, nil)
	if resp.StatusCode != 200 || !strings.Contains(body, "hello-secret") {
		t.Fatalf("header key: %d %s", resp.StatusCode, body)
	}
	// PIN 错误 -> 401；PIN 正确 -> 303 + cookie
	form := url.Values{"pin": {"000000"}}
	req, _ := http.NewRequest("POST", e.pub.URL+"/client-a/", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp2, err := e.client.Do(req)
	if err != nil || resp2.StatusCode != 401 {
		t.Fatalf("wrong pin: %v %d", err, resp2.StatusCode)
	}
	resp2.Body.Close()
	form.Set("pin", "123456")
	req, _ = http.NewRequest("POST", e.pub.URL+"/client-a/", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp2, err = e.client.Do(req)
	if err != nil || resp2.StatusCode != 303 || len(resp2.Cookies()) == 0 {
		t.Fatalf("right pin: %v %d", err, resp2.StatusCode)
	}
	resp2.Body.Close()

	// 访问记录：应包含 qs/pin/cookie/header/none 多种方式，且不含密钥明文
	_, logsResp := e.adminJSON(t, "GET", "/api/logs?site_id="+siteID+"&page=1&page_size=100", nil)
	logs := logsResp["logs"].([]any)
	if len(logs) < 8 {
		t.Fatalf("expected >=8 logs, got %d", len(logs))
	}
	methods := map[string]bool{}
	for _, l := range logs {
		m := l.(map[string]any)
		methods[m["method"].(string)] = true
		blob, _ := json.Marshal(m)
		if strings.Contains(string(blob), qsKey) || strings.Contains(string(blob), "123456") {
			t.Fatalf("log leaks secret: %s", blob)
		}
	}
	for _, want := range []string{"qs", "pin", "cookie", "header", "none"} {
		if !methods[want] {
			t.Fatalf("missing log method %s (have %v)", want, methods)
		}
	}
}

func TestPublicSiteNoLogs(t *testing.T) {
	e := newTestEnv(t)
	code, site := e.adminJSON(t, "POST", "/api/sites", map[string]any{"slug": "open-page", "mode": "public"})
	if code != 201 {
		t.Fatalf("create: %d", code)
	}
	siteID := site["id"].(string)
	e.adminJSON(t, "POST", "/api/sites/"+siteID+"/files/text", map[string]any{
		"name": "index.html", "content": "<html><body>public-hello</body></html>",
	})
	resp, body := e.get(t, e.pub.URL+"/open-page/", nil, nil)
	if resp.StatusCode != 200 || !strings.Contains(body, "public-hello") {
		t.Fatalf("public access: %d %s", resp.StatusCode, body)
	}
	_, logsResp := e.adminJSON(t, "GET", "/api/logs?site_id="+siteID, nil)
	if logsResp["total"].(float64) != 0 {
		t.Fatalf("public site should have no logs, got %v", logsResp["total"])
	}
	// 不存在 slug 不记日志
	e.get(t, e.pub.URL+"/no-such-slug/", nil, nil)
	_, all := e.adminJSON(t, "GET", "/api/logs", nil)
	if all["total"].(float64) != 0 {
		t.Fatalf("404 slug should not log, got %v", all["total"])
	}
}

func TestMultiCredentialAndMaxUses(t *testing.T) {
	e := newTestEnv(t)
	siteID, _ := e.setupProtected(t)
	// 第二条凭证：只有 QS，次数上限 1
	code, cred2 := e.adminJSON(t, "POST", "/api/sites/"+siteID+"/credentials", map[string]any{
		"label": "一次性", "generate_qs": true, "max_uses": 1,
	})
	if code != 201 {
		t.Fatalf("cred2: %d %v", code, cred2)
	}
	key2 := cred2["qs_key"].(string)
	resp, _ := e.get(t, e.pub.URL+"/client-a/?k="+key2+"&raw=1", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("first use: %d", resp.StatusCode)
	}
	resp, _ = e.get(t, e.pub.URL+"/client-a/?k="+key2+"&raw=1", nil, nil)
	if resp.StatusCode != 403 {
		t.Fatalf("second use should be exhausted: %d", resp.StatusCode)
	}
	// PIN 重复应拒绝
	code, respBody := e.adminJSON(t, "POST", "/api/sites/"+siteID+"/credentials", map[string]any{
		"label": "重复PIN", "pin": "123456",
	})
	if code != 400 {
		t.Fatalf("duplicate pin should fail: %d %v", code, respBody)
	}
	// 日志能区分凭证
	_, logsResp := e.adminJSON(t, "GET", "/api/logs?site_id="+siteID+"&success=1&page_size=100", nil)
	labels := map[string]bool{}
	for _, l := range logsResp["logs"].([]any) {
		labels[l.(map[string]any)["credential_label"].(string)] = true
	}
	if !labels["一次性"] {
		t.Fatalf("log should distinguish credential label, have %v", labels)
	}
}

func TestPINRateLimit(t *testing.T) {
	e := newTestEnv(t)
	e.setupProtected(t)
	for i := 0; i < 5; i++ {
		form := url.Values{"pin": {"999999"}}
		req, _ := http.NewRequest("POST", e.pub.URL+"/client-a/", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	// 第 6 次（即使 PIN 正确）应被锁定 429
	form := url.Values{"pin": {"123456"}}
	req, _ := http.NewRequest("POST", e.pub.URL+"/client-a/", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 429 {
		t.Fatalf("expected lockout 429, got %d", resp.StatusCode)
	}
}

func TestCookieTamperRejected(t *testing.T) {
	e := newTestEnv(t)
	_, qsKey := e.setupProtected(t)
	resp, _ := e.get(t, e.pub.URL+"/client-a/?k="+qsKey, map[string]string{"Accept": "text/html"}, nil)
	cookies := resp.Cookies()
	if len(cookies) == 0 {
		t.Fatal("no cookie")
	}
	tampered := *cookies[0]
	tampered.Value = tampered.Value[:len(tampered.Value)-2] + "xx"
	resp, _ = e.get(t, e.pub.URL+"/client-a/", nil, []*http.Cookie{&tampered})
	if resp.StatusCode != 401 {
		t.Fatalf("tampered cookie should be rejected: %d", resp.StatusCode)
	}
}

func TestUploadValidation(t *testing.T) {
	e := newTestEnv(t)
	_, site := e.adminJSON(t, "POST", "/api/sites", map[string]any{"slug": "uploads", "mode": "public"})
	siteID := site["id"].(string)
	cases := []struct {
		name    string
		content string
		wantOK  bool
	}{
		{"evil.exe", "MZ....", false},            // 白名单外
		{"fake.jpg", "not a jpeg at all", false}, // 魔数不符
		{"double.html.jpg", "whatever", false},   // 双扩展名
		{"bad.json", "{not json", false},         // JSON 解析失败
		{"good.json", `{"a":1}`, true},           //
		{"page.html", "<html><script src='https://x.example/a.js'></script><body>hi</body></html>", true},
		{"conf.yml", "key: value\nlist:\n  - 1\n", true}, //
		{"../escape.html", "<html></html>", false},       // 路径穿越
	}
	for _, c := range cases {
		code, resp := e.adminJSON(t, "POST", "/api/sites/"+siteID+"/files/text", map[string]any{
			"name": c.name, "content": c.content,
		})
		ok := code == 200
		if ok != c.wantOK {
			t.Fatalf("%s: got code %d resp %v, wantOK=%v", c.name, code, resp, c.wantOK)
		}
		if c.name == "page.html" && ok {
			report := resp["report"].(string)
			if !strings.Contains(report, `"external_script":1`) {
				t.Fatalf("html report should flag external script: %s", report)
			}
		}
	}
}

func TestMCP(t *testing.T) {
	e := newTestEnv(t)
	// 建 write token
	code, tokResp := e.adminJSON(t, "POST", "/api/mcp-tokens", map[string]any{"label": "test-ai", "scope": "write"})
	if code != 201 {
		t.Fatalf("token: %d %v", code, tokResp)
	}
	token := tokResp["token"].(string)
	// 建 read token
	_, readResp := e.adminJSON(t, "POST", "/api/mcp-tokens", map[string]any{"label": "reader", "scope": "read"})
	readToken := readResp["token"].(string)

	rpc := func(tok, method string, params any) map[string]any {
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		req, _ := http.NewRequest("POST", e.admin.URL+"/mcp", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		out := map[string]any{}
		json.Unmarshal(data, &out)
		out["_status"] = float64(resp.StatusCode)
		return out
	}

	// 无 token -> 401
	if r := rpc("", "initialize", map[string]any{}); r["_status"] != float64(401) {
		t.Fatalf("no token should 401: %v", r)
	}
	// initialize
	r := rpc(token, "initialize", map[string]any{"protocolVersion": "2025-03-26"})
	if r["result"] == nil {
		t.Fatalf("initialize failed: %v", r)
	}
	// tools/list 含 create_site
	r = rpc(token, "tools/list", map[string]any{})
	tools := r["result"].(map[string]any)["tools"].([]any)
	found := false
	for _, tl := range tools {
		if tl.(map[string]any)["name"] == "create_site" {
			found = true
		}
	}
	if !found {
		t.Fatal("tools/list missing create_site")
	}
	// 写工具：建 site + 写文件 + 建凭证
	r = rpc(token, "tools/call", map[string]any{"name": "create_site", "arguments": map[string]any{"slug": "mcp-page", "mode": "protected"}})
	text := r["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var site map[string]any
	json.Unmarshal([]byte(text), &site)
	siteID := site["id"].(string)
	r = rpc(token, "tools/call", map[string]any{"name": "update_text_file", "arguments": map[string]any{
		"site_id": siteID, "name": "index.html", "content": "<html><body>mcp-hello</body></html>",
	}})
	if r["result"].(map[string]any)["isError"] == true {
		t.Fatalf("update_text_file failed: %v", r)
	}
	r = rpc(token, "tools/call", map[string]any{"name": "create_credential", "arguments": map[string]any{
		"site_id": siteID, "label": "AI发的", "pin": "654321", "generate_qs": true,
	}})
	text = r["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, "k_") {
		t.Fatalf("create_credential should return qs key once: %s", text)
	}
	// 只读 token 调写工具 -> isError
	r = rpc(readToken, "tools/call", map[string]any{"name": "create_site", "arguments": map[string]any{"slug": "nope-page"}})
	if r["result"].(map[string]any)["isError"] != true {
		t.Fatalf("read token write should error: %v", r)
	}
	// 只读 token 读工具可用
	r = rpc(readToken, "tools/call", map[string]any{"name": "list_sites", "arguments": map[string]any{}})
	if r["result"].(map[string]any)["isError"] == true {
		t.Fatalf("read token list_sites failed: %v", r)
	}
	fmt.Println("mcp ok")
}

// X-Forwarded-For 第一段访客可自填（Nginx $proxy_add_x_forwarded_for 会保留它），
// 限流/日志必须用反代追加的最后一段，否则换着填假 IP 就能绕过 PIN 锁定。
func TestClientIPUsesLastForwardedFor(t *testing.T) {
	e := newTestEnv(t)
	req := httptest.NewRequest("GET", "/x/", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.9")
	if got := e.app.clientIP(req); got != "203.0.113.9" {
		t.Fatalf("clientIP = %q, want last XFF entry 203.0.113.9", got)
	}
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := e.app.clientIP(req); got != "203.0.113.9" {
		t.Fatalf("clientIP single = %q, want 203.0.113.9", got)
	}
}
