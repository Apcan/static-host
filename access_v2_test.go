package main

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// 建空间 + 两个文件，返回 siteID
func (e *testEnv) setupTwoFiles(t *testing.T, slug, mode string) string {
	t.Helper()
	code, site := e.adminJSON(t, "POST", "/api/sites", map[string]any{"slug": slug, "title": slug, "mode": mode})
	if code != 201 {
		t.Fatalf("create site: %d %v", code, site)
	}
	siteID := site["id"].(string)
	for name, body := range map[string]string{
		"index.html":  "<!DOCTYPE html><html><body>entry-page</body></html>",
		"secret.html": "<!DOCTYPE html><html><body>file-secret</body></html>",
		"other.html":  "<!DOCTYPE html><html><body>other-page</body></html>",
	} {
		code, _ = e.adminJSON(t, "POST", "/api/sites/"+siteID+"/files/text", map[string]any{"name": name, "content": body})
		if code != 200 {
			t.Fatalf("save %s: %d", name, code)
		}
	}
	return siteID
}

func (e *testEnv) createCred(t *testing.T, siteID string, body map[string]any) map[string]any {
	t.Helper()
	code, cred := e.adminJSON(t, "POST", "/api/sites/"+siteID+"/credentials", body)
	if code != 201 {
		t.Fatalf("create cred: %d %v", code, cred)
	}
	return cred
}

func (e *testEnv) postPIN(t *testing.T, target, pin string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", target, strings.NewReader(url.Values{"pin": {pin}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 8192)
	n, _ := resp.Body.Read(buf)
	return resp, string(buf[:n])
}

// 公开空间里单个文件单独加密：该文件要凭证，其他文件照常公开；
// 文件级 cookie 不能开另一个单独加密的文件。
func TestFileLevelCredentialIsolation(t *testing.T) {
	e := newTestEnv(t)
	siteID := e.setupTwoFiles(t, "pub-a", "public")
	cred := e.createCred(t, siteID, map[string]any{"label": "文件锁", "file_name": "secret.html", "generate_qs": true})
	qs := cred["qs_key"].(string)
	if cred["short_path"] == "" || cred["target_path"] != "/pub-a/secret.html" {
		t.Fatalf("short/target missing: %v", cred)
	}
	// 另一个文件也单独加密
	e.createCred(t, siteID, map[string]any{"label": "另一把", "file_name": "other.html", "pin": "654321"})

	// 公开文件直接开
	resp, body := e.get(t, e.pub.URL+"/pub-a/index.html", nil, nil)
	if resp.StatusCode != 200 || !strings.Contains(body, "entry-page") {
		t.Fatalf("public file: %d", resp.StatusCode)
	}
	// 受保护文件无凭证 -> 密码页
	resp, _ = e.get(t, e.pub.URL+"/pub-a/secret.html", map[string]string{"Accept": "text/html"}, nil)
	if resp.StatusCode != 401 {
		t.Fatalf("file protected no cred: %d", resp.StatusCode)
	}
	// 文件级 QS 打开，拿 cookie
	resp, _ = e.get(t, e.pub.URL+"/pub-a/secret.html?k="+qs, map[string]string{"Accept": "text/html"}, nil)
	if resp.StatusCode != 302 || strings.Contains(resp.Header.Get("Location"), "k=") {
		t.Fatalf("file qs: %d loc=%s", resp.StatusCode, resp.Header.Get("Location"))
	}
	cookies := resp.Cookies()
	resp, body = e.get(t, e.pub.URL+"/pub-a/secret.html", nil, cookies)
	if resp.StatusCode != 200 || !strings.Contains(body, "file-secret") {
		t.Fatalf("file cookie: %d", resp.StatusCode)
	}
	// 同 cookie 开另一个单独加密文件 -> 仍要密码
	resp, _ = e.get(t, e.pub.URL+"/pub-a/other.html", map[string]string{"Accept": "text/html"}, cookies)
	if resp.StatusCode != 401 {
		t.Fatalf("file cookie leaked to other file: %d", resp.StatusCode)
	}
	// 文件级访问记了日志，公开文件没记
	_, logs := e.adminJSON(t, "GET", "/api/logs?site_id="+siteID, nil)
	if int(logs["total"].(float64)) == 0 {
		t.Fatal("file-level access should be logged")
	}
	for _, l := range logs["logs"].([]any) {
		if l.(map[string]any)["file_path"] == "index.html" {
			t.Fatal("public file access must not be logged")
		}
	}
}

// 受保护空间 + 文件单独加密：文件以文件级为准，空间级凭证开不了它；
// 没单独设的文件仍走空间级。
func TestFileCredentialOverridesSpace(t *testing.T) {
	e := newTestEnv(t)
	siteID := e.setupTwoFiles(t, "prot-a", "protected")
	space := e.createCred(t, siteID, map[string]any{"label": "空间", "pin": "111111", "generate_qs": true})
	spaceQS := space["qs_key"].(string)
	file := e.createCred(t, siteID, map[string]any{"label": "文件", "file_name": "secret.html", "pin": "222222", "generate_qs": true})
	fileQS := file["qs_key"].(string)

	// 空间 QS 开单独加密文件 -> 无效
	resp, _ := e.get(t, e.pub.URL+"/prot-a/secret.html?k="+spaceQS, map[string]string{"Accept": "text/html"}, nil)
	if resp.StatusCode != 401 {
		t.Fatalf("space qs on file-restricted: %d", resp.StatusCode)
	}
	// 文件 QS 开入口文件 -> 无效
	resp, _ = e.get(t, e.pub.URL+"/prot-a/index.html?k="+fileQS, map[string]string{"Accept": "text/html"}, nil)
	if resp.StatusCode != 401 {
		t.Fatalf("file qs on space file: %d", resp.StatusCode)
	}
	// 空间 PIN 开单独加密文件 -> 不正确；文件 PIN 可以
	resp, _ = e.postPIN(t, e.pub.URL+"/prot-a/secret.html", "111111")
	if resp.StatusCode != 401 {
		t.Fatalf("space pin on file-restricted: %d", resp.StatusCode)
	}
	resp, _ = e.postPIN(t, e.pub.URL+"/prot-a/secret.html", "222222")
	if resp.StatusCode != 303 {
		t.Fatalf("file pin: %d", resp.StatusCode)
	}
	cookies := resp.Cookies()
	resp, body := e.get(t, e.pub.URL+"/prot-a/secret.html", nil, cookies)
	if resp.StatusCode != 200 || !strings.Contains(body, "file-secret") {
		t.Fatalf("file pin cookie: %d", resp.StatusCode)
	}
	// 文件 cookie 开空间级文件 -> 要密码
	resp, _ = e.get(t, e.pub.URL+"/prot-a/index.html", map[string]string{"Accept": "text/html"}, cookies)
	if resp.StatusCode != 401 {
		t.Fatalf("file cookie on space file: %d", resp.StatusCode)
	}
	// 空间 QS 开入口正常（老链接形态）
	resp, _ = e.get(t, e.pub.URL+"/prot-a/?k="+spaceQS, map[string]string{"Accept": "text/html"}, nil)
	if resp.StatusCode != 302 {
		t.Fatalf("legacy space qs link: %d", resp.StatusCode)
	}
}

// 短链：QS 短链直接放行并跳转去码；PIN 短链进 PIN 页；不存在的短链 404 不记日志。
func TestShortLinks(t *testing.T) {
	e := newTestEnv(t)
	siteID := e.setupTwoFiles(t, "short-a", "protected")

	qsCred := e.createCred(t, siteID, map[string]any{"label": "QS", "file_name": "secret.html", "generate_qs": true})
	shortPath := qsCred["short_path"].(string)
	resp, _ := e.get(t, e.pub.URL+shortPath, map[string]string{"Accept": "text/html"}, nil)
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/short-a/secret.html" {
		t.Fatalf("qs short: %d loc=%s", resp.StatusCode, resp.Header.Get("Location"))
	}
	cookies := resp.Cookies()
	resp, body := e.get(t, e.pub.URL+"/short-a/secret.html", nil, cookies)
	if resp.StatusCode != 200 || !strings.Contains(body, "file-secret") {
		t.Fatalf("qs short cookie: %d", resp.StatusCode)
	}

	pinCred := e.createCred(t, siteID, map[string]any{"label": "PIN", "file_name": "other.html", "pin": "135790"})
	pinShort := pinCred["short_path"].(string)
	resp, body = e.get(t, e.pub.URL+pinShort, map[string]string{"Accept": "text/html"}, nil)
	if resp.StatusCode != 401 || !strings.Contains(body, "六位访问密码") {
		t.Fatalf("pin short page: %d", resp.StatusCode)
	}
	resp, _ = e.postPIN(t, e.pub.URL+pinShort, "000000")
	if resp.StatusCode != 401 {
		t.Fatalf("pin short wrong: %d", resp.StatusCode)
	}
	resp, _ = e.postPIN(t, e.pub.URL+pinShort, "135790")
	if resp.StatusCode != 303 || resp.Header.Get("Location") != "/short-a/other.html" {
		t.Fatalf("pin short ok: %d loc=%s", resp.StatusCode, resp.Header.Get("Location"))
	}

	_, before := e.adminJSON(t, "GET", "/api/logs?site_id="+siteID, nil)
	resp, _ = e.get(t, e.pub.URL+"/s/doesnotexist1234", nil, nil)
	if resp.StatusCode != 404 {
		t.Fatalf("unknown short: %d", resp.StatusCode)
	}
	_, after := e.adminJSON(t, "GET", "/api/logs?site_id="+siteID, nil)
	if before["total"] != after["total"] {
		t.Fatal("unknown short link must not be logged")
	}

	// 重置 QS 后旧短链失效、新短链可用
	credID := qsCred["credential"].(map[string]any)["id"].(string)
	code, upd := e.adminJSON(t, "PUT", "/api/sites/"+siteID+"/credentials/"+credID, map[string]any{"generate_qs": true})
	if code != 200 || upd["short_path"] == "" || upd["short_path"] == shortPath {
		t.Fatalf("regen short: %d %v", code, upd)
	}
	resp, _ = e.get(t, e.pub.URL+shortPath, map[string]string{"Accept": "text/html"}, nil)
	if resp.StatusCode != 404 {
		t.Fatalf("old short after reset: %d", resp.StatusCode)
	}
	resp, _ = e.get(t, e.pub.URL+upd["short_path"].(string), map[string]string{"Accept": "text/html"}, nil)
	if resp.StatusCode != 302 {
		t.Fatalf("new short after reset: %d", resp.StatusCode)
	}
}

// 迁移：旧版 schema（credentials 无 file_name/short_code_hash）的库打开后，
// 老凭证视为空间级，老 QS/PIN 链接继续可用。
func TestMigrationLegacyCredential(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "static-host.db"))
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`CREATE TABLE sites(id TEXT PRIMARY KEY, slug TEXT UNIQUE NOT NULL, title TEXT NOT NULL DEFAULT '',
			mode TEXT NOT NULL DEFAULT 'protected', entry_file TEXT NOT NULL DEFAULT 'index.html',
			enabled INTEGER NOT NULL DEFAULT 1, expires_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
		`CREATE TABLE credentials(id TEXT PRIMARY KEY, site_id TEXT NOT NULL, label TEXT NOT NULL DEFAULT '',
			pin_hash TEXT NOT NULL DEFAULT '', qs_hash TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1, expires_at TEXT, max_uses INTEGER NOT NULL DEFAULT 0,
			used_count INTEGER NOT NULL DEFAULT 0, last_used_at TEXT,
			created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
	}
	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	now := "2026-12-22T00:00:00Z"
	if _, err := db.Exec(`INSERT INTO sites VALUES('site1','legacy-a','老空间','protected','index.html',1,NULL,?,?)`, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO credentials VALUES('cred1','site1','老凭证',?,?,1,NULL,0,0,NULL,?,?)`,
		hashPIN("123456"), hashToken("k_legacykey"), now, now); err != nil {
		t.Fatal(err)
	}
	db.Close()
	os.MkdirAll(filepath.Join(dir, "files", "site1"), 0o755)
	os.WriteFile(filepath.Join(dir, "files", "site1", "index.html"),
		[]byte("<!DOCTYPE html><html><body>legacy-ok</body></html>"), 0o644)

	app, err := NewApp(Config{DataDir: dir, SessionHours: 24, MaxUploadMB: 50, TrustProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	// 文件元数据补上（旧库 files 表由迁移创建）
	if _, err := app.saveFile("site1", "index.html", []byte("<!DOCTYPE html><html><body>legacy-ok</body></html>")); err != nil {
		t.Fatal(err)
	}
	creds, err := app.store.listCredentials("site1")
	if err != nil || len(creds) != 1 || creds[0].FileName != "" || creds[0].HasShort {
		t.Fatalf("migrated cred: %+v err=%v", creds, err)
	}
	e := &testEnv{app: app, client: &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}}
	e.pub = httptest.NewServer(app.PublicHandler())
	defer e.pub.Close()
	e.admin = httptest.NewServer(app.AdminHandler())
	defer e.admin.Close()

	// 老 QS 链接
	resp, _ := e.get(t, e.pub.URL+"/legacy-a/?k=k_legacykey", map[string]string{"Accept": "text/html"}, nil)
	if resp.StatusCode != 302 {
		t.Fatalf("legacy qs link: %d", resp.StatusCode)
	}
	// 老 PIN
	resp, _ = e.postPIN(t, e.pub.URL+"/legacy-a/", "123456")
	if resp.StatusCode != 303 {
		t.Fatalf("legacy pin: %d", resp.StatusCode)
	}
	// 老凭证重置后补上短链
	code, upd := e.adminJSON(t, "PUT", "/api/sites/site1/credentials/cred1", map[string]any{"generate_qs": true})
	if code != 200 || upd["short_path"] == "" {
		t.Fatalf("legacy cred regen short: %d %v", code, upd)
	}
	resp, _ = e.get(t, e.pub.URL+upd["short_path"].(string), map[string]string{"Accept": "text/html"}, nil)
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/legacy-a/" {
		t.Fatalf("legacy short: %d loc=%s", resp.StatusCode, resp.Header.Get("Location"))
	}
}
