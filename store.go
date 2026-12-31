package main

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db      *sql.DB
	dataDir string
}

func OpenStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, "files"), 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "versions"), 0o755); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.Join(dataDir, "static-host.db") + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, dataDir: dataDir}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS sites(
			id TEXT PRIMARY KEY, slug TEXT UNIQUE NOT NULL, title TEXT NOT NULL DEFAULT '',
			mode TEXT NOT NULL DEFAULT 'protected', entry_file TEXT NOT NULL DEFAULT 'index.html',
			enabled INTEGER NOT NULL DEFAULT 1, expires_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS files(
			id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
			name TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL, mime TEXT NOT NULL,
			width INTEGER NOT NULL DEFAULT 0, height INTEGER NOT NULL DEFAULT 0,
			report TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL, UNIQUE(site_id,name))`,
		`CREATE TABLE IF NOT EXISTS versions(
			id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
			name TEXT NOT NULL, stored_name TEXT NOT NULL, size INTEGER NOT NULL,
			sha256 TEXT NOT NULL, created_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS credentials(
			id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
			label TEXT NOT NULL DEFAULT '', pin_hash TEXT NOT NULL DEFAULT '', qs_hash TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1, expires_at TEXT, max_uses INTEGER NOT NULL DEFAULT 0,
			used_count INTEGER NOT NULL DEFAULT 0, last_used_at TEXT,
			created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS access_logs(
			id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, site_id TEXT NOT NULL, slug TEXT NOT NULL,
			credential_id TEXT NOT NULL DEFAULT '', credential_label TEXT NOT NULL DEFAULT '',
			method TEXT NOT NULL, success INTEGER NOT NULL, reason TEXT NOT NULL DEFAULT '',
			ip TEXT NOT NULL DEFAULT '', ua TEXT NOT NULL DEFAULT '', referer TEXT NOT NULL DEFAULT '',
			file_path TEXT NOT NULL DEFAULT '', status INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_site_ts ON access_logs(site_id, ts DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_ts ON access_logs(ts DESC)`,
		`CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS mcp_tokens(
			id TEXT PRIMARY KEY, label TEXT NOT NULL DEFAULT '', token_hash TEXT NOT NULL,
			scope TEXT NOT NULL DEFAULT 'read', created_at TEXT NOT NULL, last_used_at TEXT)`,
		`CREATE TABLE IF NOT EXISTS audit_logs(
			id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL,
			action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '')`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	// v2 迁移：credentials 加 file_name（空=空间级，老凭证自动视为空间级）
	// 与 short_code_hash（短链随机码哈希，老凭证为空，重置后生成）。
	for _, col := range []string{"file_name", "short_code_hash"} {
		has, err := s.hasColumn("credentials", col)
		if err != nil {
			return err
		}
		if !has {
			if _, err := s.db.Exec(`ALTER TABLE credentials ADD COLUMN ` + col + ` TEXT NOT NULL DEFAULT ''`); err != nil {
				return fmt.Errorf("migrate add %s: %w", col, err)
			}
		}
	}
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_cred_short ON credentials(short_code_hash)`); err != nil {
		return fmt.Errorf("migrate index: %w", err)
	}
	return nil
}

func (s *Store) hasColumn(table, col string) (bool, error) {
	rows, err := s.db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == col {
			return true, nil
		}
	}
	return false, rows.Err()
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }
func tsPtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return ts(*t)
}
func parseTS(s sql.NullString) *time.Time {
	if !s.Valid || s.String == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, s.String)
	if err != nil {
		return nil
	}
	return &t
}
func parseTSVal(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// ---- settings ----

func (s *Store) getSetting(key, def string) string {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if err != nil {
		return def
	}
	return v
}
func (s *Store) setSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// ---- sites ----

func scanSite(row interface{ Scan(...any) error }) (*Site, error) {
	var site Site
	var enabled int
	var expires sql.NullString
	var created, updated string
	err := row.Scan(&site.ID, &site.Slug, &site.Title, &site.Mode, &site.EntryFile, &enabled, &expires, &created, &updated)
	if err != nil {
		return nil, err
	}
	site.Enabled = enabled != 0
	site.ExpiresAt = parseTS(expires)
	site.CreatedAt = parseTSVal(created)
	site.UpdatedAt = parseTSVal(updated)
	return &site, nil
}

const siteCols = `id,slug,title,mode,entry_file,enabled,expires_at,created_at,updated_at`

func (s *Store) siteBySlug(slug string) (*Site, error) {
	site, err := scanSite(s.db.QueryRow(`SELECT `+siteCols+` FROM sites WHERE slug=?`, slug))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return site, err
}
func (s *Store) siteByID(id string) (*Site, error) {
	site, err := scanSite(s.db.QueryRow(`SELECT `+siteCols+` FROM sites WHERE id=?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return site, err
}
func (s *Store) listSites() ([]*Site, error) {
	rows, err := s.db.Query(`SELECT ` + siteCols + ` FROM sites ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	out := []*Site{}
	for rows.Next() {
		site, err := scanSite(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, site)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// 注意：单连接池下不能在 rows 迭代中嵌套查询，先收完再补计数
	for _, site := range out {
		s.db.QueryRow(`SELECT COUNT(*) FROM files WHERE site_id=?`, site.ID).Scan(&site.FileCount)
		s.db.QueryRow(`SELECT COUNT(*) FROM credentials WHERE site_id=?`, site.ID).Scan(&site.CredCount)
		s.db.QueryRow(`SELECT COUNT(*) FROM access_logs WHERE site_id=? AND success=1`, site.ID).Scan(&site.AccessHits)
		var last sql.NullString
		s.db.QueryRow(`SELECT MAX(ts) FROM access_logs WHERE site_id=? AND success=1`, site.ID).Scan(&last)
		site.LastAccessAt = parseTS(last)
	}
	return out, nil
}
func (s *Store) insertSite(site *Site) error {
	_, err := s.db.Exec(`INSERT INTO sites(`+siteCols+`) VALUES(?,?,?,?,?,?,?,?,?)`,
		site.ID, site.Slug, site.Title, site.Mode, site.EntryFile, boolInt(site.Enabled),
		tsPtr(site.ExpiresAt), ts(site.CreatedAt), ts(site.UpdatedAt))
	return err
}
func (s *Store) updateSite(site *Site) error {
	site.UpdatedAt = time.Now()
	_, err := s.db.Exec(`UPDATE sites SET slug=?,title=?,mode=?,entry_file=?,enabled=?,expires_at=?,updated_at=? WHERE id=?`,
		site.Slug, site.Title, site.Mode, site.EntryFile, boolInt(site.Enabled), tsPtr(site.ExpiresAt), ts(site.UpdatedAt), site.ID)
	return err
}
func (s *Store) deleteSite(id string) error {
	_, err := s.db.Exec(`DELETE FROM sites WHERE id=?`, id)
	if err != nil {
		return err
	}
	os.RemoveAll(filepath.Join(s.dataDir, "files", id))
	os.RemoveAll(filepath.Join(s.dataDir, "versions", id))
	return nil
}

// ---- files ----

func (s *Store) filePath(siteID, name string) string {
	return filepath.Join(s.dataDir, "files", siteID, filepath.FromSlash(name))
}
func (s *Store) getFile(siteID, name string) (*FileMeta, error) {
	var f FileMeta
	var updated string
	err := s.db.QueryRow(`SELECT id,site_id,name,size,sha256,mime,width,height,report,updated_at FROM files WHERE site_id=? AND name=?`, siteID, name).
		Scan(&f.ID, &f.SiteID, &f.Name, &f.Size, &f.SHA256, &f.Mime, &f.Width, &f.Height, &f.Report, &updated)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f.UpdatedAt = parseTSVal(updated)
	return &f, nil
}
func (s *Store) listFiles(siteID string) ([]*FileMeta, error) {
	rows, err := s.db.Query(`SELECT id,site_id,name,size,sha256,mime,width,height,report,updated_at FROM files WHERE site_id=? ORDER BY name`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FileMeta{}
	for rows.Next() {
		var f FileMeta
		var updated string
		if err := rows.Scan(&f.ID, &f.SiteID, &f.Name, &f.Size, &f.SHA256, &f.Mime, &f.Width, &f.Height, &f.Report, &updated); err != nil {
			return nil, err
		}
		f.UpdatedAt = parseTSVal(updated)
		out = append(out, &f)
	}
	return out, rows.Err()
}
func (s *Store) upsertFile(f *FileMeta) error {
	_, err := s.db.Exec(`INSERT INTO files(id,site_id,name,size,sha256,mime,width,height,report,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(site_id,name) DO UPDATE SET
		size=excluded.size,sha256=excluded.sha256,mime=excluded.mime,width=excluded.width,
		height=excluded.height,report=excluded.report,updated_at=excluded.updated_at`,
		f.ID, f.SiteID, f.Name, f.Size, f.SHA256, f.Mime, f.Width, f.Height, f.Report, ts(f.UpdatedAt))
	return err
}
func (s *Store) deleteFile(siteID, name string) error {
	// 文件级凭证随文件一起删，避免留下指向不存在文件的短链
	s.db.Exec(`DELETE FROM credentials WHERE site_id=? AND file_name=?`, siteID, name)
	if _, err := s.db.Exec(`DELETE FROM files WHERE site_id=? AND name=?`, siteID, name); err != nil {
		return err
	}
	os.Remove(s.filePath(siteID, name))
	return nil
}
func (s *Store) insertVersion(v *Version) error {
	_, err := s.db.Exec(`INSERT INTO versions(id,site_id,name,stored_name,size,sha256,created_at) VALUES(?,?,?,?,?,?,?)`,
		v.ID, v.SiteID, v.Name, v.StoredName, v.Size, v.SHA256, ts(v.CreatedAt))
	return err
}
func (s *Store) listVersions(siteID, name string) ([]*Version, error) {
	q := `SELECT id,site_id,name,stored_name,size,sha256,created_at FROM versions WHERE site_id=?`
	args := []any{siteID}
	if name != "" {
		q += ` AND name=?`
		args = append(args, name)
	}
	q += ` ORDER BY created_at DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Version{}
	for rows.Next() {
		var v Version
		var created string
		if err := rows.Scan(&v.ID, &v.SiteID, &v.Name, &v.StoredName, &v.Size, &v.SHA256, &created); err != nil {
			return nil, err
		}
		v.CreatedAt = parseTSVal(created)
		out = append(out, &v)
	}
	return out, rows.Err()
}
func (s *Store) versionByID(id string) (*Version, error) {
	var v Version
	var created string
	err := s.db.QueryRow(`SELECT id,site_id,name,stored_name,size,sha256,created_at FROM versions WHERE id=?`, id).
		Scan(&v.ID, &v.SiteID, &v.Name, &v.StoredName, &v.Size, &v.SHA256, &created)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v.CreatedAt = parseTSVal(created)
	return &v, nil
}

// ---- credentials ----

func scanCred(row interface{ Scan(...any) error }) (*Credential, error) {
	var c Credential
	var enabled int
	var expires, lastUsed sql.NullString
	var created, updated string
	err := row.Scan(&c.ID, &c.SiteID, &c.FileName, &c.Label, &c.pinHash, &c.qsHash, &c.shortHash, &enabled, &expires,
		&c.MaxUses, &c.UsedCount, &lastUsed, &created, &updated)
	if err != nil {
		return nil, err
	}
	c.Enabled = enabled != 0
	c.HasPIN = c.pinHash != ""
	c.HasQSKey = c.qsHash != ""
	c.HasShort = c.shortHash != ""
	c.ExpiresAt = parseTS(expires)
	c.LastUsedAt = parseTS(lastUsed)
	c.CreatedAt = parseTSVal(created)
	c.UpdatedAt = parseTSVal(updated)
	return &c, nil
}

const credCols = `id,site_id,file_name,label,pin_hash,qs_hash,short_code_hash,enabled,expires_at,max_uses,used_count,last_used_at,created_at,updated_at`

func (s *Store) listCredentials(siteID string) ([]*Credential, error) {
	rows, err := s.db.Query(`SELECT `+credCols+` FROM credentials WHERE site_id=? ORDER BY created_at`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Credential{}
	for rows.Next() {
		c, err := scanCred(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
func (s *Store) credentialByID(id string) (*Credential, error) {
	c, err := scanCred(s.db.QueryRow(`SELECT `+credCols+` FROM credentials WHERE id=?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return c, err
}
func (s *Store) insertCredential(c *Credential) error {
	_, err := s.db.Exec(`INSERT INTO credentials(`+credCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.SiteID, c.FileName, c.Label, c.pinHash, c.qsHash, c.shortHash, boolInt(c.Enabled), tsPtr(c.ExpiresAt),
		c.MaxUses, c.UsedCount, tsPtr(c.LastUsedAt), ts(c.CreatedAt), ts(c.UpdatedAt))
	return err
}
func (s *Store) updateCredential(c *Credential) error {
	c.UpdatedAt = time.Now()
	_, err := s.db.Exec(`UPDATE credentials SET file_name=?,label=?,pin_hash=?,qs_hash=?,short_code_hash=?,enabled=?,expires_at=?,max_uses=?,updated_at=? WHERE id=?`,
		c.FileName, c.Label, c.pinHash, c.qsHash, c.shortHash, boolInt(c.Enabled), tsPtr(c.ExpiresAt), c.MaxUses, ts(c.UpdatedAt), c.ID)
	return err
}
func (s *Store) credentialByShortHash(hash string) (*Credential, error) {
	c, err := scanCred(s.db.QueryRow(`SELECT `+credCols+` FROM credentials WHERE short_code_hash=? AND short_code_hash<>''`, hash))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return c, err
}
func (s *Store) deleteCredential(id string) error {
	_, err := s.db.Exec(`DELETE FROM credentials WHERE id=?`, id)
	return err
}
func (s *Store) markCredentialUsed(id string) {
	s.db.Exec(`UPDATE credentials SET used_count=used_count+1,last_used_at=? WHERE id=?`, ts(time.Now()), id)
}
func (s *Store) touchCredential(id string) {
	s.db.Exec(`UPDATE credentials SET last_used_at=? WHERE id=?`, ts(time.Now()), id)
}

// ---- access logs ----

func (s *Store) insertAccessLog(l *AccessLog) {
	s.db.Exec(`INSERT INTO access_logs(ts,site_id,slug,credential_id,credential_label,method,success,reason,ip,ua,referer,file_path,status,bytes)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		ts(l.TS), l.SiteID, l.Slug, l.CredentialID, l.CredentialLabel, l.Method, boolInt(l.Success),
		l.Reason, l.IP, truncate(l.UA, 512), truncate(l.Referer, 512), l.FilePath, l.Status, l.Bytes)
}

type LogFilter struct {
	SiteID       string
	CredentialID string
	Success      string // "" | "1" | "0"
	Page         int
	PageSize     int
}

func (s *Store) queryAccessLogs(f LogFilter) ([]*AccessLog, int, error) {
	where := []string{"1=1"}
	args := []any{}
	if f.SiteID != "" {
		where = append(where, "site_id=?")
		args = append(args, f.SiteID)
	}
	if f.CredentialID != "" {
		where = append(where, "credential_id=?")
		args = append(args, f.CredentialID)
	}
	if f.Success == "1" || f.Success == "0" {
		where = append(where, "success=?")
		args = append(args, f.Success)
	}
	w := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM access_logs WHERE `+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	page, size := f.Page, f.PageSize
	if page < 1 {
		page = 1
	}
	if size < 1 || size > 500 {
		size = 50
	}
	rows, err := s.db.Query(`SELECT id,ts,site_id,slug,credential_id,credential_label,method,success,reason,ip,ua,referer,file_path,status,bytes
		FROM access_logs WHERE `+w+` ORDER BY id DESC LIMIT ? OFFSET ?`,
		append(args, size, (page-1)*size)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*AccessLog{}
	for rows.Next() {
		var l AccessLog
		var tsStr string
		var success int
		if err := rows.Scan(&l.ID, &tsStr, &l.SiteID, &l.Slug, &l.CredentialID, &l.CredentialLabel,
			&l.Method, &success, &l.Reason, &l.IP, &l.UA, &l.Referer, &l.FilePath, &l.Status, &l.Bytes); err != nil {
			return nil, 0, err
		}
		l.TS = parseTSVal(tsStr)
		l.Success = success != 0
		out = append(out, &l)
	}
	return out, total, rows.Err()
}

func (s *Store) cleanupAccessLogs(days int) (int64, error) {
	cutoff := ts(time.Now().AddDate(0, 0, -days))
	res, err := s.db.Exec(`DELETE FROM access_logs WHERE ts < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ---- mcp tokens / audit ----

func (s *Store) listMCPTokens() ([]*MCPToken, error) {
	rows, err := s.db.Query(`SELECT id,label,token_hash,scope,created_at,last_used_at FROM mcp_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*MCPToken{}
	for rows.Next() {
		var t MCPToken
		var created string
		var last sql.NullString
		if err := rows.Scan(&t.ID, &t.Label, &t.tokenHash, &t.Scope, &created, &last); err != nil {
			return nil, err
		}
		t.CreatedAt = parseTSVal(created)
		t.LastUsedAt = parseTS(last)
		out = append(out, &t)
	}
	return out, rows.Err()
}
func (s *Store) insertMCPToken(t *MCPToken) error {
	_, err := s.db.Exec(`INSERT INTO mcp_tokens(id,label,token_hash,scope,created_at) VALUES(?,?,?,?,?)`,
		t.ID, t.Label, t.tokenHash, t.Scope, ts(t.CreatedAt))
	return err
}
func (s *Store) deleteMCPToken(id string) error {
	_, err := s.db.Exec(`DELETE FROM mcp_tokens WHERE id=?`, id)
	return err
}
func (s *Store) mcpTokenByHash(hash string) (*MCPToken, error) {
	var t MCPToken
	var created string
	var last sql.NullString
	err := s.db.QueryRow(`SELECT id,label,token_hash,scope,created_at,last_used_at FROM mcp_tokens WHERE token_hash=?`, hash).
		Scan(&t.ID, &t.Label, &t.tokenHash, &t.Scope, &created, &last)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t.CreatedAt = parseTSVal(created)
	t.LastUsedAt = parseTS(last)
	s.db.Exec(`UPDATE mcp_tokens SET last_used_at=? WHERE id=?`, ts(time.Now()), t.ID)
	return &t, nil
}
func (s *Store) insertAudit(actor, action, detail string) {
	s.db.Exec(`INSERT INTO audit_logs(ts,actor,action,detail) VALUES(?,?,?,?)`, ts(time.Now()), actor, action, truncate(detail, 512))
}
func (s *Store) listAudit(limit int) ([]*AuditLog, error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id,ts,actor,action,detail FROM audit_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AuditLog{}
	for rows.Next() {
		var a AuditLog
		var tsStr string
		if err := rows.Scan(&a.ID, &tsStr, &a.Actor, &a.Action, &a.Detail); err != nil {
			return nil, err
		}
		a.TS = parseTSVal(tsStr)
		out = append(out, &a)
	}
	return out, rows.Err()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
