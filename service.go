package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type App struct {
	cfg     Config
	store   *Store
	limiter *rateLimiter
	secret  []byte
}

func NewApp(cfg Config) (*App, error) {
	store, err := OpenStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	a := &App{cfg: cfg, store: store, limiter: newRateLimiter()}
	// 首次启动用环境变量种子化设置，之后以 DB 设置为准（重启幂等）
	if store.getSetting("allowed_exts", "") == "" {
		store.setSetting("allowed_exts", "html,htm,yml,json,jpg,jpeg,pdf,doc,gif,png")
	}
	if store.getSetting("max_upload_mb", "") == "" && cfg.MaxUploadMB > 0 {
		store.setSetting("max_upload_mb", strconv.Itoa(cfg.MaxUploadMB))
	}
	if store.getSetting("session_hours", "") == "" && cfg.SessionHours > 0 {
		store.setSetting("session_hours", strconv.Itoa(cfg.SessionHours))
	}
	if store.getSetting("public_base_url", "") == "" && cfg.PublicBaseURL != "" {
		store.setSetting("public_base_url", cfg.PublicBaseURL)
	}
	a.cookieSecret()
	return a, nil
}

func (a *App) settings() Settings {
	exts := []string{}
	for _, e := range strings.Split(a.store.getSetting("allowed_exts", "html,htm,yml,json,jpg,jpeg,pdf,doc,gif,png"), ",") {
		e = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(e, ".")))
		if e != "" {
			exts = append(exts, e)
		}
	}
	maxMB, _ := strconv.Atoi(a.store.getSetting("max_upload_mb", "50"))
	if maxMB <= 0 {
		maxMB = 50
	}
	sessionHours, _ := strconv.Atoi(a.store.getSetting("session_hours", "24"))
	if sessionHours <= 0 {
		sessionHours = 24
	}
	title := strings.TrimSpace(a.store.getSetting("admin_title", ""))
	if title == "" {
		title = "静态资源托管"
	}
	return Settings{
		AdminTitle:    title,
		AllowedExts:   exts,
		MaxUploadMB:   maxMB,
		SessionHours:  sessionHours,
		PublicBaseURL: strings.TrimRight(a.store.getSetting("public_base_url", ""), "/"),
	}
}

func (a *App) saveSettings(s Settings) error {
	exts := []string{}
	for _, e := range s.AllowedExts {
		e = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(e, ".")))
		if e != "" {
			exts = append(exts, e)
		}
	}
	if len(exts) == 0 {
		return fmt.Errorf("白名单不能为空")
	}
	if s.MaxUploadMB <= 0 || s.MaxUploadMB > 10240 {
		return fmt.Errorf("max_upload_mb 不合法")
	}
	if s.SessionHours <= 0 || s.SessionHours > 24*365 {
		return fmt.Errorf("session_hours 不合法")
	}
	title := strings.TrimSpace(s.AdminTitle)
	if len([]rune(title)) > 40 {
		return fmt.Errorf("管理端名称太长（最多 40 字）")
	}
	a.store.setSetting("allowed_exts", strings.Join(exts, ","))
	a.store.setSetting("max_upload_mb", strconv.Itoa(s.MaxUploadMB))
	a.store.setSetting("session_hours", strconv.Itoa(s.SessionHours))
	a.store.setSetting("public_base_url", strings.TrimRight(s.PublicBaseURL, "/"))
	a.store.setSetting("admin_title", title)
	return nil
}

// ---- site ----

type SiteInput struct {
	Slug      string     `json:"slug"`
	Title     string     `json:"title"`
	Mode      string     `json:"mode"`
	EntryFile string     `json:"entry_file"`
	Enabled   *bool      `json:"enabled"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (a *App) createSite(in SiteInput) (*Site, error) {
	in.Slug = strings.ToLower(strings.TrimSpace(in.Slug))
	if err := validateSlug(in.Slug); err != nil {
		return nil, err
	}
	if in.Mode != "public" && in.Mode != "protected" {
		in.Mode = "protected"
	}
	if in.EntryFile == "" {
		in.EntryFile = "index.html"
	}
	if _, err := sanitizeFileName(in.EntryFile); err != nil {
		return nil, fmt.Errorf("入口文件不合法：%v", err)
	}
	existing, err := a.store.siteBySlug(in.Slug)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return nil, fmt.Errorf("slug %q 已存在", in.Slug)
	}
	now := time.Now()
	site := &Site{
		ID: randomID(), Slug: in.Slug, Title: in.Title, Mode: in.Mode,
		EntryFile: in.EntryFile, Enabled: true, ExpiresAt: in.ExpiresAt,
		CreatedAt: now, UpdatedAt: now,
	}
	if in.Enabled != nil {
		site.Enabled = *in.Enabled
	}
	if err := a.store.insertSite(site); err != nil {
		return nil, err
	}
	os.MkdirAll(filepath.Join(a.store.dataDir, "files", site.ID), 0o755)
	return site, nil
}

func (a *App) updateSite(id string, in SiteInput) (*Site, error) {
	site, err := a.store.siteByID(id)
	if err != nil || site == nil {
		return nil, fmt.Errorf("site 不存在")
	}
	if in.Slug != "" {
		slug := strings.ToLower(strings.TrimSpace(in.Slug))
		if err := validateSlug(slug); err != nil {
			return nil, err
		}
		if slug != site.Slug {
			other, _ := a.store.siteBySlug(slug)
			if other != nil {
				return nil, fmt.Errorf("slug %q 已存在", slug)
			}
			site.Slug = slug
		}
	}
	if in.Title != "" {
		site.Title = in.Title
	}
	if in.Mode == "public" || in.Mode == "protected" {
		site.Mode = in.Mode
	}
	if in.EntryFile != "" {
		if _, err := sanitizeFileName(in.EntryFile); err != nil {
			return nil, err
		}
		site.EntryFile = in.EntryFile
	}
	if in.Enabled != nil {
		site.Enabled = *in.Enabled
	}
	site.ExpiresAt = in.ExpiresAt
	if err := a.store.updateSite(site); err != nil {
		return nil, err
	}
	return site, nil
}

// ---- files ----

// 保存文件：检验 → 旧版移入 versions → 写新文件 → upsert 元数据
func (a *App) saveFile(siteID, name string, data []byte) (*FileMeta, error) {
	site, err := a.store.siteByID(siteID)
	if err != nil || site == nil {
		return nil, fmt.Errorf("site 不存在")
	}
	clean, err := sanitizeFileName(name)
	if err != nil {
		return nil, err
	}
	res, err := validateUpload(clean, data, a.settings())
	if err != nil {
		return nil, err
	}
	dst := a.store.filePath(siteID, clean)
	if old, _ := a.store.getFile(siteID, clean); old != nil {
		// 归档旧版本
		vid := randomID()
		vdir := filepath.Join(a.store.dataDir, "versions", siteID)
		os.MkdirAll(vdir, 0o755)
		stored := vid + "_" + filepath.Base(clean)
		if raw, err := os.ReadFile(dst); err == nil {
			if err := os.WriteFile(filepath.Join(vdir, stored), raw, 0o644); err == nil {
				a.store.insertVersion(&Version{
					ID: vid, SiteID: siteID, Name: clean, StoredName: stored,
					Size: old.Size, SHA256: old.SHA256, CreatedAt: time.Now(),
				})
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return nil, err
	}
	tmp := dst + ".tmp-" + randomID()
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	meta := &FileMeta{
		ID: randomID(), SiteID: siteID, Name: clean, Size: int64(len(data)),
		SHA256: res.SHA256, Mime: res.Mime, Width: res.Width, Height: res.Height,
		Report: res.Report, UpdatedAt: time.Now(),
	}
	if err := a.store.upsertFile(meta); err != nil {
		return nil, err
	}
	return a.store.getFile(siteID, clean)
}

func (a *App) rollbackFile(siteID, versionID string) (*FileMeta, error) {
	v, err := a.store.versionByID(versionID)
	if err != nil || v == nil || v.SiteID != siteID {
		return nil, fmt.Errorf("版本不存在")
	}
	raw, err := os.ReadFile(filepath.Join(a.store.dataDir, "versions", siteID, v.StoredName))
	if err != nil {
		return nil, fmt.Errorf("版本文件丢失")
	}
	return a.saveFile(siteID, v.Name, raw)
}

// ---- credentials ----

type CredentialInput struct {
	Label      string     `json:"label"`
	PIN        string     `json:"pin"`
	ClearPIN   bool       `json:"clear_pin"`
	GenerateQS bool       `json:"generate_qs"`
	ClearQS    bool       `json:"clear_qs"`
	Enabled    *bool      `json:"enabled"`
	ExpiresAt  *time.Time `json:"expires_at"`
	MaxUses    *int       `json:"max_uses"`
}

// 返回 credential 与 QS 明文（仅生成时非空，只出现这一次）
func (a *App) createCredential(siteID string, in CredentialInput) (*Credential, string, error) {
	site, err := a.store.siteByID(siteID)
	if err != nil || site == nil {
		return nil, "", fmt.Errorf("site 不存在")
	}
	if in.PIN == "" && !in.GenerateQS {
		return nil, "", fmt.Errorf("至少设置 PIN 或生成 QS 密钥")
	}
	now := time.Now()
	cred := &Credential{
		ID: randomID(), SiteID: siteID, Label: in.Label, Enabled: true,
		ExpiresAt: in.ExpiresAt, CreatedAt: now, UpdatedAt: now,
	}
	if in.Enabled != nil {
		cred.Enabled = *in.Enabled
	}
	if in.MaxUses != nil {
		cred.MaxUses = *in.MaxUses
	}
	if in.PIN != "" {
		if err := a.checkPINUnique(siteID, "", in.PIN); err != nil {
			return nil, "", err
		}
		cred.pinHash = hashPIN(in.PIN)
	}
	qsPlain := ""
	if in.GenerateQS {
		qsPlain = randomToken("k_")
		cred.qsHash = hashToken(qsPlain)
	}
	if err := a.store.insertCredential(cred); err != nil {
		return nil, "", err
	}
	saved, _ := a.store.credentialByID(cred.ID)
	return saved, qsPlain, nil
}

func (a *App) checkPINUnique(siteID, excludeCredID, pin string) error {
	if !validPINFormat(pin) {
		return fmt.Errorf("PIN 必须是六位数字")
	}
	creds, err := a.store.listCredentials(siteID)
	if err != nil {
		return err
	}
	for _, c := range creds {
		if c.ID == excludeCredID || c.pinHash == "" {
			continue
		}
		if verifyPIN(pin, c.pinHash) {
			return fmt.Errorf("该 PIN 已被凭证「%s」使用，同一地址内 PIN 不可重复", c.Label)
		}
	}
	return nil
}

func (a *App) updateCredential(credID string, in CredentialInput) (*Credential, string, error) {
	cred, err := a.store.credentialByID(credID)
	if err != nil || cred == nil {
		return nil, "", fmt.Errorf("凭证不存在")
	}
	if in.Label != "" {
		cred.Label = in.Label
	}
	if in.Enabled != nil {
		cred.Enabled = *in.Enabled
	}
	if in.MaxUses != nil {
		cred.MaxUses = *in.MaxUses
	}
	cred.ExpiresAt = in.ExpiresAt
	if in.ClearPIN {
		cred.pinHash = ""
	}
	if in.PIN != "" {
		if err := a.checkPINUnique(cred.SiteID, cred.ID, in.PIN); err != nil {
			return nil, "", err
		}
		cred.pinHash = hashPIN(in.PIN)
	}
	qsPlain := ""
	if in.ClearQS {
		cred.qsHash = ""
	}
	if in.GenerateQS {
		qsPlain = randomToken("k_")
		cred.qsHash = hashToken(qsPlain)
	}
	if cred.pinHash == "" && cred.qsHash == "" {
		return nil, "", fmt.Errorf("凭证至少保留 PIN 或 QS 密钥之一")
	}
	if err := a.store.updateCredential(cred); err != nil {
		return nil, "", err
	}
	saved, _ := a.store.credentialByID(cred.ID)
	return saved, qsPlain, nil
}

// 凭证当前是否可用（不含次数检查，次数只在新进入时查）
func credentialUsable(c *Credential) (bool, string) {
	if !c.Enabled {
		return false, "credential_disabled"
	}
	if c.ExpiresAt != nil && time.Now().After(*c.ExpiresAt) {
		return false, "credential_expired"
	}
	return true, ""
}
func credentialExhausted(c *Credential) bool {
	return c.MaxUses > 0 && c.UsedCount >= c.MaxUses
}
