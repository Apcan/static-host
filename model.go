package main

import "time"

type Config struct {
	DataDir       string
	PublicPort    string
	AdminPort     string
	SessionHours  int
	MaxUploadMB   int
	TrustProxy    bool
	PublicBaseURL string
}

type Site struct {
	ID           string     `json:"id"`
	Slug         string     `json:"slug"`
	Title        string     `json:"title"`
	Mode         string     `json:"mode"` // public | protected
	EntryFile    string     `json:"entry_file"`
	Enabled      bool       `json:"enabled"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	FileCount    int        `json:"file_count"`
	CredCount    int        `json:"credential_count"`
	AccessHits   int        `json:"access_hits"`
	LastAccessAt *time.Time `json:"last_access_at,omitempty"`
}

type FileMeta struct {
	ID        string    `json:"id"`
	SiteID    string    `json:"site_id"`
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
	Mime      string    `json:"mime"`
	Width     int       `json:"width,omitempty"`
	Height    int       `json:"height,omitempty"`
	Report    string    `json:"report,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Version struct {
	ID         string    `json:"id"`
	SiteID     string    `json:"site_id"`
	Name       string    `json:"name"`
	StoredName string    `json:"-"`
	Size       int64     `json:"size"`
	SHA256     string    `json:"sha256"`
	CreatedAt  time.Time `json:"created_at"`
}

type Credential struct {
	ID         string     `json:"id"`
	SiteID     string     `json:"site_id"`
	FileName   string     `json:"file_name"` // 空=空间级，非空=只管这个文件
	Label      string     `json:"label"`
	HasPIN     bool       `json:"has_pin"`
	HasQSKey   bool       `json:"has_qs_key"`
	HasShort   bool       `json:"has_short"` // 是否已有短链（明文只在创建/重置时出现一次）
	Enabled    bool       `json:"enabled"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	MaxUses    int        `json:"max_uses"`
	UsedCount  int        `json:"used_count"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`

	pinHash   string
	qsHash    string
	shortHash string
}

type AccessLog struct {
	ID              int64     `json:"id"`
	TS              time.Time `json:"ts"`
	SiteID          string    `json:"site_id"`
	Slug            string    `json:"slug"`
	CredentialID    string    `json:"credential_id,omitempty"`
	CredentialLabel string    `json:"credential_label,omitempty"`
	Method          string    `json:"method"` // qs | pin | cookie | header | none
	Success         bool      `json:"success"`
	Reason          string    `json:"reason,omitempty"`
	IP              string    `json:"ip"`
	UA              string    `json:"ua"`
	Referer         string    `json:"referer,omitempty"`
	FilePath        string    `json:"file_path"`
	Status          int       `json:"status"`
	Bytes           int64     `json:"bytes"`
}

type Settings struct {
	AllowedExts   []string `json:"allowed_exts"`
	MaxUploadMB   int      `json:"max_upload_mb"`
	SessionHours  int      `json:"session_hours"`
	PublicBaseURL string   `json:"public_base_url"`
	AdminTitle    string   `json:"admin_title"`
}

type MCPToken struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	Scope      string     `json:"scope"` // read | write
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	tokenHash  string
}

type AuditLog struct {
	ID     int64     `json:"id"`
	TS     time.Time `json:"ts"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Detail string    `json:"detail"`
}
