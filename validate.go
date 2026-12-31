package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

var reservedSlugs = map[string]bool{
	"admin": true, "api": true, "mcp": true, "health": true, "healthz": true,
	"favicon.ico": true, "robots.txt": true, "static": true, "assets": true,
	"login": true, "s": true, "logout": true, "www": true, "root": true,
}

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)

func validateSlug(slug string) error {
	if reservedSlugs[slug] {
		return fmt.Errorf("slug %q 是保留字", slug)
	}
	if !slugRe.MatchString(slug) {
		return fmt.Errorf("slug 只能是小写字母、数字、连字符、下划线，长度 2-64")
	}
	return nil
}

// 清洗并校验站内文件相对路径，返回规范化路径
func sanitizeFileName(name string) (string, error) {
	name = strings.TrimSpace(strings.ReplaceAll(name, "\\", "/"))
	if name == "" || strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("文件名为空或不合法")
	}
	clean := path.Clean(name)
	if clean == "." || strings.HasPrefix(clean, "../") || clean == ".." || strings.Contains(clean, "/../") {
		return "", fmt.Errorf("文件名不合法（路径穿越）")
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") {
			return "", fmt.Errorf("文件名不合法：%s", name)
		}
		for _, c := range seg {
			if c < 0x20 || strings.ContainsRune(`<>:"|?*`, c) {
				return "", fmt.Errorf("文件名含非法字符：%s", name)
			}
		}
	}
	base := path.Base(clean)
	if strings.Count(base, ".") > 1 {
		return "", fmt.Errorf("不允许双扩展名：%s", base)
	}
	if !strings.Contains(base, ".") {
		return "", fmt.Errorf("文件必须有扩展名：%s", base)
	}
	return clean, nil
}

func fileExt(name string) string {
	base := path.Base(name)
	i := strings.LastIndex(base, ".")
	if i < 0 {
		return ""
	}
	return strings.ToLower(base[i+1:])
}

var mimeByExt = map[string]string{
	"html": "text/html; charset=utf-8",
	"htm":  "text/html; charset=utf-8",
	"yml":  "text/yaml; charset=utf-8",
	"yaml": "text/yaml; charset=utf-8",
	"json": "application/json; charset=utf-8",
	"jpg":  "image/jpeg",
	"jpeg": "image/jpeg",
	"png":  "image/png",
	"gif":  "image/gif",
	"pdf":  "application/pdf",
	"doc":  "application/msword",
	"docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	"txt":  "text/plain; charset=utf-8",
	"md":   "text/markdown; charset=utf-8",
	"css":  "text/css; charset=utf-8",
	"js":   "text/javascript; charset=utf-8",
	"svg":  "image/svg+xml",
	"webp": "image/webp",
}

type validateResult struct {
	Mime   string
	Width  int
	Height int
	SHA256 string
	Report string // JSON 字符串（HTML 风险报告等）
}

func isTextLike(data []byte) bool {
	if bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	// 允许少量无效 UTF-8（容错），但比例不能太高
	if !utf8.Valid(data) {
		invalid := 0
		for _, b := range data {
			if b >= 0x80 {
				invalid++
			}
		}
		_ = invalid
		// 用 strings.ToValidUTF8 长度差粗判
		if len(data)-len(strings.ToValidUTF8(string(data), "")) > len(data)/10+16 {
			return false
		}
	}
	return true
}

var (
	reScript     = regexp.MustCompile(`(?i)<script[\s>]`)
	reIframe     = regexp.MustCompile(`(?i)<iframe[\s>]`)
	reForm       = regexp.MustCompile(`(?i)<form[^>]*action\s*=\s*["']?(https?:)?//`)
	reMetaRef    = regexp.MustCompile(`(?i)<meta[^>]*http-equiv\s*=\s*["']?refresh`)
	reExternal   = regexp.MustCompile(`(?i)(src|href)\s*=\s*["'](https?:)?//`)
	reExternalJS = regexp.MustCompile(`(?i)<script[^>]*src\s*=`)
)

func htmlReport(data []byte) string {
	s := string(data)
	report := map[string]any{
		"scripts":         len(reScript.FindAllString(s, -1)),
		"external_script": len(reExternalJS.FindAllString(s, -1)),
		"iframes":         len(reIframe.FindAllString(s, -1)),
		"external_form":   len(reForm.FindAllString(s, -1)),
		"meta_refresh":    len(reMetaRef.FindAllString(s, -1)),
		"external_refs":   len(reExternal.FindAllString(s, -1)),
	}
	b, _ := json.Marshal(report)
	return string(b)
}

// 统一上传检验：白名单、大小、魔数、解析校验、图片验真、HTML 报告
func validateUpload(name string, data []byte, settings Settings) (*validateResult, error) {
	ext := fileExt(name)
	allowed := false
	for _, e := range settings.AllowedExts {
		if strings.ToLower(strings.TrimSpace(e)) == ext {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, fmt.Errorf("扩展名 .%s 不在白名单内（当前白名单：%s）", ext, strings.Join(settings.AllowedExts, ","))
	}
	if int64(len(data)) > int64(settings.MaxUploadMB)*1024*1024 {
		return nil, fmt.Errorf("文件超过大小上限 %dMB", settings.MaxUploadMB)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("文件为空")
	}
	res := &validateResult{Mime: mimeByExt[ext]}
	if res.Mime == "" {
		res.Mime = "application/octet-stream"
	}
	sum := sha256.Sum256(data)
	res.SHA256 = hex.EncodeToString(sum[:])

	switch ext {
	case "jpg", "jpeg":
		if len(data) < 3 || data[0] != 0xFF || data[1] != 0xD8 || data[2] != 0xFF {
			return nil, fmt.Errorf("文件内容不是 JPEG（魔数不符）")
		}
	case "png":
		if len(data) < 8 || !bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}) {
			return nil, fmt.Errorf("文件内容不是 PNG（魔数不符）")
		}
	case "gif":
		if len(data) < 6 || !(string(data[:6]) == "GIF87a" || string(data[:6]) == "GIF89a") {
			return nil, fmt.Errorf("文件内容不是 GIF（魔数不符）")
		}
	case "pdf":
		if len(data) < 5 || string(data[:5]) != "%PDF-" {
			return nil, fmt.Errorf("文件内容不是 PDF（魔数不符）")
		}
	case "doc":
		ole := []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
		if len(data) < 8 || !bytes.Equal(data[:8], ole) {
			return nil, fmt.Errorf("文件内容不是 DOC（OLE 魔数不符；docx 请把 docx 加入白名单后上传）")
		}
	case "docx":
		if len(data) < 4 || data[0] != 'P' || data[1] != 'K' {
			return nil, fmt.Errorf("文件内容不是 DOCX（ZIP 魔数不符）")
		}
	case "json":
		if !isTextLike(data) {
			return nil, fmt.Errorf("JSON 文件含二进制内容")
		}
		if !json.Valid(bytes.TrimSpace(data)) {
			return nil, fmt.Errorf("JSON 解析失败")
		}
	case "yml", "yaml":
		// 轻量校验：文本、无 NUL、无 tab 缩进混用提示（不引入 YAML 大库）
		if !isTextLike(data) {
			return nil, fmt.Errorf("YAML 文件含二进制内容")
		}
		res.Report = `{"yaml_check":"lightweight: text-only check, no full parse"}`
	case "html", "htm":
		if !isTextLike(data) {
			return nil, fmt.Errorf("HTML 文件含二进制内容")
		}
		if !bytes.Contains(data, []byte("<")) || !bytes.Contains(data, []byte(">")) {
			return nil, fmt.Errorf("HTML 文件缺少标签")
		}
		res.Report = htmlReport(data)
	case "txt", "md", "css", "js":
		if !isTextLike(data) {
			return nil, fmt.Errorf("文本文件含二进制内容")
		}
	case "svg":
		if !isTextLike(data) || !bytes.Contains(bytes.ToLower(data), []byte("<svg")) {
			return nil, fmt.Errorf("文件内容不是 SVG")
		}
		res.Report = htmlReport(data)
	}

	if ext == "jpg" || ext == "jpeg" || ext == "png" || ext == "gif" {
		cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("图片解码失败：%v", err)
		}
		res.Width, res.Height = cfg.Width, cfg.Height
	}
	return res, nil
}
