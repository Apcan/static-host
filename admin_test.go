package main

import (
	"net/http/httptest"
	"testing"
)

func TestAdminBaseURL(t *testing.T) {
	// 反代后：用 X-Forwarded-Proto/Host（管理端域名），不是公开基础 URL
	r := httptest.NewRequest("POST", "http://127.0.0.1:8081/api/mcp-tokens", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "sth-adm.example.com")
	if got := adminBaseURL(r); got != "https://sth-adm.example.com" {
		t.Fatalf("forwarded: %s", got)
	}
	// 直连：用 Host
	r2 := httptest.NewRequest("POST", "http://localhost:8081/api/mcp-tokens", nil)
	if got := adminBaseURL(r2); got != "http://localhost:8081" {
		t.Fatalf("direct: %s", got)
	}
}
