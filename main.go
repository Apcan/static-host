package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
func envBool(key string, def bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

func main() {
	healthcheck := flag.Bool("healthcheck", false, "检查管理端 /healthz 后退出（Docker HEALTHCHECK 用）")
	flag.Parse()

	cfg := Config{
		DataDir:       envOr("DATA_DIR", "./data"),
		PublicPort:    envOr("PUBLIC_PORT", "8080"),
		AdminPort:     envOr("ADMIN_PORT", "8081"),
		SessionHours:  envInt("SESSION_HOURS", 24),
		MaxUploadMB:   envInt("MAX_UPLOAD_MB", 50),
		TrustProxy:    envBool("TRUST_PROXY", true),
		PublicBaseURL: os.Getenv("PUBLIC_BASE_URL"),
	}

	if *healthcheck {
		client := &http.Client{Timeout: 3 * time.Second}
		resp, err := client.Get("http://127.0.0.1:" + cfg.AdminPort + "/healthz")
		if err != nil || resp.StatusCode != 200 {
			fmt.Fprintln(os.Stderr, "healthcheck failed")
			os.Exit(1)
		}
		resp.Body.Close()
		return
	}

	app, err := NewApp(cfg)
	if err != nil {
		log.Fatalf("init: %v", err)
	}

	publicSrv := &http.Server{
		Addr:         ":" + cfg.PublicPort,
		Handler:      app.PublicHandler(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 120 * time.Second,
	}
	adminSrv := &http.Server{
		Addr:         ":" + cfg.AdminPort,
		Handler:      app.AdminHandler(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 120 * time.Second,
	}

	go func() {
		log.Printf("public static server on :%s", cfg.PublicPort)
		if err := publicSrv.ListenAndServe(); err != nil {
			log.Fatalf("public server: %v", err)
		}
	}()
	log.Printf("admin server on :%s (no built-in auth; protect with tinyauth/reverse proxy)", cfg.AdminPort)
	if err := adminSrv.ListenAndServe(); err != nil {
		log.Fatalf("admin server: %v", err)
	}
}
