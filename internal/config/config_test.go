package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseAdminFrontmatter(tst *testing.T) {
	raw := []byte("---\naddress: 192.168.1.1\nusername: root\npassword: 's3cr3t!value'\nupdated: '2026-11-23'\n---\n\n# Cudy\n")
	creds, err := ParseAdminFrontmatter(raw)
	if err != nil {
		tst.Fatalf("ParseAdminFrontmatter failed: %v", err)
	}
	if creds.Address != "192.168.1.1" || creds.Username != "root" || creds.Password != "s3cr3t!value" {
		tst.Fatalf("unexpected credentials: %+v", creds)
	}
}

func TestLoadConfigWithOverrides(tst *testing.T) {
	tempDir := tst.TempDir()
	adminPath := filepath.Join(tempDir, "admin.md")
	if err := os.WriteFile(adminPath, []byte("---\naddress: 192.168.1.1\nusername: root\npassword: from-file\n---\n"), 0o600); err != nil {
		tst.Fatal(err)
	}
	knownHostsPath := filepath.Join(tempDir, "known_hosts")
	if err := os.WriteFile(knownHostsPath, []byte("192.168.1.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\n"), 0o600); err != nil {
		tst.Fatal(err)
	}
	configPath := filepath.Join(tempDir, "beat.yaml")
	configYAML := "listen_addr: 127.0.0.1:9999\ncudy:\n  admin_file: " + adminPath + "\n  known_hosts_file: " + knownHostsPath + "\n  ping_targets:\n    - 192.168.0.1\n    - 223.5.5.5\nvm:\n  url: http://127.0.0.1:8428\n"
	if err := os.WriteFile(configPath, []byte(configYAML), 0o600); err != nil {
		tst.Fatal(err)
	}

	tst.Setenv("CUDY_PASSWORD", "override-pass")
	cfg, err := Load(configPath)
	if err != nil {
		tst.Fatalf("Load failed: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:9999" {
		tst.Fatalf("unexpected ListenAddr: %s", cfg.ListenAddr)
	}
	if cfg.Cudy.Password != "override-pass" {
		tst.Fatalf("expected env override password, got %q", cfg.Cudy.Password)
	}
	if len(cfg.Cudy.PingTargets) != 2 {
		tst.Fatalf("expected 2 ping targets, got %v", cfg.Cudy.PingTargets)
	}
}

func TestValidateRejectsUnsafePingTarget(tst *testing.T) {
	cfg := Default()
	cfg.Cudy.Address = "192.168.1.1"
	cfg.Cudy.Username = "root"
	cfg.Cudy.Password = "secret"
	cfg.Cudy.PingTargets = []string{"192.168.0.1; rm -rf /"}
	if err := cfg.Validate(); err == nil {
		tst.Fatal("expected validation error for unsafe ping target")
	}
}
