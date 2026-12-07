package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultAdminFile       = "./secrets/cudy-admin.local.md"
	DefaultKnownHostsFile  = "./secrets/known_hosts"
	DefaultListenAddr      = ":9108"
	DefaultMetricsPath     = "/metrics"
	DefaultF50BaseURL      = "http://192.168.0.1"
	DefaultF50PasswordFile = ".f50-password"
)

var (
	hostnamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)
	servicePattern  = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)
)

// Config holds runtime configuration for the Cudy and F50 collector.
type Config struct {
	ListenAddr    string        `yaml:"listen_addr"`
	MetricsPath   string        `yaml:"metrics_path"`
	Interval      time.Duration `yaml:"interval"`
	ScrapeTimeout time.Duration `yaml:"scrape_timeout"`
	Cudy          CudyConfig    `yaml:"cudy"`
	F50           F50Config     `yaml:"f50"`
	VM            VMConfig      `yaml:"vm"`
}

// CudyConfig configures SSH access and probes against the Cudy OpenWrt router.
type CudyConfig struct {
	Enabled        bool     `yaml:"enabled"`
	AdminFile      string   `yaml:"admin_file"`
	KnownHostsFile string   `yaml:"known_hosts_file"`
	Address        string   `yaml:"address"`
	Port           int      `yaml:"port"`
	Username       string   `yaml:"username"`
	Password       string   `yaml:"password"`
	PingTargets    []string `yaml:"ping_targets"`
	PingCount      int      `yaml:"ping_count"`
	Services       []string `yaml:"services"`
}

// F50Config configures HTTP telemetry collection against the ZTE F50 5G CPE.
type F50Config struct {
	Enabled      bool   `yaml:"enabled"`
	BaseURL      string `yaml:"base_url"`
	Password     string `yaml:"password"`
	PasswordFile string `yaml:"password_file"`
}

// VMConfig configures pushing metrics to VictoriaMetrics or Prometheus Remote Write.
type VMConfig struct {
	URL                string            `yaml:"url"`
	Format             string            `yaml:"format"`
	Timeout            time.Duration     `yaml:"timeout"`
	ExtraLabels        map[string]string `yaml:"extra_labels"`
	BearerToken        string            `yaml:"bearer_token"`
	Username           string            `yaml:"username"`
	Password           string            `yaml:"password"`
	InsecureSkipVerify bool              `yaml:"insecure_skip_verify"`
}

// AdminFrontmatter represents YAML frontmatter stored in cudy-admin.local.md.
type AdminFrontmatter struct {
	Address  string `yaml:"address"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

// Default returns a Config populated with sensible homelab defaults.
func Default() Config {
	return Config{
		ListenAddr:    DefaultListenAddr,
		MetricsPath:   DefaultMetricsPath,
		Interval:      15 * time.Second,
		ScrapeTimeout: 10 * time.Second,
		Cudy: CudyConfig{
			Enabled:        true,
			AdminFile:      DefaultAdminFile,
			KnownHostsFile: DefaultKnownHostsFile,
			Port:           22,
			PingTargets:    []string{"192.168.0.1"},
			PingCount:      2,
			Services:       []string{"acc"},
		},
		F50: F50Config{
			Enabled: true,
			BaseURL: DefaultF50BaseURL,
		},
		VM: VMConfig{
			Format:  "auto",
			Timeout: 5 * time.Second,
		},
	}
}

// Load reads an optional YAML config file, applies environment overrides, and resolves local credential files.
func Load(configPath string) (Config, error) {
	cfg := Default()
	if strings.TrimSpace(configPath) != "" {
		raw, err := os.ReadFile(configPath)
		if err != nil {
			return Config{}, fmt.Errorf("read config %s: %w", configPath, err)
		}
		if err := yaml.Unmarshal(raw, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse config %s: %w", configPath, err)
		}
	}
	applyEnvOverrides(&cfg)
	if err := resolveSecrets(&cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// ResolveSecrets loads Cudy frontmatter and F50 password file when fields are not already set.
func (cfg *Config) ResolveSecrets() error {
	return resolveSecrets(cfg)
}

// Validate checks configuration fields and rejects unsafe targets or invalid formats.
func (cfg Config) Validate() error {
	if cfg.Interval <= 0 {
		return errors.New("interval must be positive")
	}
	if cfg.ScrapeTimeout <= 0 {
		return errors.New("scrape_timeout must be positive")
	}
	if cfg.Cudy.Enabled {
		if cfg.Cudy.Port <= 0 || cfg.Cudy.Port > 65535 {
			return fmt.Errorf("invalid cudy port: %d", cfg.Cudy.Port)
		}
		if strings.TrimSpace(cfg.Cudy.Address) == "" {
			return errors.New("cudy address is empty")
		}
		if strings.TrimSpace(cfg.Cudy.Username) == "" {
			return errors.New("cudy username is empty")
		}
		if cfg.Cudy.Password == "" {
			return errors.New("cudy password is empty")
		}
		if strings.TrimSpace(cfg.Cudy.KnownHostsFile) == "" {
			return errors.New("cudy known_hosts_file is empty")
		}
		for _, target := range cfg.Cudy.PingTargets {
			if !IsSafeTarget(target) {
				return fmt.Errorf("invalid ping target: %q", target)
			}
		}
		for _, serviceName := range cfg.Cudy.Services {
			if !servicePattern.MatchString(serviceName) {
				return fmt.Errorf("invalid service name: %q", serviceName)
			}
		}
	}
	if cfg.F50.Enabled && strings.TrimSpace(cfg.F50.BaseURL) == "" {
		return errors.New("f50 base_url is empty")
	}
	switch strings.ToLower(strings.TrimSpace(cfg.VM.Format)) {
	case "", "auto", "prometheus", "remote_write":
	default:
		return fmt.Errorf("unsupported vm format %q", cfg.VM.Format)
	}
	return nil
}

// ParseAdminFrontmatter extracts YAML frontmatter from a markdown credential file.
func ParseAdminFrontmatter(content []byte) (AdminFrontmatter, error) {
	trimmed := bytes.TrimSpace(content)
	lines := strings.Split(strings.ReplaceAll(string(trimmed), "\r\n", "\n"), "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return AdminFrontmatter{}, errors.New("missing opening YAML frontmatter delimiter")
	}
	endIdx := -1
	for idx := 1; idx < len(lines); idx++ {
		if strings.TrimSpace(lines[idx]) == "---" {
			endIdx = idx
			break
		}
	}
	if endIdx == -1 {
		return AdminFrontmatter{}, errors.New("missing closing YAML frontmatter delimiter")
	}
	frontmatterYAML := strings.Join(lines[1:endIdx], "\n")
	var creds AdminFrontmatter
	if err := yaml.Unmarshal([]byte(frontmatterYAML), &creds); err != nil {
		return AdminFrontmatter{}, fmt.Errorf("parse frontmatter: %w", err)
	}
	return creds, nil
}

// IsSafeTarget checks whether target is a valid IP address or restricted hostname.
func IsSafeTarget(target string) bool {
	cleaned := strings.TrimSpace(target)
	if cleaned == "" {
		return false
	}
	if net.ParseIP(cleaned) != nil {
		return true
	}
	return hostnamePattern.MatchString(cleaned)
}

func applyEnvOverrides(cfg *Config) {
	if val := os.Getenv("BEAT_LISTEN_ADDR"); val != "" {
		cfg.ListenAddr = val
	}
	if val := os.Getenv("BEAT_METRICS_PATH"); val != "" {
		cfg.MetricsPath = val
	}
	if val := os.Getenv("BEAT_INTERVAL"); val != "" {
		if parsed, err := time.ParseDuration(val); err == nil {
			cfg.Interval = parsed
		}
	}
	if val := os.Getenv("CUDY_ADMIN_FILE"); val != "" {
		cfg.Cudy.AdminFile = val
	}
	if val := os.Getenv("CUDY_ENABLED"); val != "" {
		if parsed, err := strconv.ParseBool(val); err == nil {
			cfg.Cudy.Enabled = parsed
		}
	}
	if val := os.Getenv("CUDY_KNOWN_HOSTS"); val != "" {
		cfg.Cudy.KnownHostsFile = val
	}
	if val := os.Getenv("CUDY_ADDRESS"); val != "" {
		cfg.Cudy.Address = val
	}
	if val := os.Getenv("CUDY_USERNAME"); val != "" {
		cfg.Cudy.Username = val
	}
	if val := os.Getenv("CUDY_PASSWORD"); val != "" {
		cfg.Cudy.Password = val
	}
	if val := os.Getenv("F50_BASE_URL"); val != "" {
		cfg.F50.BaseURL = val
	}
	if val := os.Getenv("F50_ENABLED"); val != "" {
		if parsed, err := strconv.ParseBool(val); err == nil {
			cfg.F50.Enabled = parsed
		}
	}
	if val := os.Getenv("F50_PASSWORD"); val != "" {
		cfg.F50.Password = val
	}
	if val := os.Getenv("F50_PASSWORD_FILE"); val != "" {
		cfg.F50.PasswordFile = val
	}
	if val := os.Getenv("VM_URL"); val != "" {
		cfg.VM.URL = val
	}
	if val := os.Getenv("VM_FORMAT"); val != "" {
		cfg.VM.Format = val
	}
	if val := os.Getenv("VM_BEARER_TOKEN"); val != "" {
		cfg.VM.BearerToken = val
	}
	if val := os.Getenv("VM_USERNAME"); val != "" {
		cfg.VM.Username = val
	}
	if val := os.Getenv("VM_PASSWORD"); val != "" {
		cfg.VM.Password = val
	}
	if val := os.Getenv("VM_INSECURE_SKIP_VERIFY"); val != "" {
		if parsed, err := strconv.ParseBool(val); err == nil {
			cfg.VM.InsecureSkipVerify = parsed
		}
	}
}

func resolveSecrets(cfg *Config) error {
	if cfg.Cudy.Enabled && (cfg.Cudy.Address == "" || cfg.Cudy.Username == "" || cfg.Cudy.Password == "") {
		if strings.TrimSpace(cfg.Cudy.AdminFile) != "" {
			raw, err := os.ReadFile(cfg.Cudy.AdminFile)
			if err != nil {
				return fmt.Errorf("read cudy admin file %s: %w", cfg.Cudy.AdminFile, err)
			}
			creds, err := ParseAdminFrontmatter(raw)
			if err != nil {
				return fmt.Errorf("parse cudy admin file %s: %w", cfg.Cudy.AdminFile, err)
			}
			if cfg.Cudy.Address == "" {
				cfg.Cudy.Address = strings.TrimSpace(creds.Address)
			}
			if cfg.Cudy.Username == "" {
				cfg.Cudy.Username = strings.TrimSpace(creds.Username)
			}
			if cfg.Cudy.Password == "" {
				cfg.Cudy.Password = creds.Password
			}
		}
	}
	if cfg.F50.Enabled && cfg.F50.Password == "" {
		passwordFile := strings.TrimSpace(cfg.F50.PasswordFile)
		optionalDefault := false
		if passwordFile == "" {
			passwordFile = DefaultF50PasswordFile
			optionalDefault = true
		}
		raw, err := os.ReadFile(passwordFile)
		if err != nil {
			if optionalDefault && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("read f50 password file %s: %w", passwordFile, err)
		}
		if strings.HasPrefix(strings.TrimSpace(string(raw)), "---") {
			creds, parseErr := ParseAdminFrontmatter(raw)
			if parseErr != nil {
				return fmt.Errorf("parse f50 password file %s: %w", passwordFile, parseErr)
			}
			cfg.F50.Password = creds.Password
		} else {
			cfg.F50.Password = strings.TrimRight(string(raw), "\r\n")
		}
	}
	return nil
}
