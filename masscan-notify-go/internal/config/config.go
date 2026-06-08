package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"masscan-notify-go/internal/model"
)

func Load(path string) (*model.Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg model.Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	applyDefaults(&cfg)
	if err := validate(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func applyDefaults(cfg *model.Config) {
	if cfg.MasscanPath == "" {
		cfg.MasscanPath = "masscan"
	}
	if cfg.NmapPath == "" {
		cfg.NmapPath = "nmap"
	}
	if cfg.Rate <= 0 {
		cfg.Rate = 1000
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 2
	}
	if cfg.OutputDir == "" {
		cfg.OutputDir = "data"
	}
	if cfg.HistoryFile == "" {
		cfg.HistoryFile = "data/state.json"
	}
	if cfg.ReportFile == "" {
		cfg.ReportFile = "data/latest-report.json"
	}
	if cfg.ScanTimeoutSeconds <= 0 {
		cfg.ScanTimeoutSeconds = 600
	}
	if cfg.ServiceProbeTimeoutSeconds <= 0 {
		cfg.ServiceProbeTimeoutSeconds = 2
	}
}

func validate(cfg *model.Config) error {
	if len(cfg.Targets) == 0 {
		return errors.New("targets must not be empty")
	}
	if strings.TrimSpace(cfg.Ports) == "" {
		return errors.New("ports must not be empty")
	}
	if cfg.Notification.Telegram.Enabled {
		if cfg.Notification.Telegram.BotToken == "" || cfg.Notification.Telegram.ChatID == "" {
			return errors.New("telegram enabled but bot_token/chat_id are empty")
		}
	}
	if cfg.Notification.Email.Enabled {
		e := cfg.Notification.Email
		if e.SMTPHost == "" || e.SMTPPort == 0 || e.From == "" || len(e.To) == 0 {
			return fmt.Errorf("email enabled but smtp settings are incomplete")
		}
	}
	if !cfg.AllowPublicTargets {
		for _, t := range cfg.Targets {
			if !isPrivateish(t) {
				return fmt.Errorf("target %q looks public; set allow_public_targets=true only for authorized scopes", t)
			}
		}
	}
	return nil
}

func isPrivateish(target string) bool {
	lower := strings.ToLower(strings.TrimSpace(target))
	if lower == "localhost" {
		return true
	}
	if strings.HasPrefix(lower, "10.") || strings.HasPrefix(lower, "192.168.") || strings.HasPrefix(lower, "172.16.") || strings.HasPrefix(lower, "172.17.") || strings.HasPrefix(lower, "172.18.") || strings.HasPrefix(lower, "172.19.") || strings.HasPrefix(lower, "172.20.") || strings.HasPrefix(lower, "172.21.") || strings.HasPrefix(lower, "172.22.") || strings.HasPrefix(lower, "172.23.") || strings.HasPrefix(lower, "172.24.") || strings.HasPrefix(lower, "172.25.") || strings.HasPrefix(lower, "172.26.") || strings.HasPrefix(lower, "172.27.") || strings.HasPrefix(lower, "172.28.") || strings.HasPrefix(lower, "172.29.") || strings.HasPrefix(lower, "172.30.") || strings.HasPrefix(lower, "172.31.") {
		return true
	}
	if strings.HasPrefix(lower, "127.") || strings.HasPrefix(lower, "169.254.") {
		return true
	}
	if strings.Contains(target, "/") {
		return strings.HasPrefix(lower, "10.") || strings.HasPrefix(lower, "192.168.") || strings.HasPrefix(lower, "172.16.") || strings.HasPrefix(lower, "172.17.") || strings.HasPrefix(lower, "172.18.") || strings.HasPrefix(lower, "172.19.") || strings.HasPrefix(lower, "172.20.") || strings.HasPrefix(lower, "172.21.") || strings.HasPrefix(lower, "172.22.") || strings.HasPrefix(lower, "172.23.") || strings.HasPrefix(lower, "172.24.") || strings.HasPrefix(lower, "172.25.") || strings.HasPrefix(lower, "172.26.") || strings.HasPrefix(lower, "172.27.") || strings.HasPrefix(lower, "172.28.") || strings.HasPrefix(lower, "172.29.") || strings.HasPrefix(lower, "172.30.") || strings.HasPrefix(lower, "172.31.")
	}
	return false
}
