package model

import "time"

type Config struct {
	MasscanPath string   `json:"masscan_path"`
	NmapPath    string   `json:"nmap_path"`
	Targets     []string `json:"targets"`
	Ports       string   `json:"ports"`
	Rate        int      `json:"rate"`
	Workers     int      `json:"workers"`
	OutputDir   string   `json:"output_dir"`
	HistoryFile string   `json:"history_file"`
	ReportFile  string   `json:"report_file"`

	ScanTimeoutSeconds         int      `json:"scan_timeout_seconds"`
	ServiceProbeTimeoutSeconds int      `json:"service_probe_timeout_seconds"`
	ValidateWithNmap           bool     `json:"validate_with_nmap"`
	NmapExtraArgs              []string `json:"nmap_extra_args"`
	AllowPublicTargets         bool     `json:"allow_public_targets"`

	Notification NotificationConfig `json:"notification"`
}

type NotificationConfig struct {
	Telegram TelegramConfig `json:"telegram"`
	Email    EmailConfig    `json:"email"`
}

type TelegramConfig struct {
	Enabled  bool   `json:"enabled"`
	BotToken string `json:"bot_token"`
	ChatID   string `json:"chat_id"`
}

type EmailConfig struct {
	Enabled bool     `json:"enabled"`
	SMTPHost string  `json:"smtp_host"`
	SMTPPort int     `json:"smtp_port"`
	Username string  `json:"username"`
	Password string  `json:"password"`
	From     string  `json:"from"`
	To       []string `json:"to"`
	UseTLS   bool    `json:"use_tls"`
}

type Finding struct {
	IP        string    `json:"ip"`
	Protocol  string    `json:"protocol"`
	Port      int       `json:"port"`
	Service   string    `json:"service"`
	Banner    string    `json:"banner,omitempty"`
	Source    string    `json:"source"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	IsNew     bool      `json:"is_new"`
	Validated bool      `json:"validated"`
}

type ScanReport struct {
	StartedAt time.Time  `json:"started_at"`
	EndedAt   time.Time  `json:"ended_at"`
	Targets   []string   `json:"targets"`
	Findings  []Finding  `json:"findings"`
	NewItems  []Finding  `json:"new_items"`
	Errors    []string   `json:"errors"`
}

type BannerProbeResult struct {
	Service string
	Banner  string
}
