package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"masscan-notify-go/internal/masscan"
	"masscan-notify-go/internal/model"
	"masscan-notify-go/internal/scope"
	"masscan-notify-go/internal/store"
)

type App struct {
	Cfg   *model.Config
	Store *store.HistoryStore
	Mass  *masscan.Runner
}

func New(cfg *model.Config) *App {
	return &App{
		Cfg:   cfg,
		Store: store.NewHistoryStore(cfg.HistoryFile),
		Mass:  masscan.New(cfg.MasscanPath),
	}
}

func (a *App) Run(ctx context.Context) (*model.ScanReport, error) {
	if err := a.Store.Load(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(a.Cfg.OutputDir, 0o755); err != nil {
		return nil, err
	}

	report := &model.ScanReport{StartedAt: time.Now().UTC(), Targets: append([]string(nil), a.Cfg.Targets...)}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, a.Cfg.Workers)
	for _, target := range a.Cfg.Targets {
		target := target
		if err := scope.ValidateTarget(target); err != nil {
			report.Errors = append(report.Errors, err.Error())
			continue
		}
		if !a.Cfg.AllowPublicTargets && !scope.IsPrivateish(target) {
			report.Errors = append(report.Errors, fmt.Sprintf("target %s rejected by scope guard", target))
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			outFile := filepath.Join(a.Cfg.OutputDir, safeName(target)+".masscan.json")
			jobCtx, cancel := context.WithTimeout(ctx, time.Duration(a.Cfg.ScanTimeoutSeconds)*time.Second)
			defer cancel()
			if err := a.Mass.Scan(jobCtx, target, a.Cfg.Ports, a.Cfg.Rate, outFile); err != nil {
				mu.Lock()
				report.Errors = append(report.Errors, err.Error())
				mu.Unlock()
				return
			}

			findings, err := masscan.ParseOutput(outFile)
			if err != nil {
				mu.Lock()
				report.Errors = append(report.Errors, fmt.Sprintf("parse %s: %v", target, err))
				mu.Unlock()
				return
			}

			for i := range findings {
				f := findings[i]
				f.FirstSeen = time.Now().UTC()
				f.LastSeen = f.FirstSeen
				f.IsNew = false
				f.Validated = false
				if f.Service == "" || f.Banner == "" {
					probeCtx, pcancel := context.WithTimeout(ctx, time.Duration(a.Cfg.ServiceProbeTimeoutSeconds)*time.Second)
					res := probeService(probeCtx, f.IP, f.Port)
					pcancel()
					if f.Service == "" {
						f.Service = res.Service
					}
					if f.Banner == "" {
						f.Banner = res.Banner
					}
				}
				if a.Cfg.ValidateWithNmap && a.Cfg.NmapPath != "" {
					if ok := validateWithNmap(ctx, a.Cfg.NmapPath, a.Cfg.NmapExtraArgs, f.IP, f.Port); ok {
						f.Validated = true
					}
				}
				key := store.KeyOf(f.IP, f.Protocol, f.Port)
				if old, ok := a.Store.Get(key); ok {
					f.FirstSeen = old.FirstSeen
					f.IsNew = false
				} else {
					f.IsNew = true
				}
				f.LastSeen = time.Now().UTC()
				mu.Lock()
				if f.IsNew {
					report.NewItems = append(report.NewItems, f)
				}
				report.Findings = append(report.Findings, f)
				mu.Unlock()
				a.Store.Put(f)
			}
		}()
	}
	wg.Wait()
	report.EndedAt = time.Now().UTC()

	if err := a.Store.Save(); err != nil {
		report.Errors = append(report.Errors, err.Error())
	}
	if err := writeReport(a.Cfg.ReportFile, report); err != nil {
		report.Errors = append(report.Errors, err.Error())
	}
	return report, nil
}

func writeReport(path string, report *model.ScanReport) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func safeName(s string) string {
	r := strings.NewReplacer("/", "_", ":", "_", "\\", "_", " ", "_")
	return r.Replace(s)
}

func probeService(ctx context.Context, ip string, port int) model.BannerProbeResult {
	addr := fmt.Sprintf("%s:%d", ip, port)
	d := netDialer()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return model.BannerProbeResult{}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte("\r\n"))
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	banner := strings.TrimSpace(string(buf[:n]))
	service := guessService(port, banner)
	return model.BannerProbeResult{Service: service, Banner: banner}
}

func validateWithNmap(ctx context.Context, binary string, extra []string, ip string, port int) bool {
	if binary == "" {
		return false
	}
	args := append([]string{}, extra...)
	args = append(args, "-p", fmt.Sprintf("%d", port), ip)
	c := exec.CommandContext(ctx, binary, args...)
	out, err := c.CombinedOutput()
	if err != nil {
		_ = out
		return false
	}
	return true
}

func guessService(port int, banner string) string {
	b := strings.ToLower(banner)
	switch port {
	case 22:
		return "ssh"
	case 25:
		return "smtp"
	case 53:
		return "dns"
	case 80, 8080:
		if strings.Contains(b, "apache") {
			return "http/apache"
		}
		if strings.Contains(b, "nginx") {
			return "http/nginx"
		}
		return "http"
	case 443, 8443:
		return "https"
	case 3306:
		return "mysql"
	case 5432:
		return "postgresql"
	case 6379:
		return "redis"
	case 9200:
		return "elasticsearch"
	default:
		if strings.Contains(b, "ssh") {
			return "ssh"
		}
		if strings.Contains(b, "smtp") {
			return "smtp"
		}
		if strings.Contains(b, "http") {
			return "http"
		}
	}
	return "unknown"
}

type dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func netDialer() dialer { return &net.Dialer{Timeout: 2 * time.Second} }
