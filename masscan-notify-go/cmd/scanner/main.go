package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"masscan-notify-go/internal/app"
	"masscan-notify-go/internal/config"
	"masscan-notify-go/internal/notify"
)

func main() {
	cfgPath := flag.String("config", "config.json", "path to config file")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config error:", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	r := app.New(cfg)
	report, err := r.Run(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "run error:", err)
		os.Exit(1)
	}

	title, body := notify.BuildMessage(*report)
	if len(report.NewItems) > 0 || len(report.Errors) > 0 {
		if cfg.Notification.Telegram.Enabled {
			tg := &notify.TelegramNotifier{BotToken: cfg.Notification.Telegram.BotToken, ChatID: cfg.Notification.Telegram.ChatID}
			_ = tg.Send(title, body)
		}
		if cfg.Notification.Email.Enabled {
			em := &notify.EmailNotifier{
				SMTPHost: cfg.Notification.Email.SMTPHost,
				SMTPPort: cfg.Notification.Email.SMTPPort,
				Username: cfg.Notification.Email.Username,
				Password: cfg.Notification.Email.Password,
				From:     cfg.Notification.Email.From,
				To:       cfg.Notification.Email.To,
				UseTLS:   cfg.Notification.Email.UseTLS,
			}
			_ = em.Send(title, body)
		}
	}

	fmt.Printf("done: findings=%d new=%d errors=%d\n", len(report.Findings), len(report.NewItems), len(report.Errors))
}
