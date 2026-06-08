package notify

import (
	"fmt"
	"strings"

	"masscan-notify-go/internal/model"
)

type Notifier interface {
	Send(title, body string) error
}

func BuildMessage(report model.ScanReport) (string, string) {
	title := fmt.Sprintf("Masscan scan: %d new findings", len(report.NewItems))
	var b strings.Builder
	fmt.Fprintf(&b, "Scan finished\nStarted: %s\nEnded:   %s\n\n", report.StartedAt.Format("2006-01-02 15:04:05"), report.EndedAt.Format("2006-01-02 15:04:05"))
	if len(report.NewItems) > 0 {
		b.WriteString("New findings:\n")
		for _, f := range report.NewItems {
			fmt.Fprintf(&b, "- %s %s/%d service=%s banner=%s\n", f.IP, f.Protocol, f.Port, emptyDash(f.Service), emptyDash(f.Banner))
		}
	} else {
		b.WriteString("No new findings.\n")
	}
	if len(report.Errors) > 0 {
		b.WriteString("\nErrors:\n")
		for _, e := range report.Errors {
			fmt.Fprintf(&b, "- %s\n", e)
		}
	}
	return title, b.String()
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
