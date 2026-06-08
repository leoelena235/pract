package notify

import (
	"fmt"
	"net/smtp"
	"strings"
)

type EmailNotifier struct {
	SMTPHost string
	SMTPPort int
	Username string
	Password string
	From     string
	To       []string
	UseTLS   bool
}

func (e *EmailNotifier) Send(title, body string) error {
	addr := fmt.Sprintf("%s:%d", e.SMTPHost, e.SMTPPort)
	msg := strings.Builder{}
	msg.WriteString("From: " + e.From + "\r\n")
	msg.WriteString("To: " + strings.Join(e.To, ", ") + "\r\n")
	msg.WriteString("Subject: " + title + "\r\n")
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("Content-Type: text/plain; charset=UTF-8\r\n\r\n")
	msg.WriteString(body)
	if e.Username == "" {
		return smtp.SendMail(addr, nil, e.From, e.To, []byte(msg.String()))
	}
	auth := smtp.PlainAuth("", e.Username, e.Password, e.SMTPHost)
	return smtp.SendMail(addr, auth, e.From, e.To, []byte(msg.String()))
}
