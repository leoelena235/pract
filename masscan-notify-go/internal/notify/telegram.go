package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

type TelegramNotifier struct {
	BotToken string
	ChatID   string
	Client   *http.Client
}

func (t *TelegramNotifier) Send(title, body string) error {
	if t.Client == nil {
		t.Client = &http.Client{Timeout: 10 * time.Second}
	}
	payload := map[string]string{"chat_id": t.ChatID, "text": title + "\n\n" + body}
	b, _ := json.Marshal(payload)
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", url.PathEscape(t.BotToken))
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram returned %s", resp.Status)
	}
	return nil
}
