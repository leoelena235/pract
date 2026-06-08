package masscan

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"masscan-notify-go/internal/model"
)

func ParseOutput(path string) ([]model.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	data = bytesTrimSpace(data)
	if len(data) == 0 {
		return nil, nil
	}

	if findings, ok := parseWholeJSON(data); ok {
		return findings, nil
	}

	var out []model.Finding
	s := bufio.NewScanner(strings.NewReader(string(data)))
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || line == "{" || line == "}" || line == "[" || line == "]" {
			continue
		}
		line = strings.TrimRight(line, ",")
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			continue
		}
		out = append(out, findingsFromMap(m)...)
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseWholeJSON(data []byte) ([]model.Finding, bool) {
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, false
	}
	switch t := v.(type) {
	case map[string]any:
		return findingsFromMap(t), true
	case []any:
		var out []model.Finding
		for _, item := range t {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			out = append(out, findingsFromMap(m)...)
		}
		return out, true
	default:
		return nil, false
	}
}

func findingsFromMap(m map[string]any) []model.Finding {
	ip := str(m["ip"])
	if ip == "" {
		ip = str(m["addr"])
	}
	if ip == "" {
		return nil
	}
	proto := str(m["proto"])
	if proto == "" {
		proto = str(m["protocol"])
	}
	if proto == "" {
		proto = "tcp"
	}
	service := str(m["service"])
	banner := str(m["banner"])
	port := intFromAny(m["port"])
	if port != 0 {
		return []model.Finding{{IP: ip, Protocol: proto, Port: port, Service: service, Banner: banner, Source: "masscan"}}
	}
	var out []model.Finding
	if arr, ok := m["ports"].([]any); ok {
		for _, item := range arr {
			mm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			p := intFromAny(mm["port"])
			if p == 0 {
				continue
			}
			svc := str(mm["service"])
			bn := str(mm["banner"])
			pr := str(mm["proto"])
			if pr == "" {
				pr = str(mm["protocol"])
			}
			if pr == "" {
				pr = proto
			}
			out = append(out, model.Finding{IP: ip, Protocol: pr, Port: p, Service: svc, Banner: bn, Source: "masscan"})
		}
	}
	return out
}

func str(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case []byte:
		return strings.TrimSpace(string(t))
	case fmt.Stringer:
		return strings.TrimSpace(t.String())
	default:
		return ""
	}
}

func intFromAny(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case float32:
		return int(t)
	case int:
		return t
	case int64:
		return int(t)
	case json.Number:
		i, _ := t.Int64()
		return int(i)
	case string:
		i, _ := strconv.Atoi(strings.TrimSpace(t))
		return i
	default:
		return 0
	}
}

func bytesTrimSpace(b []byte) []byte {
	start := 0
	end := len(b)
	for start < end && isSpace(b[start]) {
		start++
	}
	for end > start && isSpace(b[end-1]) {
		end--
	}
	return b[start:end]
}

func isSpace(c byte) bool { return c == ' ' || c == '\n' || c == '\t' || c == '\r' }
