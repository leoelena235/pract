package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"masscan-notify-go/internal/model"
)

type HistoryStore struct {
	mu   sync.Mutex
	path string
	seen map[string]model.Finding
}

func NewHistoryStore(path string) *HistoryStore {
	return &HistoryStore{path: path, seen: map[string]model.Finding{}}
}

func (s *HistoryStore) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, &s.seen)
}

func (s *HistoryStore) Get(key string) (model.Finding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.seen[key]
	return v, ok
}

func (s *HistoryStore) Put(f model.Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen[KeyOf(f.IP, f.Protocol, f.Port)] = f
}

func (s *HistoryStore) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	data, err := json.MarshalIndent(s.seen, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func KeyOf(ip, proto string, port int) string {
	return ip + "|" + proto + "|" + strconv.Itoa(port)
}
