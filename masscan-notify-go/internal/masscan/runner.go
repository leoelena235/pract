package masscan

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type Runner struct {
	Binary string
}

func New(binary string) *Runner { return &Runner{Binary: binary} }

func (r *Runner) Scan(ctx context.Context, target, ports string, rate int, outFile string) error {
	if err := os.MkdirAll(filepath.Dir(outFile), 0o755); err != nil {
		return err
	}
	args := []string{target, "-p", ports, "--rate", fmt.Sprintf("%d", rate), "--banners", "-oJ", outFile}
	cmd := exec.CommandContext(ctx, r.Binary, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("masscan failed: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func CheckBinary(binary string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--help")
	return cmd.Run()
}
