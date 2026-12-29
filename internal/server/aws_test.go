package server_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tuhis/Nyyrikki/internal/config"
	"github.com/Tuhis/Nyyrikki/internal/server"
)

// Until docs/11's AW4 nothing can run on an AWS target, so Nyyrikki
// doesn't start with one, and leaves nothing behind.
func TestAWSTargetRefusedAtStart(t *testing.T) {
	cfg := config.Defaults()
	cfg.Server.StateDir = t.TempDir()
	cfg.Targets = []config.Target{{Name: "aws-prod", AWS: &config.AWSTarget{}}}
	err := server.Run(context.Background(), cfg, server.Options{})
	if err == nil || !strings.Contains(err.Error(), "aws-prod") {
		t.Fatalf("started with an AWS target: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(cfg.Server.StateDir, "*")); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
}
