//go:build e2e || quickstart

package stack

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ImageBuilder gets docker build's options without the context, and its
// failure fails the build.
func TestImageBuilder(t *testing.T) {
	dir := t.TempDir()
	builder := filepath.Join(dir, "builder")
	if err := os.WriteFile(builder, []byte("#!/bin/sh\necho \"built with $*\"\n[ \"$3\" != bad ]\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	s := &Stack{Config: Config{Root: dir, ImageBuilder: builder, Logf: func(_ string, args ...any) {
		log.WriteString(args[0].(string))
	}}}
	if err := s.dockerBuild("-q", "-t", "good"); err != nil {
		t.Fatal(err)
	}
	if got := log.String(); got != "built with -q -t good" {
		t.Errorf("the builder's output: %q", got)
	}
	if err := s.dockerBuild("-q", "-t", "bad"); err == nil {
		t.Error("a failed build passed")
	}
}
