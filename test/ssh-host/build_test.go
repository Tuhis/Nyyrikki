//go:build sshhost

package sshhost_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildImageRetriesOnlyALockedStore(t *testing.T) {
	t.Parallel()
	// As CI printed it on 2026-12-29, shortened.
	const locked = "ERROR: failed to build: failed to solve: failed to open writer: ref moby/1/97cg20bvzb7p3i8ermf1bzmlr locked for 3.535903ms (since 2026-12-29 23:36:35.724083196 +0000 UTC m=+110.374277623): unavailable"
	for _, c := range []struct {
		name  string
		fails int
		msg   string
		calls int
		ok    bool
	}{
		{"locked twice", 2, locked, 3, true},
		{"another error", 1, "ERROR: failed to solve: process apt-get did not complete successfully: exit code: 100", 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			// A docker that logs the Dockerfile it reads, one line per
			// call, and fails its first c.fails calls with c.msg.
			dir := t.TempDir()
			log, docker := filepath.Join(dir, "log"), filepath.Join(dir, "docker")
			script := fmt.Sprintf("#!/bin/sh\ncat >> '%s'\n[ \"$(wc -l < '%s')\" -gt %d ] && exit 0\necho '%s' >&2\nexit 1\n", log, log, c.fails, c.msg)
			if err := os.WriteFile(docker, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			err := buildImage(docker, "tag", "FROM scratch\n")
			if (err == nil) != c.ok {
				t.Errorf("err = %v, want success %v", err, c.ok)
			}
			if err != nil && !strings.Contains(err.Error(), c.msg) {
				t.Errorf("err = %v, want docker's output in it", err)
			}
			b, _ := os.ReadFile(log)
			if n := strings.Count(string(b), "FROM scratch\n"); n != c.calls {
				t.Errorf("docker ran %d times with the Dockerfile, want %d", n, c.calls)
			}
		})
	}
}
