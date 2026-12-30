//go:build e2e || quickstart

package stack

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// alive reports whether pid runs (a zombie, ended but not yet reaped,
// doesn't count).
func alive(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	f := strings.Fields(string(b)[strings.LastIndex(string(b), ")")+1:])
	return len(f) > 0 && f[0] != "Z"
}

// A cancelled step ends with all its children, as kind create cluster's
// docker run, before the cleanup runs: not only the direct child.
func TestCancelEndsTheWholeGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := runEnv(ctx, nil, "sh", "-c", "sleep 300 & echo $! > "+pidFile+"; wait")
		done <- err
	}()
	var pid int
	for deadline := time.Now().Add(10 * time.Second); ; {
		if b, err := os.ReadFile(pidFile); err == nil && strings.TrimSpace(string(b)) != "" {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the command never started its child")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Cleanup(func() { syscall.Kill(pid, syscall.SIGKILL) })
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a cancelled command succeeded")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("a cancelled command didn't return")
	}
	for deadline := time.Now().Add(5 * time.Second); alive(pid); {
		if time.Now().After(deadline) {
			t.Fatalf("the command's child %d outlived the cancel", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Without a context, as the e2e runs it, a command runs to its end.
func TestRunWithoutContext(t *testing.T) {
	out, err := Run("sh", "-c", "sleep 0.2; echo done")
	if err != nil || strings.TrimSpace(out) != "done" {
		t.Fatalf("Run: %q %v", out, err)
	}
}

// stubs puts scripts named after tools first on PATH, for the test.
func stubs(t *testing.T, scripts map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
}

// shortTeardown makes Teardown's waits short, for the test.
func shortTeardown(t *testing.T, settle, bound time.Duration) {
	t.Helper()
	s, b, p := teardownSettle, teardownBound, teardownPoll
	teardownSettle, teardownBound, teardownPoll = settle, bound, 50*time.Millisecond
	t.Cleanup(func() { teardownSettle, teardownBound, teardownPoll = s, b, p })
}

// A check that fails is no proof that the stack is gone: with docker and
// kind failing, Teardown keeps trying to its bound and says it couldn't.
func TestTeardownCountsFailedChecks(t *testing.T) {
	stubs(t, map[string]string{
		"docker": `echo "Cannot connect to the Docker daemon" >&2; exit 1`,
		"kind":   `echo "failed to list clusters" >&2; exit 1`,
	})
	shortTeardown(t, 300*time.Millisecond, 2*time.Second)
	var logged []string
	cfg := Config{Name: "nyyrikki-stub", Dir: t.TempDir(), Logf: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }}
	start := time.Now()
	Teardown(cfg)
	if took := time.Since(start); took < 2*time.Second {
		t.Errorf("Teardown gave up after %v, before its bound, though every check failed", took)
	}
	if len(logged) == 0 || !strings.Contains(logged[len(logged)-1], "could not remove all of nyyrikki-stub") {
		t.Errorf("Teardown said %q", logged)
	}
}

// Only docker's "not found" means a network is gone.
func TestTeardownEndsWhenAllIsGone(t *testing.T) {
	stubs(t, map[string]string{
		"docker": `case "$1 $2" in
"network inspect") echo "Error response from daemon: network $3 not found" >&2; exit 1 ;;
esac
exit 0`,
		"kind": `exit 0`,
	})
	shortTeardown(t, 300*time.Millisecond, 5*time.Second)
	var logged []string
	cfg := Config{Name: "nyyrikki-stub", Dir: t.TempDir(), Logf: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }}
	start := time.Now()
	Teardown(cfg)
	if took := time.Since(start); took > 2*time.Second || len(logged) > 0 {
		t.Errorf("with nothing left, Teardown took %v and said %q", took, logged)
	}
}

// A step whose processes ignore SIGTERM still ends, all of it, once the
// grace period is over: SIGKILL goes to the whole group, not only to the
// direct child.
func TestCancelKillsTheGroupAfterTheGrace(t *testing.T) {
	g := stopGrace
	stopGrace = 300 * time.Millisecond
	t.Cleanup(func() { stopGrace = g })
	pidFile := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		// The shell and its child both ignore SIGTERM.
		_, err := runEnv(ctx, nil, "sh", "-c", `trap "" TERM; sleep 300 & echo $! > `+pidFile+`; wait`)
		done <- err
	}()
	var pid int
	for deadline := time.Now().Add(10 * time.Second); ; {
		if b, err := os.ReadFile(pidFile); err == nil && strings.TrimSpace(string(b)) != "" {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the command never started its child")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Cleanup(func() { syscall.Kill(pid, syscall.SIGKILL) })
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a cancelled command didn't return")
	}
	for deadline := time.Now().Add(3 * time.Second); alive(pid); {
		if time.Now().After(deadline) {
			t.Fatalf("the command's child %d, which ignores SIGTERM, outlived the grace period", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A command that hangs (a wedged docker daemon) doesn't hold Teardown
// past its bound, and is ended, children and all.
func TestTeardownBoundIsReal(t *testing.T) {
	pids := filepath.Join(t.TempDir(), "pids")
	stubs(t, map[string]string{
		"docker": `echo $$ >> ` + pids + `; exec sleep 300`,
		"kind":   `exit 0`,
	})
	shortTeardown(t, 300*time.Millisecond, 2*time.Second)
	t.Cleanup(func() {
		b, _ := os.ReadFile(pids)
		for _, f := range strings.Fields(string(b)) {
			if pid, err := strconv.Atoi(f); err == nil {
				syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	var logged []string
	cfg := Config{Name: "nyyrikki-stub", Dir: t.TempDir(), Logf: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }}
	done := make(chan struct{})
	start := time.Now()
	go func() { Teardown(cfg); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("Teardown hung on a docker that hangs, far past its 2 s bound")
	}
	t.Logf("Teardown returned after %v", time.Since(start).Round(100*time.Millisecond))
	if len(logged) == 0 || !strings.Contains(logged[len(logged)-1], "could not remove all of nyyrikki-stub") {
		t.Errorf("Teardown said %q", logged)
	}
	b, _ := os.ReadFile(pids)
	for _, f := range strings.Fields(string(b)) {
		if pid, _ := strconv.Atoi(f); pid > 0 && alive(pid) {
			t.Errorf("the hung docker %d still runs after Teardown", pid)
		}
	}
}

// Without a StateDir, as the quickstart runs it, the cluster's config has
// no mounts; with one, it has exactly etcd's and the volumes'.
func TestKindConfigStateDir(t *testing.T) {
	if got := (Config{}).kindConfig(); got != kindConfig {
		t.Errorf("without a StateDir:\n%s", got)
	}
	want := kindConfig + `nodes:
  - role: control-plane
    extraMounts:
      - {hostPath: "/ram/state/etcd", containerPath: /var/lib/etcd}
      - {hostPath: "/ram/state/volumes", containerPath: /var/local-path-provisioner}
`
	if got := (Config{StateDir: "/ram/state"}).kindConfig(); got != want {
		t.Errorf("with a StateDir:\n%s", got)
	}
}

// What the node's containers wrote as root goes too: a container empties
// the StateDir, and only once the stack's own containers are gone.
func TestTeardownRemovesRootsState(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove everything")
	}
	dir := t.TempDir()
	cfg := Config{Name: "nyyrikki-stub", Dir: dir, StateDir: filepath.Join(dir, "state"), Logf: t.Logf}
	if err := cfg.makeStateDir(); err != nil {
		t.Fatal(err)
	}
	// A directory that can't be emptied stands in for root's.
	member := filepath.Join(cfg.StateDir, "etcd", "member")
	if err := os.MkdirAll(filepath.Join(member, "wal"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(member, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(member, 0o700) })
	node, log := filepath.Join(dir, "node"), filepath.Join(dir, "log")
	if err := os.WriteFile(node, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stubs(t, map[string]string{
		"docker": `echo "$1 $2" >> ` + log + `
case "$1 $2" in
"ps -aq") case "$*" in *label=*) if [ -e ` + node + ` ]; then echo c1; fi ;; esac ;;
"rm -f") rm ` + node + ` ;;
"image ls") echo img1 ;;
"run --rm") [ ! -e ` + node + ` ] && chmod 700 ` + member + ` && rm -r ` + member + ` ;;
"network inspect") echo "network not found" >&2; exit 1 ;;
esac`,
		"kind": `exit 0`,
	})
	shortTeardown(t, 300*time.Millisecond, 5*time.Second)
	Teardown(cfg)
	if _, err := os.Stat(cfg.StateDir); !os.IsNotExist(err) {
		b, _ := os.ReadFile(log)
		t.Fatalf("the StateDir is still there (%v); docker was asked:\n%s", err, b)
	}
}
