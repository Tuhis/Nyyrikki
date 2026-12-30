package awsexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The test binary is also the executor's child, and a stub of the CLI.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == sandboxCommand {
		if os.Getenv("TEST_DIE_EARLY") != "" {
			unix.Kill(os.Getpid(), unix.SIGKILL)
			time.Sleep(time.Minute)
		}
		if os.Getenv("TEST_NO_CORE") != "" {
			if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
				panic(err)
			}
		}
		os.Exit(SandboxMain(os.Args[2:]))
	}
	if filepath.Base(os.Args[0]) == "aws" {
		os.Exit(stub(os.Args[1:]))
	}
	os.Exit(m.Run())
}

const stubVersion = "9.9.9"

// stub does one thing to test what a run can do.
func stub(args []string) int {
	check := func(err error) int {
		if err != nil {
			fmt.Println("error:", err)
			return 1
		}
		fmt.Println("ok")
		return 0
	}
	switch args[0] {
	case "--version":
		if os.Getenv("TEST_SLOW_VERSION") != "" {
			time.Sleep(time.Minute)
		}
		fmt.Println("aws-cli/" + stubVersion + " Stub/1")
	case "env":
		for _, e := range os.Environ() {
			fmt.Println(e)
		}
	case "exit":
		fmt.Fprintln(os.Stderr, "to stderr") // with coverage, Go adds a line of its own
		n, _ := strconv.Atoi(args[1])
		return n
	case "corelimit":
		var l unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_CORE, &l); err != nil {
			return check(err)
		}
		fmt.Println(l.Cur, l.Max)
	case "filelimit":
		var l unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &l); err != nil {
			return check(err)
		}
		fmt.Println(l.Cur, l.Max)
	case "spill": // more than the socket takes, then the end
		n, _ := strconv.Atoi(args[1])
		os.Stdout.Write(bytes.Repeat([]byte("x"), n))
		code, _ := strconv.Atoi(args[2])
		return code
	case "escape": // leaves a child out of the process group, with the output
		c := exec.Command(os.Args[0], "sleep")
		c.Stdout = os.Stdout
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		return check(c.Start())
	case "count":
		fmt.Println(len(args)-1, len(strings.Join(args[1:], "")))
	case "die":
		unix.Kill(os.Getpid(), unix.SIGTERM)
		time.Sleep(time.Minute)
	case "copy": // stdin to stdout, by their paths
		b, err := os.ReadFile("/dev/stdin")
		if err == nil {
			err = os.WriteFile("/dev/stdout", b, 0)
		}
		if err != nil {
			return check(err)
		}
	case "read":
		b, err := os.ReadFile(args[1])
		if err == nil {
			fmt.Printf("%s\n", b)
		}
		return check(err)
	case "write":
		return check(os.WriteFile(args[1], []byte("x"), 0o600))
	case "list":
		_, err := os.ReadDir(args[1])
		return check(err)
	case "kill":
		pid, _ := strconv.Atoi(args[1])
		return check(unix.Kill(pid, unix.SIGKILL))
	case "bind":
		// Not net.Listen, which uses MPTCP: Landlock only restricts TCP.
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_TCP)
		if err == nil {
			err = unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}})
		}
		return check(err)
	case "sleep", "fork":
		// Ignores what can be ignored, says who it is, and stays.
		signal.Ignore(syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGPIPE)
		if args[0] == "fork" {
			// Not /proc/self/exe: the sandbox doesn't have /proc.
			c := exec.Command(os.Args[0], "sleep")
			c.Stdout = os.Stdout
			if err := c.Start(); err != nil {
				return check(err)
			}
		}
		fmt.Printf("pid %d dir %s\n", os.Getpid(), filepath.Dir(os.Getenv("HOME")))
		if len(args) > 1 { // leave the child behind
			time.Sleep(200 * time.Millisecond)
			return 0
		}
		time.Sleep(time.Minute)
	case "flood":
		for {
			if _, err := os.Stdout.Write(make([]byte, 64<<10)); err != nil {
				return 1
			}
		}
	}
	return 0
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(b)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type harness struct {
	*Executor
	client Client
	log    *syncBuffer
}

// stubCLI is a directory with the test binary as "aws".
func stubCLI(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	in, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(filepath.Join(dir, "aws"), os.O_CREATE|os.O_WRONLY, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

func start(t *testing.T, change func(*Executor)) *harness {
	t.Helper()
	log := &syncBuffer{}
	e := &Executor{RunDir: t.TempDir(), Peer: uint32(os.Getuid()), Log: slog.New(slog.NewTextHandler(log, nil))}
	if _, err := os.Stat("/nix/store"); err == nil {
		e.spec.Libraries = []string{"/nix/store"} // a race build is linked dynamically
	}
	if change != nil {
		change(e)
	}
	if e.CLI == "" {
		e.CLI = stubCLI(t)
	}
	// Short, because a socket's path has a limit.
	dir, err := os.MkdirTemp("", "ax")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s")
	l, err := listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error("Serve:", err)
		}
		left, err := os.ReadDir(e.RunDir)
		if err != nil || len(left) > 0 {
			t.Errorf("run directories left: %v %v", left, err)
		}
		if s := log.String(); strings.Contains(s, "fake-") {
			t.Errorf("a session is in the log: %s", s)
		}
	})
	return &harness{Executor: e, client: Client{Socket: socket, CLI: stubVersion}, log: log}
}

func (h *harness) try(ctx context.Context, stdin string, argv ...string) (string, string, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out, errOut syncBuffer
	code, err := h.client.Run(ctx, Request{Argv: argv, Stdin: []byte(stdin), Region: "eu-north-1", Session: testSession}, &out, &errOut)
	return out.String(), errOut.String(), code, err
}

func detail(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Detail
	}
	return fmt.Sprint(err)
}

func TestRun(t *testing.T) {
	h := start(t, nil)
	out, errOut, code, err := h.try(t.Context(), "", "exit", "42")
	if out != "" || !strings.HasPrefix(errOut, "to stderr\n") || code != 42 || err != nil {
		t.Errorf("exit: %q %q %d %v", out, errOut, code, err)
	}
	if _, _, code, err := h.try(t.Context(), "", "die"); code != 128+int(unix.SIGTERM) || err != nil {
		t.Errorf("die: %d %v", code, err)
	}
	// Through /dev/stdin and /dev/stdout, and larger than one frame.
	big := strings.Repeat("0123456789", 20000)
	if out, _, code, err := h.try(t.Context(), big, "copy"); out != big || code != 0 || err != nil {
		t.Errorf("copy: %d bytes %.200q %d %v", len(out), out, code, err)
	}
	// More arguments than fit in one: Linux allows 128 KiB each.
	args := []string{"count"}
	for range 100 {
		args = append(args, strings.Repeat("<", 8000))
	}
	if out, _, _, err := h.try(t.Context(), "", args...); out != "100 800000\n" || err != nil {
		t.Errorf("large arguments: %q %v", out, err)
	}
	// 1, not 0: see sandbox.
	if out, _, _, err := h.try(t.Context(), "", "corelimit"); out != "1 1\n" || err != nil {
		t.Errorf("core limit: %q %v", out, err)
	}
	if out, _, _, err := h.try(t.Context(), "", "copy"); out != "" || err != nil {
		t.Errorf("empty stdin: %q %v", out, err)
	}
}

// The child's environment is docs/11 D4's and nothing else.
func TestEnvironment(t *testing.T) {
	t.Setenv("AWS_PROFILE", "leaked")
	t.Setenv("HTTPS_PROXY", "http://leaked")
	h := start(t, nil)
	out, _, _, err := h.try(t.Context(), "", "env")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		k, v, _ := strings.Cut(l, "=")
		got[k] = v
	}
	run := filepath.Dir(got["HOME"])
	if filepath.Dir(run) != h.RunDir {
		t.Errorf("HOME %q", got["HOME"])
	}
	want := map[string]string{
		"HOME": run + "/home", "TMPDIR": run + "/tmp", "PATH": "", "LANG": "C.UTF-8", "LD_LIBRARY_PATH": h.CLI,
		"AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null", "AWS_EC2_METADATA_DISABLED": "true",
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true", "AWS_CLI_AUTO_PROMPT": "off", "AWS_PAGER": "",
		"AWS_REGION": "eu-north-1", "AWS_DEFAULT_REGION": "eu-north-1",
		"AWS_ACCESS_KEY_ID": "ASIAFAKE", "AWS_SECRET_ACCESS_KEY": "fake-secret-key", "AWS_SESSION_TOKEN": "fake-session-token",
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s = %q, want %q", k, g, v)
		}
		delete(got, k)
	}
	if len(got) > 0 {
		t.Errorf("more than docs/11 D4 lists: %v", got)
	}
}

// startRun starts a run that stays, and returns its process and directory.
func (h *harness) startRun(t *testing.T, ctx context.Context, argv ...string) (pid int, dir string, done chan error) {
	t.Helper()
	var out syncBuffer
	done = make(chan error, 1)
	go func() {
		_, err := h.client.Run(ctx, Request{Argv: argv, Region: "r", Session: testSession}, &out, io.Discard)
		done <- err
	}()
	want := map[string]int{"sleep": 1, "fork": 2}[argv[0]]
	for range 1000 {
		if strings.Count(out.String(), "\n") >= want {
			for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
				if _, err := fmt.Sscanf(l, "pid %d dir %s", &pid, &dir); err != nil {
					t.Fatal(err)
				}
			}
			return pid, dir, done
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the run didn't start: %s", out.String())
	return 0, "", nil
}

func group(pid int) int {
	g, err := unix.Getpgid(pid)
	if err != nil {
		return 0
	}
	return g
}

func gone(t *testing.T, group int, dir string) {
	t.Helper()
	for range 500 {
		_, err := os.Stat(dir)
		if errors.Is(unix.Kill(-group, 0), unix.ESRCH) && os.IsNotExist(err) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("group %d or %s is still there", group, dir)
}

// TestCuts covers docs/11 D10 (G7): whatever ends a run, the CLI, what it
// started and its directory are gone.
func TestCuts(t *testing.T) {
	h := start(t, nil)
	t.Run("cut", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		ctx, end := context.WithCancelCause(ctx)
		pid, dir, done := h.startRun(t, ctx, "fork")
		g := group(pid)
		cause := errors.New("ended by approver")
		end(cause)
		if err := <-done; !errors.Is(err, cause) {
			t.Errorf("error %v", err)
		}
		gone(t, g, dir)
	})
	t.Run("deadline, from the executor alone", func(t *testing.T) {
		conn, err := net.Dial("unix", h.client.Socket)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		var mine hello
		if err := errors.Join(writeJSON(conn, kindHello, hello{Protocol: Protocol}), readJSON(conn, kindHello, &mine)); err != nil || mine.CLI != stubVersion {
			t.Fatalf("%+v %v", mine, err)
		}
		if err := errors.Join(writeJSON(conn, kindRequest, request{Argv: []string{"fork"}, Region: "r", Session: testSession, TimeoutMS: 1500}), writeFrame(conn, kindStdin, nil)); err != nil {
			t.Fatal(err)
		}
		var pid int
		var dir string
		for {
			k, b, err := readFrame(conn, kindStdout, kindResult)
			if err != nil {
				t.Fatal(err)
			}
			if k == kindResult {
				if !strings.Contains(string(b), DetailDeadline) {
					t.Errorf("result %s", b)
				}
				break
			}
			fmt.Sscanf(string(b), "pid %d dir %s", &pid, &dir)
		}
		gone(t, pid, dir)
	})
	t.Run("the client speaks", func(t *testing.T) {
		conn, err := net.Dial("unix", h.client.Socket)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		var mine hello
		if err := errors.Join(writeJSON(conn, kindHello, hello{Protocol: Protocol}), readJSON(conn, kindHello, &mine),
			writeJSON(conn, kindRequest, request{Argv: []string{"sleep"}, Region: "r", Session: testSession, TimeoutMS: 60000}), writeFrame(conn, kindStdin, nil)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readFrame(conn, kindStdout); err != nil {
			t.Fatal(err)
		}
		conn.Write([]byte("x"))
		if _, b, err := readFrame(conn, kindResult); err != nil || !strings.Contains(string(b), DetailDeadline) {
			t.Errorf("%s %v", b, err)
		}
	})
	t.Run("the CLI ends, its child stays", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		pid, dir, done := h.startRun(t, ctx, "fork", "leave")
		g := group(pid)
		if err := <-done; err != nil {
			t.Error(err)
		}
		if g != 0 {
			gone(t, g, dir)
		}
	})
	t.Run("output nobody takes", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		r, w := io.Pipe()
		defer r.Close()
		context.AfterFunc(ctx, func() { r.Close() })
		if _, err := h.client.Run(ctx, Request{Argv: []string{"flood"}, Region: "r", Session: testSession}, w, io.Discard); err == nil {
			t.Error("no error")
		}
	})
	t.Run("a client that doesn't read", func(t *testing.T) {
		h.raw(t, 1000, "flood") // stays open, and isn't read
		for range 1000 {
			d, err := os.ReadDir(h.RunDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(d) == 0 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Error("the run's directory is still there")
	})
	t.Run("output that doesn't end", func(t *testing.T) {
		conn := h.raw(t, 3000, "escape")
		var pid int
		for {
			k, b, err := readFrame(conn, kindStdout, kindStderr, kindResult)
			if err != nil {
				t.Fatal(err)
			}
			if k == kindResult {
				if string(b) != `{"error":"`+DetailDeadline+`"}` {
					t.Errorf("result %s", b)
				}
				break
			}
			if _, after, ok := strings.Cut(string(b), "pid "); ok {
				fmt.Sscanf(after, "%d", &pid)
			}
		}
		if pid == 0 {
			t.Fatal("the child didn't start")
		}
		if err := unix.Kill(pid, unix.SIGKILL); err != nil {
			t.Error("the child didn't stay:", err)
		}
	})
	// The harness checks that no directory is left. Other runs work.
	if _, _, code, err := h.try(t.Context(), "", "exit", "3"); code != 3 || err != nil {
		t.Errorf("afterwards: %d %v", code, err)
	}
}

// raw starts a run without the client, once the executor knows the CLI's
// version, and returns when its directory is there.
func (h *harness) raw(t *testing.T, timeoutMS int64, argv ...string) net.Conn {
	t.Helper()
	conn, err := net.Dial("unix", h.client.Socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	var mine hello
	if err := errors.Join(writeJSON(conn, kindHello, hello{Protocol: Protocol}), readJSON(conn, kindHello, &mine),
		writeJSON(conn, kindRequest, request{Argv: argv, Region: "r", Session: testSession, TimeoutMS: timeoutMS}), writeFrame(conn, kindStdin, nil)); err != nil {
		t.Fatal(err)
	}
	for range 500 {
		if d, _ := os.ReadDir(h.RunDir); len(d) > 0 {
			return conn
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("the run didn't start")
	return nil
}

// Output is complete if there is an exit code, however slow the client is.
func TestSlowClient(t *testing.T) {
	h := start(t, nil)
	const size = 600 << 10 // more than the socket holds
	for _, code := range []int{0, 7} {
		t.Run(fmt.Sprint("exit ", code), func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			out := &slowWriter{}
			got, err := h.client.Run(ctx, Request{Argv: []string{"spill", fmt.Sprint(size), fmt.Sprint(code)}, Region: "r", Session: testSession}, out, io.Discard)
			if got != code || err != nil || out.n != size {
				t.Errorf("%d %v with %d bytes, want %d with %d", got, err, out.n, code, size)
			}
		})
	}
}

// slowWriter takes the first output only after the CLI has long ended, and
// again when only what was in the CLI's pipe is left.
type slowWriter struct{ n int }

func (w *slowWriter) Write(b []byte) (int, error) {
	before := w.n
	w.n += len(b)
	const late = 300 << 10
	if before == 0 || before < late && w.n >= late {
		time.Sleep(3 * outputDelay)
	}
	return len(b), nil
}

// A container may forbid core files; an unprivileged user can't raise that.
func TestNoCoreFiles(t *testing.T) {
	h := start(t, func(e *Executor) { e.extraEnv = []string{"TEST_NO_CORE=1"} })
	if out, _, _, err := h.try(t.Context(), "", "corelimit"); out != "0 0\n" || err != nil {
		t.Errorf("%q %v", out, err)
	}
}

// Container runtimes may allow a billion open files, and the CLI's helper
// processes then spend minutes closing every possible one.
func TestOpenFilesLimit(t *testing.T) {
	h := start(t, nil)
	if out, _, _, err := h.try(t.Context(), "", "filelimit"); out != "1024 1024\n" || err != nil {
		t.Errorf("%q %v", out, err)
	}
}

// A CLI too slow to tell its version is in the log: nothing else says why
// the executor isn't ready.
func TestSlowVersion(t *testing.T) {
	h := start(t, func(e *Executor) {
		e.extraEnv = []string{"TEST_SLOW_VERSION=1"}
		e.versionLimit = 100 * time.Millisecond
	})
	if _, _, code, err := h.try(t.Context(), "", "env"); detail(err) != DetailStart {
		t.Errorf("%d %v", code, err)
	}
	if s := h.log.String(); !strings.Contains(s, "level=ERROR") || !strings.Contains(s, "version in time") {
		t.Errorf("log: %q", s)
	}
}

// A child that ends before the CLI starts isn't a finished command.
func TestNotStarted(t *testing.T) {
	t.Run("killed", func(t *testing.T) {
		h := start(t, func(e *Executor) { e.extraEnv = []string{"TEST_DIE_EARLY=1"} })
		h.mu.Lock()
		h.version = stubVersion
		h.mu.Unlock()
		if _, _, code, err := h.try(t.Context(), "", "env"); detail(err) != DetailSandbox {
			t.Errorf("%d %v", code, err)
		}
	})
	t.Run("no CLI", func(t *testing.T) {
		h := start(t, func(e *Executor) { e.CLI = t.TempDir() })
		if _, _, code, err := h.try(t.Context(), "", "env"); detail(err) != DetailStart {
			t.Errorf("%d %v", code, err)
		}
	})
}

// Every restriction, by Landlock version, on any kernel.
func TestRestrictions(t *testing.T) {
	const (
		refer, truncate, ioctl, resolve = 1 << 13, 1 << 14, 1 << 15, 1 << 16
		bind, sockets, signals          = 1, 1, 2
	)
	first := uint64(1<<13 - 1)
	for abi, want := range map[int]unix.LandlockRulesetAttr{
		1: {Handled_access_fs: first},
		2: {Handled_access_fs: first | refer},
		3: {Handled_access_fs: first | refer | truncate},
		4: {Handled_access_fs: first | refer | truncate, Handled_access_net: bind},
		5: {Handled_access_fs: first | refer | truncate | ioctl, Handled_access_net: bind},
		6: {Handled_access_fs: first | refer | truncate | ioctl, Handled_access_net: bind, Scoped: sockets | signals},
		8: {Handled_access_fs: first | refer | truncate | ioctl, Handled_access_net: bind, Scoped: sockets | signals},
		9: {Handled_access_fs: first | refer | truncate | ioctl | resolve, Handled_access_net: bind, Scoped: sockets | signals},
	} {
		if got := restrictions(abi); got != want {
			t.Errorf("ABI %d: %+v, want %+v", abi, got, want)
		}
	}
}

// An executor that stops kills its runs.
func TestStop(t *testing.T) {
	var g int
	var dir string
	t.Run("running", func(t *testing.T) {
		h := start(t, nil)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		t.Cleanup(cancel)
		var pid int
		pid, dir, _ = h.startRun(t, ctx, "fork")
		g = group(pid)
	})
	gone(t, g, dir)
}

// TestSandbox covers docs/11 D13 (G13), with every restriction the kernel
// has and with those of the first Landlock version only.
func TestSandbox(t *testing.T) {
	for _, abi := range []int{0, 1} {
		t.Run(fmt.Sprintf("abi %d", abi), func(t *testing.T) {
			h := start(t, func(e *Executor) { e.spec.MaxABI = abi })
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			pid, dir, _ := h.startRun(t, ctx, "sleep")
			marker := filepath.Join(t.TempDir(), "marker")
			if err := os.WriteFile(marker, []byte("m"), 0o600); err != nil {
				t.Fatal(err)
			}
			proc := fmt.Sprintf("/proc/%d/", pid)
			refused := [][]string{
				{"read", dir + "/stdin"}, {"write", dir + "/home/x"}, {"list", h.RunDir}, {"list", dir},
				{"read", proc + "environ"}, {"read", proc + "cmdline"}, {"read", "/proc/self/environ"},
				{"read", fmt.Sprintf("/proc/%d/environ", os.Getpid())},
				{"read", marker}, {"write", marker}, {"write", marker + "2"}, {"write", h.CLI + "/x"},
				{"read", "/etc/passwd"}, {"list", "/"},
			}
			kernel, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
			if errno != 0 {
				t.Fatal(errno)
			}
			if abi == 0 && kernel >= 4 {
				refused = append(refused, []string{"bind"})
			}
			if abi == 0 && kernel >= 6 {
				refused = append(refused, []string{"kill", strconv.Itoa(pid)}, []string{"kill", strconv.Itoa(os.Getpid())})
			} else {
				t.Logf("Landlock ABI %d, limited to %d: signals aren't tested", kernel, abi)
			}
			// Several at a time, as in production.
			var all sync.WaitGroup
			slots := make(chan struct{}, 4)
			probe := func(want int, argv []string) {
				all.Go(func() {
					slots <- struct{}{}
					defer func() { <-slots }()
					out, _, code, err := h.try(ctx, "", argv...)
					if err != nil || code != want || strings.HasPrefix(out, "error:") != (want == 1) {
						t.Errorf("%v: %q %d %v, want %d", argv, out, code, err, want)
					}
				})
			}
			for _, argv := range refused {
				probe(1, argv)
			}
			for _, argv := range [][]string{{"read", "/etc/hosts"}, {"read", "/etc/resolv.conf"}, {"read", "/dev/null"}, {"write", "/dev/null"}} {
				probe(0, argv)
			}
			all.Wait()
			if err := unix.Kill(pid, 0); err != nil {
				t.Errorf("the other run is gone: %v", err)
			}
		})
	}
}

// Without Landlock nothing starts, and it is found out again when it's back.
func TestNoSandbox(t *testing.T) {
	h := start(t, func(e *Executor) { e.spec.MaxABI = -1 })
	if out, _, _, err := h.try(t.Context(), "", "env"); out != "" || detail(err) != DetailSandbox {
		t.Errorf("%q %v", out, err)
	}
	// Even if the version is known already.
	h.mu.Lock()
	h.version = stubVersion
	h.mu.Unlock()
	if out, _, _, err := h.try(t.Context(), "", "env"); out != "" || detail(err) != DetailSandbox {
		t.Errorf("%q %v", out, err)
	}
}

// TestRefuses covers docs/11 D14 (G14).
func TestRefuses(t *testing.T) {
	t.Run("another user", func(t *testing.T) {
		h := start(t, func(e *Executor) { e.Peer++ })
		if out, _, _, err := h.try(t.Context(), "", "env"); out != "" || detail(err) != DetailExecutor {
			t.Errorf("%q %v", out, err)
		}
		if !strings.Contains(h.log.String(), "another user") {
			t.Errorf("log %s", h.log)
		}
	})
	h := start(t, nil)
	t.Run("another CLI version", func(t *testing.T) {
		c := h.client
		c.CLI = "2.0.0"
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if _, err := c.Run(ctx, Request{Argv: []string{"env"}, Region: "r", Session: testSession}, io.Discard, io.Discard); detail(err) != DetailVersion {
			t.Error(err)
		}
	})
	t.Run("no deadline", func(t *testing.T) {
		if _, err := h.client.Run(context.Background(), Request{Argv: []string{"env"}, Region: "r", Session: testSession}, io.Discard, io.Discard); detail(err) != DetailDeadline {
			t.Error(err)
		}
	})
	t.Run("no executor", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if _, err := (Client{Socket: h.client.Socket + "x", CLI: stubVersion}).Run(ctx, Request{}, io.Discard, io.Discard); detail(err) != DetailExecutor {
			t.Error(err)
		}
	})
	good := frame(kindHello, `{"protocol":1}`)
	for name, in := range map[string]string{
		"another protocol": frame(kindHello, `{"protocol":2}`) + frame(kindRequest, goodRequest) + frame(kindStdin, ""),
		"no hello":         frame(kindRequest, goodRequest) + frame(kindStdin, ""),
		"garbage":          "GET / HTTP/1.1\r\n\r\n",
		"oversized":        good + string(kindRequest) + "\xff\xff\xff\xff",
		"bad request":      good + frame(kindRequest, `{}`) + frame(kindStdin, ""),
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := net.Dial("unix", h.client.Socket)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(20 * time.Second))
			conn.Write([]byte(in))
			b, _ := io.ReadAll(conn)
			if len(b) > 0 {
				k, body, err := readFrame(bytes.NewReader(b), kindHello)
				if err != nil || k != kindHello || len(b) != 5+len(body) {
					t.Errorf("answered %q", b)
				}
			}
		})
	}
	if out, _, _, err := h.try(t.Context(), "", "env"); out == "" || err != nil {
		t.Errorf("afterwards: %q %v", out, err)
	}
}

// What an executor that was killed left is removed, a live socket's file
// included.
func TestLeftovers(t *testing.T) {
	h := start(t, func(e *Executor) {
		if err := os.MkdirAll(filepath.Join(e.RunDir, "run-old", "home"), 0o700); err != nil {
			t.Fatal(err)
		}
	})
	if _, _, code, err := h.try(t.Context(), "", "exit", "0"); code != 0 || err != nil {
		t.Error(code, err)
	}
	if _, err := os.Stat(filepath.Join(h.RunDir, "run-old")); !os.IsNotExist(err) {
		t.Error("run-old is still there")
	}
	l, err := listen(h.client.Socket)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}
