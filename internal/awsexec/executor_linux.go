package awsexec

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// handshakeTimeout is how long a client may take for its messages.
	handshakeTimeout = 10 * time.Second
	// versionTimeout bounds "aws --version", which is slow the first time.
	versionTimeout = 60 * time.Second
	// outputDelay is how long output may stay open after the CLI ended,
	// held by something it started.
	outputDelay = time.Second
)

// Executor runs the CLI for one client user.
type Executor struct {
	// CLI is the directory the CLI is in; its program is "aws".
	CLI string
	// RunDir holds a directory for each run. Its content is removed at
	// the start.
	RunDir string
	// Peer is the only user whose connections are accepted.
	Peer uint32
	Log  *slog.Logger

	// For tests.
	spec     sandboxSpec // Libraries and MaxABI
	extraEnv []string

	mu      sync.Mutex
	version string
}

// ExecutorMain is "nyyrikkid aws-executor".
func ExecutorMain(args []string) int {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	fs := flag.NewFlagSet("aws-executor", flag.ContinueOnError)
	socket := fs.String("socket", "/run/nyyrikki-aws/executor.sock", "the Unix socket to listen on")
	peer := fs.Uint("peer-uid", 65532, "the only user ID whose connections are accepted")
	cli := fs.String("cli", "/opt/aws-cli", "the directory the AWS CLI is in")
	runDir := fs.String("run-dir", "/run/nyyrikki-aws-runs", "an in-memory directory for the runs' files")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *peer > 1<<32-2 || *peer == uint(os.Getuid()) { //nolint:gosec // never negative on Linux
		log.Error("aws executor: bad arguments; --peer-uid must be another user than the executor's")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	l, err := listen(*socket)
	if err != nil {
		log.Error("aws executor: can't listen", "err", err)
		return 1
	}
	e := &Executor{CLI: *cli, RunDir: *runDir, Peer: uint32(*peer), Log: log}
	if err := e.Serve(ctx, l); err != nil {
		log.Error("aws executor stopped", "err", err)
		return 1
	}
	return 0
}

// listen replaces a socket left by an earlier executor. Any user may
// connect: who is served is decided by the user ID of the connection.
func listen(socket string) (*net.UnixListener, error) {
	if st, err := os.Lstat(socket); err == nil && st.Mode()&os.ModeSocket != 0 {
		if err := os.Remove(socket); err != nil {
			return nil, err
		}
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socket, 0o666); err != nil { //nolint:gosec // see above
		return nil, errors.Join(err, l.Close())
	}
	return l, nil
}

// Serve accepts runs until ctx ends, and returns when the last one has.
func (e *Executor) Serve(ctx context.Context, l *net.UnixListener) error {
	defer l.Close() //nolint:errcheck // closed below in most cases
	// What the CLI leaves behind becomes the executor's to reap.
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("subreaper: %w", err)
	}
	old, err := os.ReadDir(e.RunDir)
	if err != nil {
		return err
	}
	for _, d := range old {
		if err := os.RemoveAll(filepath.Join(e.RunDir, d.Name())); err != nil {
			return err
		}
	}
	defer context.AfterFunc(ctx, func() { l.Close() })() //nolint:errcheck // Accept reports it

	var runs sync.WaitGroup
	defer runs.Wait()
	runs.Go(func() {
		// Ahead of the first run, which would have to wait for it.
		if v, detail := e.cliVersion(ctx); detail == "" {
			e.Log.Info("aws executor ready", "cli", v)
		}
	})
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		runs.Go(func() {
			defer conn.Close() //nolint:errcheck // nothing to do about it
			e.serve(ctx, conn)
		})
	}
}

func (e *Executor) serve(ctx context.Context, conn *net.UnixConn) {
	uid, err := peerUID(conn)
	if err != nil || uid != e.Peer {
		e.Log.Warn("aws executor: refused a connection from another user", "uid", uid)
		return
	}
	deadline := func(d time.Duration) { conn.SetDeadline(time.Now().Add(d)) } //nolint:errcheck // reads and writes report it
	deadline(handshakeTimeout)
	var peer hello
	if err := readJSON(conn, kindHello, &peer); err != nil {
		e.Log.Warn("aws executor: bad hello")
		return
	}
	mine := hello{Protocol: Protocol}
	if peer.Protocol == Protocol {
		mine.CLI, mine.Error = e.cliVersion(ctx)
	}
	deadline(handshakeTimeout)
	if writeJSON(conn, kindHello, mine) != nil || peer.Protocol != Protocol || mine.Error != "" {
		return
	}
	in, timeout, err := readRequest(conn)
	if err != nil {
		// A client that found another version closes without a request.
		if !errors.Is(err, io.EOF) {
			e.Log.Warn("aws executor: bad request")
		}
		return
	}
	conn.SetDeadline(time.Time{}) //nolint:errcheck // reads and writes report it
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	go func() {
		// The client has nothing more to say. When it closes the
		// connection, or speaks, the run is over.
		conn.Read(make([]byte, 1)) //nolint:errcheck // any outcome ends the run
		cancel()
	}()
	var mu sync.Mutex
	out := func(k kind) io.Writer { return &frameWriter{conn: conn, mu: &mu, kind: k, fail: cancel} }
	res := e.run(ctx, in, out(kindStdout), out(kindStderr))
	// First, because output that the client doesn't take holds the lock.
	deadline(handshakeTimeout)
	mu.Lock()
	defer mu.Unlock()
	writeJSON(conn, kindResult, res) //nolint:errcheck // the client may be gone
}

func peerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) //nolint:gosec // a file descriptor
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return cred.Uid, nil
}

// frameWriter sends output in frames. A client that doesn't take it ends
// the run at its deadline.
type frameWriter struct {
	conn net.Conn
	mu   *sync.Mutex // one for both streams
	kind kind
	fail func()
}

func (w *frameWriter) Write(b []byte) (int, error) {
	n := 0
	for n < len(b) {
		c := b[n:min(len(b), n+maxChunk)]
		w.mu.Lock()
		err := writeFrame(w.conn, w.kind, c)
		w.mu.Unlock()
		if err != nil {
			w.fail()
			return n, err
		}
		n += len(c)
	}
	return n, nil
}

var versionRE = regexp.MustCompile(`^aws-cli/(\S+) `)

// cliVersion asks the CLI for its version, in the sandbox, so that it also
// finds out whether there is one. A failure isn't remembered.
func (e *Executor) cliVersion(ctx context.Context) (version, detail string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.version != "" {
		return e.version, ""
	}
	ctx, cancel := context.WithTimeout(ctx, versionTimeout)
	defer cancel()
	out := limited{left: 1 << 10}
	res := e.run(ctx, Request{Argv: []string{"--version"}}, &out, io.Discard)
	m := versionRE.FindSubmatch(out.b)
	switch {
	case res.Error != "":
		return "", res.Error
	case res.Code != 0 || m == nil:
		e.Log.Error("aws executor: the CLI doesn't tell its version", "code", res.Code)
		return "", DetailStart
	}
	e.version = string(m[1])
	return e.version, ""
}

// limited keeps the first bytes and drops the rest.
type limited struct {
	b    []byte
	left int
}

func (l *limited) Write(b []byte) (int, error) {
	n := min(len(b), l.left)
	l.b, l.left = append(l.b, b[:n]...), l.left-n
	return len(b), nil
}

// run runs the CLI once, in a directory and a sandbox of its own, and
// leaves neither files nor processes of its group behind.
func (e *Executor) run(ctx context.Context, r Request, stdout, stderr io.Writer) result {
	failed := func(detail, what string, err error) result {
		e.Log.Error("aws executor: run not started", "detail", detail, "at", what, "err", err)
		return result{Error: detail}
	}
	dir, err := os.MkdirTemp(e.RunDir, "run-")
	if err != nil {
		return failed(DetailStart, "directory", err)
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			e.Log.Error("aws executor: a run's directory is left", "err", err)
		}
	}()
	for _, d := range []string{"home", "tmp"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			return failed(DetailStart, "directory", err)
		}
	}
	// A regular file: the CLI can't open /dev/stdin on a pipe (docs/11
	// M10).
	name := filepath.Join(dir, "stdin")
	if err := os.WriteFile(name, r.Stdin, 0o600); err != nil {
		return failed(DetailStart, "stdin", err)
	}
	stdin, err := os.Open(name) //nolint:gosec // written above
	if err != nil {
		return failed(DetailStart, "stdin", err)
	}
	defer stdin.Close() //nolint:errcheck // only read
	status, statusW, err := os.Pipe()
	if err != nil {
		return failed(DetailStart, "pipe", err)
	}
	defer status.Close() //nolint:errcheck // only read

	spec := e.spec
	spec.Program, spec.CLI, spec.Dir = filepath.Join(e.CLI, "aws"), e.CLI, dir
	spec.Argv = append([]string{spec.Program}, r.Argv...)
	arg, err := json.Marshal(spec)
	if err != nil {
		return failed(DetailStart, "spec", err)
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", sandboxCommand, string(arg)) //nolint:gosec // this program
	cmd.Dir = dir
	cmd.Env = append(childEnv(e.CLI, dir, r), e.extraEnv...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	cmd.ExtraFiles = []*os.File{statusW}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if err := unix.Kill(-cmd.Process.Pid, unix.SIGKILL); !errors.Is(err, unix.ESRCH) {
			return err
		}
		return os.ErrProcessDone
	}
	cmd.WaitDelay = outputDelay
	err = cmd.Start()
	statusW.Close() //nolint:errcheck // the child has it
	if err != nil {
		if ctx.Err() != nil {
			return result{Error: DetailDeadline}
		}
		return failed(DetailStart, "process", err)
	}
	// Ends when the CLI starts, or the child ends without that.
	why, _ := io.ReadAll(io.LimitReader(status, 512)) //nolint:errcheck // empty means started
	err = cmd.Wait()
	e.reap(cmd.Process.Pid)
	var exit *exec.ExitError
	switch {
	case len(why) > 0:
		return failed(DetailSandbox, "sandbox", errors.New(string(why)))
	case ctx.Err() != nil && (cmd.ProcessState == nil || !cmd.ProcessState.Exited()):
		return result{Error: DetailDeadline}
	case cmd.ProcessState == nil, err != nil && !errors.As(err, &exit) && !errors.Is(err, exec.ErrWaitDelay):
		return failed(DetailStart, "wait", err)
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return result{Code: 128 + int(ws.Signal())}
	}
	return result{Code: cmd.ProcessState.ExitCode()}
}

// reap kills what is left of a run's process group and collects it, so that
// neither it nor its zombies outlive the run.
func (e *Executor) reap(group int) {
	unix.Kill(-group, unix.SIGKILL) //nolint:errcheck // usually nothing is left
	for range 200 {
		pid, err := unix.Wait4(-group, nil, unix.WNOHANG, nil)
		switch {
		case errors.Is(err, unix.EINTR), err == nil && pid > 0:
			continue
		case err != nil: // ECHILD: none left
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.Log.Error("aws executor: processes of a run are left")
}

// childEnv is the whole environment of the CLI (docs/11 D4).
func childEnv(cli, dir string, r Request) []string {
	env := []string{
		"HOME=" + filepath.Join(dir, "home"),
		"TMPDIR=" + filepath.Join(dir, "tmp"),
		"PATH=",
		"LANG=C.UTF-8",
		"LD_LIBRARY_PATH=" + cli,
		"AWS_CONFIG_FILE=/dev/null",
		"AWS_SHARED_CREDENTIALS_FILE=/dev/null",
		"AWS_EC2_METADATA_DISABLED=true",
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true",
		"AWS_CLI_AUTO_PROMPT=off",
		"AWS_PAGER=",
	}
	if r.Region != "" {
		env = append(env, "AWS_REGION="+r.Region, "AWS_DEFAULT_REGION="+r.Region)
	}
	if s := r.Session; s != (Session{}) {
		env = append(env, "AWS_ACCESS_KEY_ID="+s.AccessKeyID, "AWS_SECRET_ACCESS_KEY="+s.SecretAccessKey, "AWS_SESSION_TOKEN="+s.Token)
	}
	return env
}
