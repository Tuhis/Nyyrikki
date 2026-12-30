package awsexec

import (
	"cmp"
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
	"strings"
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
	// outputDelay is how long the last output may take after the run's
	// context ended.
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
	spec         sandboxSpec // Libraries and MaxABI
	extraEnv     []string
	versionLimit time.Duration // instead of versionTimeout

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
	// A client that doesn't take the output can't hold up the end of the run.
	context.AfterFunc(ctx, func() { conn.SetWriteDeadline(time.Now().Add(outputDelay)) }) //nolint:errcheck // writes report it
	out := &output{conn: conn, fail: cancel}
	res := e.run(ctx, in, frameWriter{out, kindStdout}, frameWriter{out, kindStderr})
	if out.broken { // perhaps in the middle of a message
		return
	}
	deadline(handshakeTimeout)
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

// output is the connection while a run writes to it. A write that fails
// ends the run.
type output struct {
	conn   net.Conn
	fail   func()
	mu     sync.Mutex // one for both streams
	broken bool
}

type frameWriter struct {
	*output
	kind kind
}

func (w frameWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for n < len(b) {
		c := b[n:min(len(b), n+maxChunk)]
		if err := writeFrame(w.conn, w.kind, c); err != nil {
			w.broken = true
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
	runCtx, cancel := context.WithTimeout(ctx, cmp.Or(e.versionLimit, versionTimeout))
	defer cancel()
	out := limited{left: 1 << 10}
	res := e.run(runCtx, Request{Argv: []string{"--version"}}, &out, io.Discard)
	m := versionRE.FindSubmatch(out.b)
	switch {
	case res.Error == DetailDeadline && ctx.Err() == nil:
		// Every other error is in the log already.
		e.Log.Error("aws executor: the CLI didn't tell its version in time")
		return "", res.Error
	case res.Error != "":
		return "", res.Error
	case *res.Code != 0 || m == nil:
		e.Log.Error("aws executor: the CLI doesn't tell its version", "code", *res.Code)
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
	outR, outW, err := os.Pipe()
	if err != nil {
		statusW.Close() //nolint:errcheck // unused
		return failed(DetailStart, "pipe", err)
	}
	defer outR.Close() //nolint:errcheck // only read
	errR, errW, err := os.Pipe()
	if err != nil {
		statusW.Close() //nolint:errcheck // unused
		outW.Close()    //nolint:errcheck // unused
		return failed(DetailStart, "pipe", err)
	}
	defer errR.Close() //nolint:errcheck // only read
	closeW := func() {
		for _, f := range []*os.File{statusW, outW, errW} {
			f.Close() //nolint:errcheck // the child has them
		}
	}

	spec := e.spec
	spec.Program, spec.CLI, spec.Dir = filepath.Join(e.CLI, "aws"), e.CLI, dir
	arg, err := json.Marshal(spec)
	if err != nil {
		closeW()
		return failed(DetailStart, "spec", err)
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", append([]string{sandboxCommand, string(arg)}, r.Argv...)...) //nolint:gosec // this program
	cmd.Dir = dir
	cmd.Env = append(childEnv(e.CLI, dir, r), e.extraEnv...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, outW, errW
	cmd.ExtraFiles = []*os.File{statusW}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if err := unix.Kill(-cmd.Process.Pid, unix.SIGKILL); !errors.Is(err, unix.ESRCH) {
			return err
		}
		return os.ErrProcessDone
	}
	err = cmd.Start()
	closeW()
	if err != nil {
		if ctx.Err() != nil {
			return result{Error: DetailDeadline}
		}
		return failed(DetailStart, "process", err)
	}
	// Copied here and not by os/exec, which would cut the output short when
	// the client is slow, or wait for the client without a limit.
	defer context.AfterFunc(ctx, func() {
		t := time.Now().Add(outputDelay)
		outR.SetReadDeadline(t) //nolint:errcheck // a pipe has deadlines
		errR.SetReadDeadline(t) //nolint:errcheck // as above
	})()
	var copies sync.WaitGroup
	var outErr, errErr error
	copies.Go(func() { _, outErr = io.Copy(stdout, outR) })
	copies.Go(func() { _, errErr = io.Copy(stderr, errR) })

	// Ends when the CLI starts, or the child ends without that.
	said, _ := io.ReadAll(io.LimitReader(status, 512)) //nolint:errcheck // judged by its content
	why, ok := strings.CutPrefix(string(said), confined)
	err = cmd.Wait()
	// Closes what the CLI left open, so that the copies end.
	e.reap(cmd.Process.Pid)
	copies.Wait()
	if cmd.ProcessState == nil {
		return failed(DetailStart, "wait", err)
	}
	ws, _ := cmd.ProcessState.Sys().(syscall.WaitStatus)
	switch {
	case ctx.Err() != nil && (!ok || ws.Signaled()), outErr != nil, errErr != nil:
		// The output ends early only with the run's context.
		return result{Error: DetailDeadline}
	case !ok:
		return failed(DetailSandbox, "sandbox", fmt.Errorf("%s: %s", cmd.ProcessState, why))
	case why != "":
		return failed(DetailStart, "exec", errors.New(why))
	case ws.Signaled():
		return exited(128 + int(ws.Signal()))
	}
	return exited(cmd.ProcessState.ExitCode())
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
