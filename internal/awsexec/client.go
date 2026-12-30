package awsexec

import (
	"context"
	"errors"
	"io"
	"net"
	"time"
)

// Client runs commands in the executor.
type Client struct {
	// Socket is the executor's Unix socket.
	Socket string
	// CLI is the version the argument table is for. An executor with
	// another one is refused.
	CLI string
}

// Run runs one command and returns its exit code. Output goes to stdout and
// stderr as it comes; an error from either ends the run. ctx must have a
// deadline, which the executor enforces too; when ctx ends, so does the run,
// and the error is its cause. Every other error is an *Error.
func (c Client) Run(ctx context.Context, r Request, stdout, stderr io.Writer) (int, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0, &Error{DetailDeadline}
	}
	fail := func(detail string) (int, error) {
		if ctx.Err() != nil {
			return 0, context.Cause(ctx)
		}
		return 0, &Error{detail}
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return fail(DetailExecutor)
	}
	defer conn.Close() //nolint:errcheck // nothing to do about it
	// Closing the connection is what ends the run.
	defer context.AfterFunc(ctx, func() { conn.Close() })() //nolint:errcheck // as above

	var peer hello
	if writeJSON(conn, kindHello, hello{Protocol: Protocol}) != nil || readJSON(conn, kindHello, &peer) != nil {
		return fail(DetailExecutor)
	}
	switch {
	case peer.Protocol != Protocol:
		return fail(DetailVersion)
	case peer.Error == DetailSandbox:
		return fail(DetailSandbox)
	case peer.Error != "":
		return fail(DetailStart)
	case c.CLI == "" || peer.CLI != c.CLI:
		return fail(DetailVersion)
	}
	left := time.Until(deadline).Milliseconds()
	if left <= 0 {
		<-ctx.Done()
		return 0, context.Cause(ctx)
	}
	in := request{Argv: r.Argv, Region: r.Region, Session: r.Session, TimeoutMS: left}
	if writeJSON(conn, kindRequest, in) != nil || writeFrame(conn, kindStdin, r.Stdin) != nil {
		return fail(DetailExecutor)
	}
	for {
		k, body, err := readFrame(conn, kindStdout, kindStderr, kindResult)
		if err != nil {
			return fail(DetailExecutor)
		}
		switch k {
		case kindStdout:
			_, err = stdout.Write(body)
		case kindStderr:
			_, err = stderr.Write(body)
		default:
			var res result
			if decode(body, &res) != nil || res.Error == "" && res.Code == nil {
				return fail(DetailExecutor)
			}
			switch res.Error {
			case "":
				// Ended by itself, even if ctx has ended since.
				return *res.Code, nil
			case DetailSandbox, DetailStart, DetailDeadline:
				return fail(res.Error)
			}
			return fail(DetailExecutor)
		}
		if err != nil {
			return 0, errors.Join(&Error{DetailExecutor}, err)
		}
	}
}
