// Package awstest has fakes of what the AWS runner talks to: STS, and the
// container that runs the CLI. For tests only.
package awstest

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Tuhis/Nyyrikki/internal/awsexec"
	"github.com/Tuhis/Nyyrikki/internal/awstarget/table"
)

// What the fakes and the credential files hold. Every secret has Marker
// in it, and nothing else does.
const (
	Marker    = "FAKESECRET"
	KeyID     = "AKIAFAKEFAKEFAKE1234"
	SecretKey = "base/" + Marker + "/key+00000000000000000"
	WebToken  = "header." + Marker + ".signature"

	Account  = "123456789012"
	Role     = "arn:aws:iam::" + Account + ":role/people/nyyrikki-owner"
	BaseRole = "arn:aws:iam::" + Account + ":role/nyyrikki-base"
)

// AccessKeyFile writes the fake access key as the CLI prints one.
func AccessKeyFile(t testing.TB) string {
	return write(t, `{"AccessKey":{"UserName":"nyyrikki","AccessKeyId":"`+KeyID+`","Status":"Active","SecretAccessKey":"`+SecretKey+`","CreateDate":"2026-12-30T00:00:00+00:00"}}`)
}

// TokenFile writes the fake web identity token.
func TokenFile(t testing.TB) string { return write(t, WebToken+"\n") }

func write(t testing.TB, content string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "credential")
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

// Call is one request STS got.
type Call struct {
	Host   string
	Action string
	Params url.Values
	// KeyID signed the request; empty for an unsigned one. Token is the
	// session token sent with it.
	KeyID, Token string
}

// Answer is what STS says. The zero values are what the call asked for.
type Answer struct {
	ARN, SourceIdentity string
	NoCredentials       bool
	// Session is the one in the answer.
	Session awsexec.Session
	// Status and Code make it an error, with Message.
	Status        int
	Code, Message string
	// Err is a failure to reach it.
	Err error
}

// STS is a fake AWS STS, an http.RoundTripper.
type STS struct {
	// Change changes the answer to a call. Set it before the first.
	Change func(Call, *Answer)

	mu    sync.Mutex
	calls []Call
}

// Client is an HTTP client that reaches nothing but the fake.
func (s *STS) Client() *http.Client { return &http.Client{Transport: s} }

// Calls returns the calls so far.
func (s *STS) Calls() []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Call(nil), s.calls...)
}

var signedBy = regexp.MustCompile(`Credential=([^/]+)/`)

// Session is what the n-th call, from 1, answers with.
func Session(n int) awsexec.Session {
	return awsexec.Session{
		AccessKeyID:     fmt.Sprintf("ASIAFAKE%012d", n),
		SecretAccessKey: fmt.Sprintf("session/%s/key+%010d", Marker, n),
		Token:           fmt.Sprintf("session-token-%s-%010d-%s", Marker, n, strings.Repeat("x", 200)),
	}
}

// RoundTrip answers one call.
func (s *STS) RoundTrip(r *http.Request) (*http.Response, error) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	q, err := url.ParseQuery(string(b))
	if err != nil {
		return nil, err
	}
	c := Call{Host: r.URL.Host, Action: q.Get("Action"), Params: q, Token: r.Header.Get("X-Amz-Security-Token")}
	if m := signedBy.FindStringSubmatch(r.Header.Get("Authorization")); m != nil {
		c.KeyID = m[1]
	}
	s.mu.Lock()
	s.calls = append(s.calls, c)
	n := len(s.calls)
	s.mu.Unlock()
	role := strings.Split(q.Get("RoleArn"), ":")
	name := role[len(role)-1]
	a := Answer{
		ARN:            "arn:aws:sts::" + role[max(0, len(role)-2)] + ":assumed-role/" + name[strings.LastIndex(name, "/")+1:] + "/" + q.Get("RoleSessionName"),
		SourceIdentity: q.Get("SourceIdentity"),
		Session:        Session(n),
	}
	if s.Change != nil {
		s.Change(c, &a)
	}
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	if a.Err != nil {
		return nil, a.Err
	}
	esc := func(v string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(v))
		return b.String()
	}
	body, status := "", http.StatusOK
	if a.Status != 0 {
		status = a.Status
		body = "<ErrorResponse><Error><Type>Sender</Type><Code>" + esc(a.Code) + "</Code><Message>" + esc(a.Message) + "</Message></Error><RequestId>1</RequestId></ErrorResponse>"
	} else {
		k, creds := a.Session, ""
		if !a.NoCredentials {
			creds = "<Credentials><AccessKeyId>" + k.AccessKeyID + "</AccessKeyId><SecretAccessKey>" + k.SecretAccessKey + "</SecretAccessKey><SessionToken>" + k.Token +
				"</SessionToken><Expiration>" + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + "</Expiration></Credentials>"
		}
		body = "<" + c.Action + "Response><" + c.Action + "Result>" + creds + "<AssumedRoleUser><AssumedRoleId>AROA:x</AssumedRoleId><Arn>" + esc(a.ARN) +
			"</Arn></AssumedRoleUser><SourceIdentity>" + esc(a.SourceIdentity) + "</SourceIdentity></" + c.Action + "Result></" + c.Action + "Response>"
	}
	return &http.Response{
		StatusCode: status, Status: http.StatusText(status), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Request: r,
		Header: http.Header{"Content-Type": {"text/xml"}}, Body: io.NopCloser(strings.NewReader(body)),
	}, nil
}

// Run is one run the executor got.
type Run struct {
	Argv      []string
	Stdin     string
	Region    string
	Session   awsexec.Session
	TimeoutMS int64
}

// Executor is a fake executor. It speaks the protocol of docs/11 D14,
// written here a second time, so that a change of it is noticed.
type Executor struct {
	Socket string
	// CLI is the version it says it has, the pinned one at first, and
	// Error what its hello says is wrong.
	CLI, Error string
	// Handle runs a command. ctx ends when the client closes the
	// connection. A failure is an awsexec Detail, or "hang up".
	Handle func(ctx context.Context, r Run, stdout, stderr io.Writer) (code int, failure string)

	mu   sync.Mutex
	runs []Run
}

// NewExecutor starts an executor whose commands do nothing and succeed.
// Change its fields before the first run.
func NewExecutor(t testing.TB) *Executor {
	t.Helper()
	tb, err := table.Load()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "ax") // short: a socket's path has a limit
	if err != nil {
		t.Fatal(err)
	}
	e := &Executor{Socket: filepath.Join(dir, "s"), CLI: tb.Version}
	l, err := net.Listen("unix", e.Socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close(); _ = os.RemoveAll(dir) })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go e.serve(conn)
		}
	}()
	return e
}

// Runs returns the runs so far.
func (e *Executor) Runs() []Run {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Run(nil), e.runs...)
}

func (e *Executor) serve(conn net.Conn) {
	defer conn.Close() //nolint:errcheck // a test's
	if _, err := read(conn, 1); err != nil {
		return
	}
	h, _ := json.Marshal(map[string]any{"protocol": 1, "cli": e.CLI, "error": e.Error})
	if send(conn, 1, h) != nil {
		return
	}
	b, err := read(conn, 2)
	if err != nil {
		return
	}
	var in struct {
		Argv      []string        `json:"argv"`
		Region    string          `json:"region"`
		Session   awsexec.Session `json:"session"`
		TimeoutMS int64           `json:"timeout_ms"`
	}
	if json.Unmarshal(b, &in) != nil {
		return
	}
	stdin, err := read(conn, 3)
	if err != nil {
		return
	}
	r := Run{Argv: in.Argv, Stdin: string(stdin), Region: in.Region, Session: in.Session, TimeoutMS: in.TimeoutMS}
	e.mu.Lock()
	e.runs = append(e.runs, r)
	e.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, _ = conn.Read(make([]byte, 1))
		cancel()
	}()
	code, failure := 0, ""
	if e.Handle != nil {
		code, failure = e.Handle(ctx, r, stream{conn, 4}, stream{conn, 5})
	}
	switch failure {
	case "":
		_ = send(conn, 6, fmt.Appendf(nil, `{"code":%d}`, code))
	case "hang up":
	default:
		_ = send(conn, 6, fmt.Appendf(nil, `{"error":%q}`, failure))
	}
}

type stream struct {
	conn net.Conn
	kind byte
}

func (s stream) Write(p []byte) (int, error) {
	for n := 0; n < len(p); n += 32 << 10 {
		if err := send(s.conn, s.kind, p[n:min(len(p), n+32<<10)]); err != nil {
			return n, err
		}
	}
	return len(p), nil
}

func send(w io.Writer, kind byte, b []byte) error {
	m := binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(b))) //nolint:gosec // small
	_, err := w.Write(append(m, b...))
	return err
}

func read(r io.Reader, kind byte) ([]byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	if h[0] != kind {
		return nil, fmt.Errorf("message %d, not %d", h[0], kind)
	}
	b := make([]byte, binary.BigEndian.Uint32(h[1:]))
	_, err := io.ReadFull(r, b)
	return b, err
}
