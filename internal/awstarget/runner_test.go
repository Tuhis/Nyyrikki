package awstarget

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Tuhis/Nyyrikki/internal/approval"
	"github.com/Tuhis/Nyyrikki/internal/audit"
	"github.com/Tuhis/Nyyrikki/internal/awsexec"
	"github.com/Tuhis/Nyyrikki/internal/awstarget/awstest"
	"github.com/Tuhis/Nyyrikki/internal/codes"
	"github.com/Tuhis/Nyyrikki/internal/decision"
	"github.com/Tuhis/Nyyrikki/internal/decision/decisiontest"
	"github.com/Tuhis/Nyyrikki/internal/target"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// memAudit keeps audit records; it fails for the kind in fail.
type memAudit struct {
	mu   sync.Mutex
	recs []audit.Record
	fail string
}

func (m *memAudit) Append(_ context.Context, r audit.Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.Kind == m.fail {
		return io.ErrClosedPipe
	}
	m.recs = append(m.recs, r)
	return nil
}

func (m *memAudit) all() []audit.Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.recs)
}

const testTarget = "aws-prod"

type env struct {
	*Runner
	sts   *awstest.STS
	exec  *awstest.Executor
	audit *memAudit
	log   *syncBuffer
}

func newEnv(t *testing.T, change func(*RunnerConfig)) *env {
	t.Helper()
	e := &env{sts: &awstest.STS{}, exec: awstest.NewExecutor(t), audit: &memAudit{}, log: &syncBuffer{}}
	cfg := RunnerConfig{
		Targets: map[string]Target{testTarget: {
			Name: testTarget, Regions: regions, HumanRoles: map[string]string{"owner": awstest.Role, "other": "arn:aws:iam::" + awstest.Account + ":role/other"},
			Credentials: Credentials{RoleARN: awstest.BaseRole, TokenFile: awstest.TokenFile(t)},
		}},
		Limits: Limits{DefaultTimeout: 10 * time.Second, MaxTimeout: 2 * time.Hour, MaxOutput: 1 << 20},
		Socket: e.exec.Socket, MaxConcurrent: 4, Audit: e.audit, HTTPClient: e.sts.Client(),
		Logger: slog.New(slog.NewTextHandler(e.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	if change != nil {
		change(&cfg)
	}
	r, err := NewRunner(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.Runner = r
	t.Cleanup(func() {
		// docs/11 G4: whatever a test did, no credential got out.
		recs, _ := json.Marshal(e.audit.all())
		for what, s := range map[string]string{"log": e.log.String(), "audit": string(recs)} {
			if strings.Contains(s, awstest.Marker) {
				t.Errorf("the %s has a credential: %s", what, s)
			}
		}
	})
	return e
}

func withKey(t *testing.T) func(*RunnerConfig) {
	return func(c *RunnerConfig) {
		x := c.Targets[testTarget]
		x.Credentials = Credentials{AccessKeyFile: awstest.AccessKeyFile(t)}
		c.Targets[testTarget] = x
	}
}

func spec(req *Request) decisiontest.Spec {
	return decisiontest.Spec{
		RunID: "run_01TEST", Target: testTarget, RunAs: approval.Identity{User: awstest.Role},
		Digest: req.Digest(testTarget, awstest.Role), CoveredBy: codes.CoveredOneOff, ApprovalID: "apr_01TEST",
		Human: "owner", AgentKey: "agent-key", ClientID: "nyyrikki-cli",
	}
}

func list(t *testing.T) *Request { return mustParse(t, "", "sqs", "list-queues") }

func (e *env) run(t *testing.T, req *Request) (*target.Result, error) {
	t.Helper()
	res, err := e.Run(t.Context(), decisiontest.Grant(t.Context(), spec(req)), req, 0)
	if err != nil && strings.Contains(err.Error(), awstest.Marker) {
		t.Errorf("the error has a credential: %v", err)
	}
	return res, err
}

func want(t *testing.T, err error, code codes.Code, detail string) {
	t.Helper()
	if err == nil || codes.Of(err) != code || codes.DetailOf(err) != detail {
		t.Fatalf("got %v (%s), want %s %s", err, codes.DetailOf(err), code, detail)
	}
}

// kinds are the audit records as "kind detail".
func (e *env) kinds() []string {
	var out []string
	for _, r := range e.audit.all() {
		out = append(out, strings.TrimSpace(r.Kind+" "+r.Detail))
	}
	return out
}

func (e *env) wantKinds(t *testing.T, kinds ...string) {
	t.Helper()
	if got := e.kinds(); !slices.Equal(got, kinds) {
		t.Fatalf("audit %q, want %q", got, kinds)
	}
}

// docs/11 G6: the session is of the human's role, with the source identity
// and the session name; the CLI gets that session and the request as sent.
func TestRunFederated(t *testing.T) {
	e := newEnv(t, nil)
	e.exec.Handle = func(_ context.Context, _ awstest.Run, stdout, stderr io.Writer) (int, string) {
		io.WriteString(stdout, "out\xff")
		io.WriteString(stderr, "err")
		return 3, ""
	}
	req := mustParse(t, `{"QueueUrl":"q"}`, "sqs", "send-message", "--cli-input-json", "file:///dev/stdin", "--message-body", "x", "--region", "us-east-1")
	res, err := e.run(t, req)
	if err != nil || res.ExitCode != 3 || string(res.Stdout) != "out\xff" || string(res.Stderr) != "err" || res.StdoutTruncated {
		t.Fatalf("%+v, %v", res, err)
	}
	c := e.sts.Calls()
	if len(c) != 2 {
		t.Fatalf("%d calls", len(c))
	}
	for i, w := range []map[string]string{
		{"Action": "AssumeRoleWithWebIdentity", "RoleArn": awstest.BaseRole, "RoleSessionName": "nyyrikki-run_01TEST", "WebIdentityToken": awstest.WebToken, "DurationSeconds": "900"},
		{"Action": "AssumeRole", "RoleArn": awstest.Role, "RoleSessionName": "nyyrikki-run_01TEST", "SourceIdentity": "owner", "DurationSeconds": "900"},
	} {
		// The target's first region, not the request's.
		if c[i].Host != "sts.eu-north-1.amazonaws.com" {
			t.Errorf("call %d went to %s", i, c[i].Host)
		}
		if c[i].Params.Del("Version"); len(c[i].Params) != len(w) {
			t.Errorf("call %d: %v", i, c[i].Params)
		}
		for k, v := range w {
			if c[i].Params.Get(k) != v {
				t.Errorf("call %d: %s = %q", i, k, c[i].Params.Get(k))
			}
		}
	}
	if b := awstest.Session(1); c[0].KeyID != "" || c[1].KeyID != b.AccessKeyID || c[1].Token != b.Token {
		t.Errorf("signed by %q and %q", c[0].KeyID, c[1].KeyID)
	}
	runs := e.exec.Runs()
	if len(runs) != 1 || !slices.Equal(runs[0].Argv, req.Argv()) || runs[0].Stdin != string(req.Stdin()) || runs[0].Region != "us-east-1" ||
		runs[0].Session != awstest.Session(2) || runs[0].TimeoutMS > 10_000 || runs[0].TimeoutMS < 5_000 {
		t.Fatalf("runs %d", len(runs))
	}
	e.wantKinds(t, codes.KindRunStarted, codes.KindRunFinished)
	fin := e.audit.all()[1]
	if *fin.ExitCode != 3 || fin.StdoutBytes != 4 || fin.StderrBytes != 3 || fin.RunAs.User != awstest.Role || fin.Human != "owner" ||
		fin.RunID != "run_01TEST" || fin.ApprovalID != "apr_01TEST" || fin.Request.Region != "us-east-1" || fin.Request.Argv[0] != "sqs" && fin.Request.Argv[0] != "aws" {
		t.Errorf("%+v", fin)
	}
}

func TestRunAccessKey(t *testing.T) {
	e := newEnv(t, withKey(t))
	if _, err := e.run(t, list(t)); err != nil {
		t.Fatal(err)
	}
	c := e.sts.Calls()
	if len(c) != 1 || c[0].Action != "AssumeRole" || c[0].KeyID != awstest.KeyID || c[0].Token != "" || c[0].Params.Get("SourceIdentity") != "owner" {
		t.Fatalf("%d calls", len(c))
	}
}

// Nothing in the environment moves the calls or changes who makes them.
func TestSTSIgnoresEnvironment(t *testing.T) {
	for k, v := range map[string]string{
		"AWS_ENDPOINT_URL": "https://evil.example", "AWS_ENDPOINT_URL_STS": "https://evil.example", "AWS_REGION": "us-west-2", "AWS_PROFILE": "evil",
		"AWS_ACCESS_KEY_ID": "AKIAEVIL", "AWS_SECRET_ACCESS_KEY": "evil", "AWS_USE_FIPS_ENDPOINT": "true", "HTTPS_PROXY": "http://evil.example",
	} {
		t.Setenv(k, v)
	}
	e := newEnv(t, withKey(t))
	if _, err := e.run(t, list(t)); err != nil {
		t.Fatal(err)
	}
	if c := e.sts.Calls(); len(c) != 1 || c[0].Host != "sts.eu-north-1.amazonaws.com" || c[0].KeyID != awstest.KeyID {
		t.Fatalf("called %s", c[0].Host)
	}
	tr := newHTTPClient()
	if tr.Transport.(*http.Transport).Proxy != nil {
		t.Error("a proxy is taken from the environment")
	}
	if tr.CheckRedirect(nil, nil) == nil {
		t.Error("redirects are followed")
	}
}

// docs/11 OD3, M16: the shortest session that covers the run.
func TestSessionSeconds(t *testing.T) {
	for limit, sec := range map[time.Duration]int32{
		time.Second: 900, 14 * time.Minute: 900, 14*time.Minute + time.Millisecond: 901, 30 * time.Minute: 1860, maxRun: 3600, 3 * time.Hour: 3600,
	} {
		if got := sessionSeconds(limit); got != sec {
			t.Errorf("%s: %d, want %d", limit, got, sec)
		}
	}
	// A run never outlives its session, whatever is configured.
	e := newEnv(t, nil)
	req := list(t)
	if _, err := e.Run(t.Context(), decisiontest.Grant(t.Context(), spec(req)), req, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	if ms := e.exec.Runs()[0].TimeoutMS; ms > maxRun.Milliseconds() || ms < maxRun.Milliseconds()-60_000 {
		t.Errorf("the run may last %d ms", ms)
	}
	if d := e.sts.Calls()[1].Params.Get("DurationSeconds"); d != "3600" {
		t.Errorf("a session of %s s", d)
	}
}

// docs/11 G6, G8: every way of not getting the right session is a refusal,
// audited, and nothing reaches the executor.
func TestNoSession(t *testing.T) {
	base := func(f func(*awstest.Answer)) func(awstest.Call, *awstest.Answer) {
		return func(c awstest.Call, a *awstest.Answer) {
			if c.Action == "AssumeRoleWithWebIdentity" {
				f(a)
			}
		}
	}
	human := func(f func(*awstest.Answer)) func(awstest.Call, *awstest.Answer) {
		return func(c awstest.Call, a *awstest.Answer) {
			if c.Action == "AssumeRole" {
				f(a)
			}
		}
	}
	// AWS repeats what it was sent.
	denied := func(sent string) func(*awstest.Answer) {
		return func(a *awstest.Answer) { a.Status, a.Code, a.Message = 403, "AccessDenied", "not authorized "+sent }
	}
	const arn = "arn:aws:sts::" + awstest.Account + ":assumed-role/nyyrikki-owner/"
	for name, tc := range map[string]struct {
		change func(awstest.Call, *awstest.Answer)
		detail string
	}{
		"base refused":     {base(denied(awstest.WebToken)), DetailSTSDenied},
		"human refused":    {human(denied(awstest.WebToken + awstest.Session(1).Token + awstest.Session(1).SecretAccessKey)), DetailSTSDenied},
		"unreachable":      {base(func(a *awstest.Answer) { a.Err = errors.New("no route to host") }), DetailSTSUnavailable},
		"broken":           {human(func(a *awstest.Answer) { a.Status, a.Code = 500, "InternalFailure" }), DetailSTSUnavailable},
		"throttled":        {human(func(a *awstest.Answer) { a.Status, a.Code = 400, "Throttling" }), DetailSTSUnavailable},
		"another base":     {base(func(a *awstest.Answer) { a.ARN = strings.Replace(a.ARN, "nyyrikki-base", "admin", 1) }), DetailSTSMismatch},
		"another role":     {human(func(a *awstest.Answer) { a.ARN = strings.Replace(a.ARN, "nyyrikki-owner", "admin", 1) }), DetailSTSMismatch},
		"another account":  {human(func(a *awstest.Answer) { a.ARN = strings.Replace(a.ARN, awstest.Account, "999999999999", 1) }), DetailSTSMismatch},
		"another session":  {human(func(a *awstest.Answer) { a.ARN = arn + "nyyrikki-run_02" }), DetailSTSMismatch},
		"no role":          {human(func(a *awstest.Answer) { a.ARN = "" }), DetailSTSMismatch},
		"another human":    {human(func(a *awstest.Answer) { a.SourceIdentity = "other" }), DetailSTSMismatch},
		"no human":         {human(func(a *awstest.Answer) { a.SourceIdentity = "" }), DetailSTSMismatch},
		"no credentials":   {human(func(a *awstest.Answer) { a.NoCredentials = true }), DetailSTSMismatch},
		"no key ID":        {human(func(a *awstest.Answer) { a.Session.AccessKeyID = "" }), DetailSTSMismatch},
		"no secret key":    {human(func(a *awstest.Answer) { a.Session.SecretAccessKey = "" }), DetailSTSMismatch},
		"no token":         {human(func(a *awstest.Answer) { a.Session.Token = "" }), DetailSTSMismatch},
		"no base session":  {base(func(a *awstest.Answer) { a.NoCredentials = true }), DetailSTSMismatch},
		"a mangled answer": {human(func(a *awstest.Answer) { a.Status, a.Code = 302, "" }), DetailSTSUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, nil)
			e.sts.Change = tc.change
			res, err := e.run(t, list(t))
			want(t, err, codes.Unavailable, tc.detail)
			if res != nil || len(e.exec.Runs()) != 0 {
				t.Error("something ran")
			}
			if strings.Contains(err.Error(), "not authorized") {
				t.Errorf("AWS's text reached the agent: %v", err)
			}
			if name == "base refused" && !strings.Contains(e.log.String(), "not authorized") {
				t.Errorf("the log doesn't say why: %s", e.log.String())
			}
			e.wantKinds(t, codes.KindDependencyFailed+" "+tc.detail)
			if r := e.audit.all()[0]; r.Decision != codes.Deny || r.Code != string(codes.Unavailable) {
				t.Errorf("%+v", r)
			}
		})
	}
}

// The files are read on each use, and one that isn't right is a refusal
// that says nothing of what it holds.
func TestCredentialFiles(t *testing.T) {
	good := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	key, token := good(awstest.AccessKeyFile(t)), good(awstest.TokenFile(t))
	for name, tc := range map[string]struct {
		key     bool
		content string
	}{
		"empty key":      {true, ""},
		"not JSON":       {true, awstest.SecretKey},
		"flat key":       {true, `{"AccessKeyId":"` + awstest.KeyID + `","SecretAccessKey":"` + awstest.SecretKey + `"}`},
		"no secret":      {true, strings.Replace(key, awstest.SecretKey, "", 1)},
		"a newline":      {true, strings.Replace(key, awstest.SecretKey, awstest.SecretKey+`\n`, 1)},
		"a large key":    {true, key + strings.Repeat(" ", maxCredentialFile)},
		"empty token":    {false, "\n"},
		"not a JWT":      {false, awstest.Marker},
		"two tokens":     {false, token + token},
		"a large token":  {false, token + strings.Repeat("\n", maxCredentialFile)},
		"no such file":   {true, "-"},
		"no such file 2": {false, "-"},
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "c")
			ok := token
			if tc.key {
				ok = key
			}
			put := func(s string) {
				if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			put(ok)
			e := newEnv(t, func(c *RunnerConfig) {
				x := c.Targets[testTarget]
				x.Credentials.TokenFile = file
				if tc.key {
					x.Credentials = Credentials{AccessKeyFile: file}
				}
				c.Targets[testTarget] = x
			})
			if bad := e.CheckCredentials(); len(bad) != 0 {
				t.Fatal(bad)
			}
			if _, err := e.run(t, list(t)); err != nil {
				t.Fatal(err)
			}
			calls := len(e.sts.Calls())
			if tc.content == "-" {
				os.Remove(file)
			} else {
				put(tc.content)
			}
			if bad := e.CheckCredentials(); bad[testTarget] == nil || strings.Contains(bad[testTarget].Error(), awstest.Marker) {
				t.Errorf("check: %v", bad)
			}
			_, err := e.run(t, list(t))
			want(t, err, codes.Unavailable, DetailCredentialFile)
			if len(e.sts.Calls()) != calls || len(e.exec.Runs()) != 1 {
				t.Error("AWS was called")
			}
		})
	}
}

// docs/11 G8: the executor's failures.
func TestExecutorFails(t *testing.T) {
	const started = codes.KindRunStarted
	fails := func(failure string) func(*env) {
		return func(e *env) {
			e.exec.Handle = func(_ context.Context, _ awstest.Run, stdout, _ io.Writer) (int, string) {
				if failure == "hang up" {
					io.WriteString(stdout, "half")
				}
				return 0, failure
			}
		}
	}
	for name, tc := range map[string]struct {
		change func(*env)
		detail string
		ran    bool // it can't be ruled out
	}{
		"missing":         {func(e *env) { e.Runner.exec.Socket += "x" }, awsexec.DetailExecutor, true},
		"hangs up":        {fails("hang up"), awsexec.DetailExecutor, true},
		"another version": {func(e *env) { e.exec.CLI = "2.0.0" }, awsexec.DetailVersion, false},
		"no Landlock":     {func(e *env) { e.exec.Error = awsexec.DetailSandbox }, awsexec.DetailSandbox, false},
		"not confined":    {fails(awsexec.DetailSandbox), awsexec.DetailSandbox, false},
		"not started":     {fails(awsexec.DetailStart), awsexec.DetailStart, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			tc.change(e)
			res, err := e.run(t, list(t))
			want(t, err, codes.Unavailable, tc.detail)
			if tc.ran != strings.Contains(err.Error(), "may have run") || tc.ran == strings.Contains(err.Error(), "nothing was run") {
				t.Errorf("%v", err)
			}
			if tc.ran != (res != nil) {
				t.Errorf("result %+v", res)
			}
			if name == "hangs up" && (string(res.Stdout) != "half" || res.ExitCode != -1) {
				t.Errorf("result %+v", res)
			}
			kind := codes.KindDependencyFailed
			if tc.ran {
				kind = codes.KindRunFinished
			}
			e.wantKinds(t, started, kind+" "+tc.detail)
		})
	}
}

// docs/11 G4, D9: an output with the run's session is withheld, wherever
// it is and however it is split.
func TestCredentialInOutput(t *testing.T) {
	pieces := func(n int, s string) (out []string) {
		for len(s) > n {
			out, s = append(out, s[:n]), s[n:]
		}
		return append(out, s)
	}
	s := awstest.Session(2)
	for name, tc := range map[string]struct {
		stdout, stderr []string
		cut            bool
	}{
		"secret key":        {stdout: []string{"a " + s.SecretAccessKey + " b"}},
		"token on stderr":   {stderr: []string{"x" + s.Token}},
		"in two pieces":     {stdout: []string{"a" + s.Token[:100], s.Token[100:] + "b"}},
		"byte by byte":      {stdout: pieces(1, "aa"+s.SecretAccessKey+"bb")},
		"beyond the limit":  {stdout: []string{strings.Repeat("x", 2<<20), s.Token}},
		"across the limit":  {stdout: []string{strings.Repeat("x", 1<<20-50) + s.Token}},
		"in a run cut late": {stdout: []string{s.Token}, cut: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			e.exec.Handle = func(run context.Context, _ awstest.Run, stdout, stderr io.Writer) (int, string) {
				for _, p := range tc.stdout {
					io.WriteString(stdout, p)
				}
				for _, p := range tc.stderr {
					io.WriteString(stderr, p)
				}
				if tc.cut {
					time.AfterFunc(300*time.Millisecond, cancel)
					<-run.Done()
				}
				return 0, ""
			}
			req := list(t)
			res, err := e.Run(t.Context(), decisiontest.Grant(ctx, spec(req)), req, 0)
			want(t, err, codes.Internal, DetailCredentialInOutput)
			if res != nil || strings.Contains(err.Error(), awstest.Marker) {
				t.Fatalf("%+v, %v", res, err)
			}
			kind := codes.KindRunFinished
			if tc.cut {
				kind = codes.KindRunCut
			}
			e.wantKinds(t, codes.KindRunStarted, kind+" "+DetailCredentialInOutput)
		})
	}
	// Close, but not it: returned as it is.
	e := newEnv(t, nil)
	near := s.SecretAccessKey[:len(s.SecretAccessKey)-1] + "_" + s.Token[1:]
	e.exec.Handle = func(_ context.Context, _ awstest.Run, stdout, _ io.Writer) (int, string) {
		for _, p := range pieces(7, near) {
			io.WriteString(stdout, p)
		}
		return 0, ""
	}
	if res, err := e.run(t, list(t)); err != nil || string(res.Stdout) != near {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestOutputLimit(t *testing.T) {
	e := newEnv(t, func(c *RunnerConfig) { c.Limits.MaxOutput = 10 })
	e.exec.Handle = func(_ context.Context, _ awstest.Run, stdout, stderr io.Writer) (int, string) {
		io.WriteString(stdout, "0123456789ab")
		io.WriteString(stderr, "0123456789")
		return 0, ""
	}
	res, err := e.run(t, list(t))
	if err != nil || string(res.Stdout) != "0123456789" || !res.StdoutTruncated || res.StderrTruncated || e.audit.all()[1].StdoutBytes != 12 {
		t.Fatalf("%+v %v", res, err)
	}
}

// block makes commands run until the client goes away, and say so.
func block(e *env) (started, ended chan string) {
	started, ended = make(chan string, 50), make(chan string, 50)
	e.exec.Handle = func(ctx context.Context, r awstest.Run, stdout, _ io.Writer) (int, string) {
		io.WriteString(stdout, "partial")
		started <- strings.Join(r.Argv, " ")
		<-ctx.Done()
		ended <- strings.Join(r.Argv, " ")
		return 0, "hang up"
	}
	return started, ended
}

func recv(t *testing.T, c chan string) string {
	t.Helper()
	select {
	case s := <-c:
		return s
	case <-time.After(20 * time.Second):
		t.Fatal("nothing happened")
		return ""
	}
}

// docs/11 D10: each end of what covers a run ends the run.
func TestCut(t *testing.T) {
	for name, tc := range map[string]struct {
		notAfter, timeout time.Duration
		end               error
		detail            string
	}{
		"end now":    {end: decision.ErrEndedByApprover, detail: decision.DetailEndedByApprover},
		"cover ends": {end: context.Canceled, detail: DetailGrantEnded},
		"expiry":     {notAfter: time.Second, detail: DetailGrantExpired},
		"time limit": {timeout: time.Second, detail: DetailTimeout},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, nil)
			started, ended := block(e)
			req := list(t)
			s := spec(req)
			if tc.notAfter > 0 {
				s.NotAfter = time.Now().Add(tc.notAfter)
			}
			g := decisiontest.Grant(t.Context(), s)
			go func() {
				if tc.end != nil {
					<-started
					time.Sleep(100 * time.Millisecond) // for the output
					decisiontest.End(g, tc.end)
				}
			}()
			res, err := e.Run(t.Context(), g, req, tc.timeout)
			want(t, err, codes.Expired, tc.detail)
			if string(res.Stdout) != "partial" || res.ExitCode != -1 {
				t.Errorf("%+v", res)
			}
			recv(t, ended)
			e.wantKinds(t, codes.KindRunStarted, codes.KindRunCut+" "+tc.detail)
		})
	}
}

// The executor's own deadline can come just before the runner's.
func TestExecutorDeadline(t *testing.T) {
	e := newEnv(t, func(c *RunnerConfig) { c.Limits.DefaultTimeout = 2 * time.Second })
	e.exec.Handle = func(_ context.Context, r awstest.Run, _, _ io.Writer) (int, string) {
		time.Sleep(time.Duration(r.TimeoutMS)*time.Millisecond - 200*time.Millisecond)
		return 0, awsexec.DetailDeadline
	}
	_, err := e.run(t, list(t))
	want(t, err, codes.Expired, DetailTimeout)
}

// An executor that is stopped ends its runs with the same detail, long
// before the time is up: that isn't the time limit, nor the expiry of an
// elevation that is still live (review of #106).
func TestExecutorStops(t *testing.T) {
	for name, notAfter := range map[string]time.Duration{"one-off": 0, "elevation": 8 * time.Second} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			e.exec.Handle = func(context.Context, awstest.Run, io.Writer, io.Writer) (int, string) {
				return 0, awsexec.DetailDeadline
			}
			req := list(t)
			s := spec(req)
			if notAfter > 0 {
				s.NotAfter = time.Now().Add(notAfter)
			}
			_, err := e.Run(t.Context(), decisiontest.Grant(t.Context(), s), req, 0)
			want(t, err, codes.Unavailable, awsexec.DetailExecutor)
			if !strings.Contains(err.Error(), "may have run") {
				t.Error(err)
			}
			e.wantKinds(t, codes.KindRunStarted, codes.KindRunFinished+" "+awsexec.DetailExecutor)
		})
	}
}

// What covers a run can end while STS answers: that is the reason then,
// not STS.
func TestCutDuringSTS(t *testing.T) {
	e := newEnv(t, nil)
	req := list(t)
	g := decisiontest.Grant(t.Context(), spec(req))
	e.sts.Change = func(c awstest.Call, _ *awstest.Answer) {
		if c.Action == "AssumeRole" {
			decisiontest.End(g, decision.ErrEndedByApprover)
		}
	}
	res, err := e.Run(t.Context(), g, req, 0)
	want(t, err, codes.Expired, decision.DetailEndedByApprover)
	if res != nil || len(e.exec.Runs()) != 0 {
		t.Error("it ran")
	}
	e.wantKinds(t, codes.KindDecision+" "+decision.DetailEndedByApprover)
}

// docs/11 D15: a command isn't started for a caller that has left, before
// it got its slot or while its session was requested.
func TestCallerGone(t *testing.T) {
	t.Run("before", func(t *testing.T) {
		e := newEnv(t, nil)
		caller, leave := context.WithCancel(t.Context())
		leave()
		req := list(t)
		for range 20 { // a free slot and the caller's end are both ready
			_, err := e.Run(caller, decisiontest.Grant(t.Context(), spec(req)), req, 0)
			want(t, err, codes.Withdrawn, DetailClientGone)
		}
		if len(e.sts.Calls()) != 0 || len(e.exec.Runs()) != 0 || len(e.slots) != 0 {
			t.Errorf("%d STS calls, %d runs, %d slots taken", len(e.sts.Calls()), len(e.exec.Runs()), len(e.slots))
		}
	})
	t.Run("during STS", func(t *testing.T) {
		e := newEnv(t, nil)
		caller, leave := context.WithCancel(t.Context())
		defer leave()
		e.sts.Change = func(c awstest.Call, _ *awstest.Answer) {
			if c.Action == "AssumeRole" {
				leave()
			}
		}
		req := list(t)
		res, err := e.Run(caller, decisiontest.Grant(t.Context(), spec(req)), req, 0)
		want(t, err, codes.Withdrawn, DetailClientGone)
		if res != nil || len(e.exec.Runs()) != 0 || len(e.slots) != 0 {
			t.Error("it ran, or kept its slot")
		}
		e.wantKinds(t, codes.KindDecision+" "+DetailClientGone)
	})
}

// The access key's secret isn't in the log either.
func TestAccessKeyRefused(t *testing.T) {
	e := newEnv(t, withKey(t))
	e.sts.Change = func(_ awstest.Call, a *awstest.Answer) {
		a.Status, a.Code, a.Message = 403, "SignatureDoesNotMatch", "computed with "+awstest.SecretKey
	}
	_, err := e.run(t, list(t))
	want(t, err, codes.Unavailable, DetailSTSDenied)
	if !strings.Contains(e.log.String(), "computed with") {
		t.Errorf("the log doesn't say why: %s", e.log.String())
	}
}

// docs/11 G15: over the limit, runs wait and start in order, each with its
// own full time.
func TestQueue(t *testing.T) {
	e := newEnv(t, func(c *RunnerConfig) { c.MaxConcurrent = 2 })
	started, _ := block(e)
	var grants []*decision.Grant
	done := make(chan error, 10)
	begin := func(i int) {
		req := mustParse(t, "", "sqs", "list-queues", "--queue-name-prefix", string(rune('a'+i)))
		g := decisiontest.Grant(t.Context(), spec(req))
		grants = append(grants, g)
		go func() {
			_, err := e.Run(t.Context(), g, req, 0)
			done <- err
		}()
	}
	last := func(s string) string { return s[len(s)-1:] }
	for i := range 2 {
		begin(i)
		recv(t, started)
	}
	for i := 2; i < 5; i++ {
		begin(i)
		time.Sleep(300 * time.Millisecond) // so that they come in this order
	}
	if n := len(e.exec.Runs()); n != 2 {
		t.Fatalf("%d runs at once", n)
	}
	if n := len(e.sts.Calls()); n != 4 {
		t.Fatalf("a waiting run called STS: %d calls", n)
	}
	time.Sleep(2 * time.Second) // more than the check below lets pass
	for i := range 3 {
		decisiontest.End(grants[i], context.Canceled)
		if got := last(recv(t, started)); got != string(rune('c'+i)) {
			t.Errorf("%s started, want %c", got, 'c'+i)
		}
		<-done
	}
	if ms := e.exec.Runs()[4].TimeoutMS; ms < 9_000 {
		t.Errorf("the time spent waiting counted: %d ms left", ms)
	}
	for _, g := range grants[3:] {
		decisiontest.End(g, context.Canceled)
		<-done
	}
	// Every slot is free again.
	if len(e.slots) != 0 {
		t.Errorf("%d slots taken", len(e.slots))
	}
}

// docs/11 G15: a run that gets no slot is refused, with nothing called.
func TestQueueEnds(t *testing.T) {
	for name, tc := range map[string]struct {
		wait, notAfter time.Duration
		end            error
		leaves         bool // the caller does
		code           codes.Code
		detail, kind   string
	}{
		"caller leaves": {leaves: true, code: codes.Withdrawn, detail: DetailClientGone, kind: codes.KindDecision},
		"busy":          {wait: 500 * time.Millisecond, code: codes.Unavailable, detail: DetailBusy, kind: codes.KindDependencyFailed},
		"expiry":        {notAfter: 500 * time.Millisecond, code: codes.Expired, detail: DetailGrantExpired, kind: codes.KindDecision},
		"end now":       {end: decision.ErrEndedByApprover, code: codes.Expired, detail: decision.DetailEndedByApprover, kind: codes.KindDecision},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, func(c *RunnerConfig) { c.MaxConcurrent, c.MaxWait = 1, tc.wait })
			started, _ := block(e)
			req := list(t)
			first := decisiontest.Grant(t.Context(), spec(req))
			done := make(chan error, 1)
			go func() { _, err := e.Run(t.Context(), first, req, 0); done <- err }()
			recv(t, started)
			calls, before := len(e.sts.Calls()), len(e.audit.all())
			s := spec(req)
			if tc.notAfter > 0 {
				s.NotAfter = time.Now().Add(tc.notAfter)
			}
			g := decisiontest.Grant(t.Context(), s)
			if tc.end != nil {
				time.AfterFunc(300*time.Millisecond, func() { decisiontest.End(g, tc.end) })
			}
			caller, leave := context.WithCancel(t.Context())
			defer leave()
			if tc.leaves {
				time.AfterFunc(300*time.Millisecond, leave)
				// If it stays in the queue, the test still ends.
				time.AfterFunc(5*time.Second, func() { decisiontest.End(g, context.Canceled) })
			}
			res, err := e.Run(caller, g, req, 0)
			want(t, err, tc.code, tc.detail)
			if res != nil || len(e.sts.Calls()) != calls || len(e.exec.Runs()) != 1 {
				t.Error("something ran")
			}
			if recs := e.audit.all()[before:]; len(recs) != 1 || recs[0].Kind != tc.kind || recs[0].Detail != tc.detail || recs[0].Decision != codes.Deny {
				t.Errorf("%+v", recs)
			}
			decisiontest.End(first, context.Canceled)
			<-done
		})
	}
	if maxWait != time.Minute {
		t.Error("docs/11 D15 says 60 seconds")
	}
}

// The end of an elevation reaches its runs one after another. A run that is
// still waiting must not start in the slot of one that was cut first.
func TestQueueElevationEnds(t *testing.T) {
	e := newEnv(t, func(c *RunnerConfig) { c.MaxConcurrent = 1 })
	started, _ := block(e)
	req := list(t)
	elevation, end := context.WithCancel(t.Context())
	defer end()
	s := spec(req)
	s.Elevation = elevation
	// Not derived from the elevation, so that the test says when its end
	// arrives.
	first, second := decisiontest.Grant(t.Context(), s), decisiontest.Grant(t.Context(), s)
	done := make(chan error, 2)
	go func() { _, err := e.Run(t.Context(), first, req, 0); done <- err }()
	recv(t, started)
	calls := len(e.sts.Calls())
	go func() { _, err := e.Run(t.Context(), second, req, 0); done <- err }()
	time.Sleep(300 * time.Millisecond) // it waits
	end()
	decisiontest.End(first, decision.ErrEndedByApprover)
	time.Sleep(300 * time.Millisecond) // the slot is free
	decisiontest.End(second, decision.ErrEndedByApprover)
	for range 2 {
		want(t, <-done, codes.Expired, decision.DetailEndedByApprover)
	}
	if len(e.sts.Calls()) != calls || len(e.exec.Runs()) != 1 || len(e.slots) != 0 {
		t.Errorf("%d STS calls, want %d; %d runs; %d slots taken", len(e.sts.Calls()), calls, len(e.exec.Runs()), len(e.slots))
	}
}

// The elevation ends while a run's session is made, and the run's own end
// arrives only later: it doesn't start.
func TestElevationEndsDuringSTS(t *testing.T) {
	e := newEnv(t, nil)
	req := list(t)
	elevation, end := context.WithCancel(t.Context())
	defer end()
	s := spec(req)
	s.Elevation = elevation
	g := decisiontest.Grant(t.Context(), s)
	e.sts.Change = func(c awstest.Call, _ *awstest.Answer) {
		if c.Action == "AssumeRole" {
			end()
			time.AfterFunc(300*time.Millisecond, func() { decisiontest.End(g, decision.ErrEndedByApprover) })
		}
	}
	_, err := e.Run(t.Context(), g, req, 0)
	want(t, err, codes.Expired, decision.DetailEndedByApprover)
	if n := len(e.exec.Runs()); n != 0 {
		t.Errorf("%d runs", n)
	}
	e.wantKinds(t, codes.KindDecision+" "+decision.DetailEndedByApprover)
}

// A Grant that doesn't cover exactly this request runs nothing.
func TestGrantMismatch(t *testing.T) {
	req := list(t)
	for name, tc := range map[string]struct {
		change func(*decisiontest.Spec)
		detail string
	}{
		"another request": {func(s *decisiontest.Spec) {
			s.Digest = mustParse(t, "", "sqs", "list-queues", "--region", "us-east-1").Digest(testTarget, awstest.Role)
		}, DetailDigestMismatch},
		"another role":  {func(s *decisiontest.Spec) { s.RunAs.User = "arn:aws:iam::" + awstest.Account + ":role/other" }, DetailDigestMismatch},
		"another human": {func(s *decisiontest.Spec) { s.Human = "other" }, DetailRoleMismatch},
		"a stranger":    {func(s *decisiontest.Spec) { s.Human = "nobody" }, DetailRoleMismatch},
		"interactive":   {func(s *decisiontest.Spec) { s.Interactive = true }, DetailInteractiveMismatch},
		"another target": {func(s *decisiontest.Spec) {
			s.Target = "aws-lab"
			s.Digest = req.Digest("aws-lab", awstest.Role)
		}, DetailUnknownTarget},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			s := spec(req)
			tc.change(&s)
			res, err := e.Run(t.Context(), decisiontest.Grant(t.Context(), s), req, 0)
			if res != nil || codes.DetailOf(err) != tc.detail {
				t.Fatalf("%+v, %v", res, err)
			}
			if len(e.sts.Calls()) != 0 || len(e.exec.Runs()) != 0 || len(e.audit.all()) != 1 {
				t.Error("something was called, or nothing audited")
			}
		})
	}
}

// docs/03 D4: no record of the start, no run.
func TestAuditFails(t *testing.T) {
	e := newEnv(t, nil)
	e.audit.fail = codes.KindRunStarted
	res, err := e.run(t, list(t))
	want(t, err, codes.Unavailable, "")
	if res != nil || len(e.exec.Runs()) != 0 {
		t.Fatal("it ran")
	}
	e = newEnv(t, nil)
	e.audit.fail = codes.KindRunFinished
	if res, err := e.run(t, list(t)); err != nil || res.ExitCode != 0 {
		t.Fatalf("a finished run's result was lost: %v", err)
	}
}

func TestNewRunnerRefuses(t *testing.T) {
	good := func() RunnerConfig {
		return RunnerConfig{
			Targets: map[string]Target{"a": {Name: "a", Regions: regions, HumanRoles: map[string]string{"owner": awstest.Role}, Credentials: Credentials{AccessKeyFile: "/x"}}},
			Limits:  Limits{DefaultTimeout: 1, MaxTimeout: 1, MaxOutput: 1}, Socket: "/s", MaxConcurrent: 1, Audit: &memAudit{},
		}
	}
	if _, err := NewRunner(good()); err != nil {
		t.Fatal(err)
	}
	edit := func(f func(*Target)) func(*RunnerConfig) {
		return func(c *RunnerConfig) { x := c.Targets["a"]; f(&x); c.Targets["a"] = x }
	}
	for name, change := range map[string]func(*RunnerConfig){
		"no audit":        func(c *RunnerConfig) { c.Audit = nil },
		"no limits":       func(c *RunnerConfig) { c.Limits = Limits{} },
		"no socket":       func(c *RunnerConfig) { c.Socket = "" },
		"no slots":        func(c *RunnerConfig) { c.MaxConcurrent = 0 },
		"another name":    edit(func(x *Target) { x.Name = "b" }),
		"no region":       edit(func(x *Target) { x.Regions = nil }),
		"no roles":        edit(func(x *Target) { x.HumanRoles = nil }),
		"no credential":   edit(func(x *Target) { x.Credentials = Credentials{} }),
		"two credentials": edit(func(x *Target) { x.Credentials.RoleARN, x.Credentials.TokenFile = "r", "t" }),
	} {
		c := good()
		change(&c)
		if _, err := NewRunner(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
