package awsexec

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Tuhis/Nyyrikki/internal/awstarget/table"
)

// These tests need the pinned CLI and the executor image's libraries.
// scripts/aws-executor-test.sh runs them in the image, and sets this to the
// CLI's directory.
const cliEnv = "NYYRIKKI_TEST_AWS_CLI"

// ParseAWS is awstarget's parser, set by parser_linux_test.go: this package
// can't import one that imports it. It returns the argv.
var ParseAWS func(argv []string, stdin []byte) ([]string, error)

func realCLI(t *testing.T) string {
	t.Helper()
	dir := os.Getenv(cliEnv)
	if dir == "" {
		t.Skip(cliEnv + " isn't set")
	}
	return dir
}

type sent struct {
	line, body, target, command string
}

// fakeAWS answers every request, and remembers it.
type fakeAWS struct {
	*httptest.Server
	mu   sync.Mutex
	sent []sent
	raw  bytes.Buffer
}

var commandRE = regexp.MustCompile(`md/command#(\S+)`)

func newFakeAWS(t *testing.T) *fakeAWS {
	f := &fakeAWS{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s := sent{line: r.Method + " " + r.URL.RequestURI(), body: string(body), target: r.Header.Get("X-Amz-Target")}
		if m := commandRE.FindStringSubmatch(r.UserAgent()); m != nil {
			s.command = m[1]
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.sent = append(f.sent, s)
		r.Header.Write(&f.raw)
		f.raw.WriteString(s.line)
		f.raw.Write(body)
		switch {
		case strings.HasPrefix(s.body, "Action=DescribeInstances&"): // what the waiter waits for
			io.WriteString(w, "<R><reservationSet><item><instancesSet><item><instanceState><name>running</name></instanceState></item></instancesSet></item></reservationSet></R>")
		case strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded"):
			io.WriteString(w, "<Response/>")
		case r.URL.Path == "/bucket/object":
			io.WriteString(w, "the object")
		case r.Header.Get("Content-Type") != "" || s.target != "":
			io.WriteString(w, `{"Fake": true}`)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

// take returns what was sent since the last time.
func (f *fakeAWS) take() ([]sent, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, raw := f.sent, f.raw.String()
	f.sent = nil
	f.raw.Reset()
	return s, raw
}

// endpoint sends the CLI to the fake. D4's environment forbids that, so it
// is switched off for these tests.
func (f *fakeAWS) endpoint() []string {
	// By name, which also needs /etc/hosts and /etc/nsswitch.conf.
	return []string{"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=false", "AWS_MAX_ATTEMPTS=1",
		"AWS_ENDPOINT_URL=" + strings.Replace(f.URL, "127.0.0.1", "localhost", 1)}
}

// startCLI starts an executor of its own for one test, so that several can
// run at a time. TestDeployed checks that the CLI tells its version.
func startCLI(t *testing.T, f *fakeAWS) *harness {
	dir := realCLI(t)
	tab, err := table.Load()
	if err != nil {
		t.Fatal(err)
	}
	h := start(t, func(e *Executor) { e.CLI, e.extraEnv, e.version = dir, f.endpoint(), tab.Version })
	h.client.CLI = tab.Version
	return h
}

// corpus is accepted commands, and what the CLI must send for each: the
// request line, or "" for services that put the operation elsewhere, and
// parts of the body.
var corpus = []struct {
	argv, stdin string // argv is separated by "|"
	line        string
	body        []string
}{
	{argv: "sqs|send-message|--queue-url|http://q/1/q|--message-body|é $(b) 'c'", body: []string{`{"QueueUrl": "http://q/1/q", "MessageBody": "\u00e9 $(b) 'c'"}`}},
	{argv: "sqs|send-message|--queue-url=q|--message-body=--debug", body: []string{`"MessageBody": "--debug"`}},
	{argv: "sqs|send-message|--queue-url|q|--message-body|m|--delay-seconds|5|--message-attributes|a={DataType=String,StringValue=v},b={DataType=String,StringValue=w}", body: []string{`"DelaySeconds": 5`, `"a": {"DataType": "String", "StringValue": "v"}`, `"b": {"DataType": "String", "StringValue": "w"}`}},
	{argv: "sqs|send-message|--cli-input-json|file:///dev/stdin", stdin: `{"QueueUrl":"q","MessageBody":"from stdin"}`, body: []string{`"MessageBody": "from stdin"`}},
	{argv: "sqs|send-message|--queue-url|q|--message-body|m|--message-attributes|file:///dev/stdin", stdin: `{"a":{"DataType":"String","StringValue":"v"}}`, body: []string{`"a": {"DataType": "String", "StringValue": "v"}`}},
	{argv: "ec2|describe-instances|--instance-ids|i-1|i-2|--no-paginate", body: []string{"InstanceId.1=i-1&InstanceId.2=i-2"}},
	{argv: "ec2|describe-instances|--filters|Name=tag:a,Values=b,c|Name=vpc-id,Values=v|--query|x|--output|json", body: []string{"Filter.1.Name=tag%3Aa&Filter.1.Value.1=b&Filter.1.Value.2=c&Filter.2.Name=vpc-id&Filter.2.Value.1=v"}},
	{argv: "ec2|run-instances|--image-id|ami-1|--no-associate-public-ip-address|--subnet-id|s|--dry-run", body: []string{"ImageId=ami-1", "NetworkInterface.1.AssociatePublicIpAddress=false", "DryRun=true"}},
	{argv: "ec2|modify-instance-attribute|--instance-id|i|--no-disable-api-termination", body: []string{"DisableApiTermination.Value=false"}},
	{argv: "ec2|wait|instance-running|--instance-ids|i-1", body: []string{"Action=DescribeInstances", "InstanceId.1=i-1"}},
	{argv: "iam|get-user|--user-name|u", body: []string{"UserName=u"}},
	{argv: "lambda|update-function-configuration|--function-name|f|--timeout|30|--environment|Variables={A=b}", line: "PUT /2015-03-31/functions/f/configuration", body: []string{`"Timeout": 30`, `"Variables": {"A": "b"}`}},
	{argv: "lambda|invoke|--function-name|f|--payload|{\"a\":1}|--cli-binary-format|raw-in-base64-out|/dev/stdout", line: "POST /2015-03-31/functions/f/invocations", body: []string{`{"a":1}`}},
	{argv: "s3api|get-object|--bucket|bucket|--key|object|/dev/stdout", line: "GET /bucket/object"},
	{argv: "s3api|put-object|--bucket|bucket|--key|k|--body|/dev/stdin", stdin: "the body", line: "PUT /bucket/k", body: []string{"the body"}},
	{argv: "logs|describe-log-groups|--limit|3|--region|us-east-1", body: []string{`{"limit": 3}`}},
	{argv: "ssm|send-command|--document-name|AWS-RunShellScript|--parameters|commands=[\"a,b=c\",'d'],executionTimeout=60", body: []string{`{"commands": ["a,b=c", "d"], "executionTimeout": ["60"]}`}},
	{argv: "stepfunctions|update-state-machine|--state-machine-arn|a|--definition|file:///dev/stdin", stdin: "{\n}", body: []string{`"definition": "{\n}"`}},
	{argv: "route53|list-hosted-zones|--max-items|1", line: "GET /2013-04-01/hostedzone"},
	{argv: "dynamodb|put-item|--table-name|t|--item|{\"k\":{\"S\":\"a@=b\"}}", body: []string{`{"k": {"S": "a@=b"}}`}},
}

// TestCLIAgrees covers docs/11 G2: what Nyyrikki's parser accepts, the CLI
// reads as the same operation with the same values.
func TestCLIAgrees(t *testing.T) {
	realCLI(t)
	tab, err := table.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range corpus {
		argv := strings.Split(c.argv, "|")
		t.Run(strings.Join(argv[:min(len(argv), 4)], " "), func(t *testing.T) {
			t.Parallel()
			f := newFakeAWS(t)
			h := startCLI(t, f)
			r, err := ParseAWS(argv, []byte(c.stdin))
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			out, errOut, code, err := h.try(t.Context(), c.stdin, r...)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := f.take()
			if len(got) == 0 {
				t.Fatalf("nothing sent; exit %d, %s%s", code, out, errOut)
			}
			g, op := got[0], strings.Join(argv[1:2], "")
			if argv[1] == "wait" {
				op = "wait " + argv[2]
			}
			if want := argv[0] + "." + strings.ReplaceAll(op, " ", "."); g.command != want {
				t.Errorf("the CLI ran %q, want %q", g.command, want)
			}
			_, name, _ := strings.Cut(tab.Services[argv[0]][op].Operation, ":")
			switch {
			case c.line != "":
				if line, _, _ := strings.Cut(g.line, "?"); line != c.line {
					t.Errorf("sent %q, want %q", g.line, c.line)
				}
			case !strings.HasSuffix(g.target, "."+name) && !strings.HasPrefix(g.body, "Action="+name+"&"):
				t.Errorf("sent %q %.60q, want operation %s", g.target, g.body, name)
			}
			for _, w := range c.body {
				if !strings.Contains(g.body, w) {
					t.Errorf("sent %s\nwithout %s", g.body, w)
				}
			}
			if slices.Contains(argv, "/dev/stdout") && g.line == "GET /bucket/object" && !strings.HasPrefix(out, "the object") {
				t.Errorf("output %q", out)
			}
		})
	}
}

// TestCLIReadsNoFile covers docs/11 G3: no way known of making the CLI read
// a file (M5–M7, M21) gets past the parser, checked without Landlock, and
// none gets past Landlock, checked without the parser.
func TestCLIReadsNoFile(t *testing.T) {
	realCLI(t)
	const secret = "content-of-the-marker"
	marker := filepath.Join(t.TempDir(), "marker")
	if err := os.WriteFile(marker, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	send := []string{"sqs", "send-message", "--queue-url", "q", "--message-body"}
	attributes := append(slices.Clone(send), "m", "--message-attributes")
	put := []string{"s3api", "put-object", "--bucket", "b", "--key", "k", "--body"}
	var leaks atomic.Int32
	for name, c := range map[string]struct {
		argv  []string
		stdin string
	}{
		"file://":              {argv: append(slices.Clone(send), "file://"+marker)},
		"fileb://":             {argv: []string{"lambda", "invoke", "--function-name", "f", "--payload", "fileb://" + marker, "/dev/stdout"}},
		"upper case":           {argv: append(slices.Clone(send), "FILE://"+marker)},
		"space in front":       {argv: append(slices.Clone(send), " file://"+marker)},
		"shorthand":            {argv: append(slices.Clone(attributes), "a={DataType=String,StringValue@=file://"+marker+"}")},
		"shorthand on stdin":   {argv: append(slices.Clone(attributes), "file:///dev/stdin"), stdin: "a={DataType=String,StringValue@=file://" + marker + "}"},
		"shorthand in a list":  {argv: []string{"ec2", "describe-instances", "--filters", "Name=a,Values@=[file://" + marker + "]"}},
		"JSON value":           {argv: append(slices.Clone(attributes), `{"a":{"DataType":"String","StringValue":"file://`+marker+`"}}`)},
		"JSON key with @":      {argv: append(slices.Clone(attributes), "file:///dev/stdin"), stdin: `{"a":{"DataType":"String","StringValue@":"file://` + marker + `"}}`},
		"JSON input":           {argv: []string{"sqs", "send-message", "--cli-input-json", "file:///dev/stdin"}, stdin: `{"QueueUrl":"q","MessageBody":"file://` + marker + `"}`},
		"JSON input file":      {argv: []string{"sqs", "send-message", "--cli-input-json", "file://" + marker}},
		"path":                 {argv: append(slices.Clone(put), marker)},
		"path from stdin":      {argv: append(slices.Clone(put), "file:///dev/stdin"), stdin: marker},
		"path in JSON input":   {argv: []string{"s3api", "put-object", "--cli-input-json", "file:///dev/stdin"}, stdin: `{"Bucket":"b","Key":"k","Body":"` + marker + `"}`},
		"path through /dev/fd": {argv: append(slices.Clone(put), "/dev/fd/../../"+marker)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFakeAWS(t)
			h := startCLI(t, f)
			_, refused := ParseAWS(c.argv, []byte(c.stdin))
			out, errOut := unconfined(t, h.CLI, f, c.argv, c.stdin)
			if _, raw := f.take(); strings.Contains(raw+out+errOut, secret) {
				leaks.Add(1)
				if refused == nil {
					t.Error("accepted, and the CLI sends the file")
				}
			}
			out, errOut, _, err := h.try(t.Context(), c.stdin, c.argv...)
			if err != nil {
				t.Fatal(err)
			}
			if _, raw := f.take(); strings.Contains(raw+out+errOut, secret) {
				t.Error("the CLI sends the file in spite of Landlock")
			}
		})
	}
	t.Cleanup(func() { // after the parallel tests
		// M5, M6 twice, M7 and M21: otherwise this test proves nothing.
		if n := leaks.Load(); n < 5 {
			t.Errorf("only %d of the known ways work without protection", n)
		} else {
			t.Logf("%d ways work without protection", n)
		}
	})
}

// unconfined runs the CLI as the executor does, without its sandbox.
func unconfined(t *testing.T, cli string, f *fakeAWS, argv []string, stdin string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	in := filepath.Join(dir, "stdin")
	if err := os.WriteFile(in, []byte(stdin), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var out, errOut bytes.Buffer
	cmd := exec.CommandContext(ctx, filepath.Join(cli, "aws"), argv...)
	cmd.Env = append(childEnv(cli, dir, Request{Region: "eu-north-1", Session: testSession}), f.endpoint()...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = file, &out, &errOut
	cmd.Run() // most of these fail, some after sending the file
	return out.String(), errOut.String()
}

// TestDeployed runs against an executor started as the chart will start it,
// in another container. The script sets the socket, and what to expect for
// the user this runs as.
func TestDeployed(t *testing.T) {
	socket, want := os.Getenv("NYYRIKKI_TEST_AWS_SOCKET"), os.Getenv("NYYRIKKI_TEST_AWS_EXPECT")
	if socket == "" {
		t.Skip("no executor to test")
	}
	tab, err := table.Load()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	var out, errOut bytes.Buffer
	// Fails in the CLI itself, before any network call.
	argv := []string{"sqs", "send-message", "--queue-url"}
	code, err := Client{Socket: socket, CLI: tab.Version}.Run(ctx, Request{Argv: argv, Region: "eu-north-1", Session: testSession}, &out, &errOut)
	got := "ran"
	if err != nil {
		got = detail(err)
	} else if code != 252 || !strings.Contains(errOut.String(), "expected one argument") {
		t.Errorf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	if got != want {
		t.Errorf("%s, want %s", got, want)
	}
}
