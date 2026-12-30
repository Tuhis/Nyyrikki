package server_test

import (
	"context"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Tuhis/Nyyrikki/internal/api"
	"github.com/Tuhis/Nyyrikki/internal/awstarget/awstest"
	"github.com/Tuhis/Nyyrikki/internal/client"
	"github.com/Tuhis/Nyyrikki/internal/codes"
	"github.com/Tuhis/Nyyrikki/internal/config"
	"github.com/Tuhis/Nyyrikki/internal/server"
	"github.com/Tuhis/Nyyrikki/internal/server/servertest"
)

// startAWS is nyyrikkid with one AWS target, aws-prod, on a fake STS and a
// fake executor.
func startAWS(t *testing.T, max int) (*servertest.Env, *awstest.STS, *awstest.Executor) {
	t.Helper()
	sts, exec := &awstest.STS{}, awstest.NewExecutor(t)
	token := awstest.TokenFile(t)
	e := servertest.StartWithOptions(t, func(o *server.Options) { o.AWSHTTPClient = sts.Client() }, func(c *config.Config) {
		c.AWS = config.AWS{ExecutorSocket: exec.Socket, MaxConcurrent: max}
		c.Targets = append(c.Targets, config.Target{Name: "aws-prod", Humans: []string{"owner"}, AWS: &config.AWSTarget{
			AccountID: awstest.Account, Regions: []string{"eu-north-1", "us-east-1"}, HumanRoles: map[string]string{"owner": awstest.Role},
			Credentials: config.AWSCredentials{WebIdentity: &config.AWSWebIdentity{RoleARN: awstest.BaseRole, TokenFile: token}},
		}})
	})
	// docs/11 G4: whatever a test does.
	t.Cleanup(func() {
		if strings.Contains(e.Audit.String(), awstest.Marker) {
			t.Error("the audit log has a credential")
		}
		for _, m := range e.Telegram.Sent() {
			if strings.Contains(m.Text, awstest.Marker) {
				t.Errorf("a message has a credential:\n%s", m.Text)
			}
		}
	})
	return e, sts, exec
}

// TestAWSRunMCP covers docs/11 §5.1 from the config file to the executor
// (G4, G6, G8): nothing is called before the approval or after a denial,
// and a command that can't be sent asks nobody.
func TestAWSRunMCP(t *testing.T) {
	e, sts, exec := startAWS(t, 4)
	exec.Handle = func(_ context.Context, r awstest.Run, stdout, stderr io.Writer) (int, string) {
		if slices.Contains(r.Argv, "list-topics") {
			io.WriteString(stdout, "x"+r.Session.Token)
			return 0, ""
		}
		io.WriteString(stdout, "{}\n")
		io.WriteString(stderr, "a warning\n")
		return 254, ""
	}
	cs := mcpAgent(t, e, "claude-code", "s1")

	var out api.RunOut
	eb := call(t, cs, api.ToolRun, api.RunIn{Target: "aws-prod", Args: []string{"sqs", "list-queues", "--endpoint-url", "https://evil.example"}, Reason: "x"}, &out)
	if eb == nil || eb.Code != codes.InvalidRequest || len(e.Telegram.Sent()) != 0 {
		t.Fatalf("a refused command: %+v", eb)
	}

	args := []string{"lambda", "update-function-configuration", "--function-name", "checkout", "--timeout", "30"}
	ch := runAsync(t, cs, api.RunIn{Target: "aws-prod", Args: args, Reason: "times out"})
	e.Telegram.WaitSent(t, 1)
	if len(sts.Calls()) != 0 || len(exec.Runs()) != 0 {
		t.Fatal("AWS was called before the approval")
	}
	e.Tap(t, 1, "Approve")
	r := <-ch
	if r.eb != nil || r.out.ExitCode == nil || *r.out.ExitCode != 254 || r.out.Stdout != "{}\n" || r.out.Stderr != "a warning\n" || r.out.CoveredBy != codes.CoveredOneOff {
		t.Fatalf("%+v %+v", r.eb, r.out)
	}
	c, runs := sts.Calls(), exec.Runs()
	if len(c) != 2 || c[1].Params.Get("SourceIdentity") != "owner" || c[1].Params.Get("RoleSessionName") != "nyyrikki-"+r.out.RunID || c[1].Params.Get("RoleArn") != awstest.Role {
		t.Fatalf("%d STS calls", len(c))
	}
	if len(runs) != 1 || !slices.Equal(runs[0].Argv, args) || runs[0].Region != "eu-north-1" {
		t.Fatalf("%d runs", len(runs))
	}

	ch = runAsync(t, cs, api.RunIn{Target: "aws-prod", Args: args, Reason: "again"})
	e.Tap(t, 2, "Deny")
	if r := <-ch; r.eb == nil || r.eb.Code != codes.Denied || len(sts.Calls()) != 2 || len(exec.Runs()) != 1 {
		t.Fatalf("denied: %+v", r.eb)
	}

	ch = runAsync(t, cs, api.RunIn{Target: "aws-prod", Args: []string{"sns", "list-topics"}, Reason: "x"})
	e.Tap(t, 3, "Approve")
	r = <-ch
	if r.eb == nil || r.eb.Code != codes.Internal || r.out.Stdout != "" || strings.Contains(r.eb.Message, awstest.Marker) {
		t.Fatalf("a credential in the output: %+v", r.eb)
	}

	// Another target isn't affected by AWS being away.
	sts.Change = func(_ awstest.Call, a *awstest.Answer) { a.Status, a.Code = 403, "AccessDenied" }
	ch = runAsync(t, cs, api.RunIn{Target: "aws-prod", Args: args, Reason: "x"})
	e.Tap(t, 4, "Approve")
	if r := <-ch; r.eb == nil || r.eb.Code != codes.Unavailable {
		t.Fatalf("STS refuses: %+v", r.eb)
	}
	ch = runAsync(t, cs, api.RunIn{Target: "prod", Args: []string{"get", "pods", "-n", "shop", "-o", "name"}, Reason: "x"})
	e.Tap(t, 5, "Approve")
	if r := <-ch; r.eb != nil || !strings.Contains(r.out.Stdout, "pod/api-7f") {
		t.Fatalf("kubernetes: %+v", r.eb)
	}
}

// TestAWSElevationAndCLI covers docs/11 D15 (G15) through the CLI's client:
// commands under one elevation run at the same time, the ones over the
// limit wait, and "End now" ends them all, the waiting ones with nothing
// called.
func TestAWSElevationAndCLI(t *testing.T) {
	e, sts, exec := startAWS(t, 2)
	ended := make(chan struct{}, 10)
	exec.Handle = func(ctx context.Context, _ awstest.Run, _, _ io.Writer) (int, string) {
		<-ctx.Done()
		ended <- struct{}{}
		return 0, "hang up"
	}
	ctx, cancel := context.WithCancel(t.Context())
	path := filepath.Join(t.TempDir(), "login.json")
	e.AS.AutoApprove = true
	if _, err := client.SignIn(ctx, client.LoginOptions{Server: e.URL(), CAFile: e.CAFile, Path: path}); err != nil {
		t.Fatal(err)
	}
	l, err := client.LoadLogin(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := client.Connect(ctx, l, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	defer cancel() // first, or a failed test waits for the runs

	done := make(chan error, 1)
	var el api.ElevateOut
	go func() {
		done <- s.Call(ctx, api.ToolElevate, api.ElevateIn{Targets: []string{"aws-prod"}, Reason: "x"}, &el)
	}()
	msg := e.Tap(t, 1, "Approve")
	if err := <-done; err != nil || el.Handle == "" {
		t.Fatalf("elevate: %v", err)
	}
	results := make(chan error, 3)
	for range 3 {
		go func() {
			var out api.RunOut
			results <- s.Call(ctx, api.ToolRun, api.RunIn{Target: "aws-prod", Args: []string{"sqs", "list-queues"}, Reason: "x", Elevation: el.Handle}, &out)
		}()
	}
	deadline := time.Now().Add(20 * time.Second)
	for allowed := 0; allowed < 3 || len(exec.Runs()) < 2; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d allowed, %d running", allowed, len(exec.Runs()))
		}
		allowed = 0
		for _, r := range e.Audit.Records() {
			if r["kind"] == codes.KindDecision && r["decision"] == codes.Allow && r["run_id"] != nil {
				allowed++
			}
		}
	}
	time.Sleep(200 * time.Millisecond) // the third would start now, if it could
	if len(exec.Runs()) != 2 || len(sts.Calls()) != 4 {
		t.Fatalf("%d runs, %d STS calls with a limit of 2", len(exec.Runs()), len(sts.Calls()))
	}
	e.Telegram.Wait(t, "End now button", func() bool {
		m, _ := e.Telegram.Message(msg.ChatID, msg.MessageID)
		_, ok := m.Button("End now")
		return ok
	})
	cur, _ := e.Telegram.Message(msg.ChatID, msg.MessageID)
	e.Telegram.WaitAnswer(t, e.Telegram.Tap(t, cur, "End now", servertest.ApproverID))
	for range 3 {
		if err := <-results; err == nil || !strings.Contains(err.Error(), "what covered it ended") {
			t.Errorf("a run ended by End now: %v", err)
		}
	}
	<-ended
	<-ended
	if len(exec.Runs()) != 2 || len(sts.Calls()) != 4 || len(e.Telegram.Sent()) != 1 {
		t.Errorf("%d runs, %d STS calls, %d messages", len(exec.Runs()), len(sts.Calls()), len(e.Telegram.Sent()))
	}
	kinds := map[string]int{}
	for _, r := range e.Audit.Records() {
		if r["detail"] == "grant_ended" {
			kinds[r["kind"].(string)]++
		}
	}
	if kinds[codes.KindRunCut] != 2 || kinds[codes.KindDecision] != 1 {
		t.Errorf("audit %v", kinds)
	}
}

// TestAWSCallerLeaves covers docs/11 D15: an approved command whose caller
// is gone when its turn comes doesn't start; one that has started goes on.
func TestAWSCallerLeaves(t *testing.T) {
	e, sts, exec := startAWS(t, 1)
	finish := make(chan struct{})
	exec.Handle = func(ctx context.Context, _ awstest.Run, _, _ io.Writer) (int, string) {
		select {
		case <-finish:
			return 0, ""
		case <-ctx.Done():
			return 0, "hang up"
		}
	}
	find := func(kind, detail string) func() bool {
		return func() bool {
			return slices.ContainsFunc(e.Audit.Records(), func(r map[string]any) bool {
				d, _ := r["detail"].(string)
				return r["kind"] == kind && d == detail
			})
		}
	}
	ask := func(sid string) context.CancelFunc {
		return leaver(t, e, "2025-06-18", sid, api.ToolRun, api.RunIn{Target: "aws-prod", Args: []string{"sqs", "list-queues"}, Reason: "x"})
	}
	dropFirst := ask("s1")
	e.Tap(t, 1, "Approve")
	e.Telegram.Wait(t, "the first run", func() bool { return len(exec.Runs()) == 1 })

	dropSecond := ask("s2")
	e.Tap(t, 2, "Approve")
	e.Telegram.Wait(t, "the second approval", func() bool {
		n := 0
		for _, r := range e.Audit.Records() {
			if r["kind"] == codes.KindDecision && r["decision"] == codes.Allow {
				n++
			}
		}
		return n == 2
	})
	dropSecond()
	e.Telegram.Wait(t, "the end of the wait", find(codes.KindDecision, "client_gone"))
	dropFirst()
	time.Sleep(300 * time.Millisecond) // a cut would be recorded by now
	close(finish)
	e.Telegram.Wait(t, "the end of the first run", find(codes.KindRunFinished, ""))
	if len(exec.Runs()) != 1 || len(sts.Calls()) != 2 {
		t.Errorf("%d runs, %d STS calls", len(exec.Runs()), len(sts.Calls()))
	}
}
