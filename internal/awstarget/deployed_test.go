package awstarget

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Tuhis/Nyyrikki/internal/codes"
	"github.com/Tuhis/Nyyrikki/internal/decision"
	"github.com/Tuhis/Nyyrikki/internal/decision/decisiontest"
)

// TestRunnerDeployed runs a command through the runner, with a fake STS, and
// the real executor and CLI in another container, as
// scripts/aws-executor-test.sh starts it. There is no network, so the CLI
// itself says that it can't reach AWS.
func TestRunnerDeployed(t *testing.T) {
	socket := os.Getenv("NYYRIKKI_TEST_AWS_SOCKET")
	if socket == "" {
		t.Skip("no executor to test")
	}
	e := newEnv(t, func(c *RunnerConfig) { c.Socket, c.Limits.DefaultTimeout = socket, 90*time.Second })
	req := mustParse(t, "", "sqs", "list-queues", "--region", regions[0])
	res, err := e.run(t, req)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 255 || !strings.Contains(string(res.Stderr), "Could not connect to the endpoint URL") ||
		!strings.Contains(string(res.Stderr), regions[0]) {
		t.Errorf("exit %d: %s%s", res.ExitCode, res.Stdout, res.Stderr)
	}
	e.wantKinds(t, codes.KindRunStarted, codes.KindRunFinished)

	// And a cut reaches the CLI, which is starting or retrying by then.
	req = mustParse(t, "", "ec2", "wait", "instance-running", "--instance-ids", "i-1", "--region", regions[0])
	g := decisiontest.Grant(t.Context(), spec(req))
	time.AfterFunc(500*time.Millisecond, func() { decisiontest.End(g, decision.ErrEndedByApprover) })
	_, err = e.Run(t.Context(), g, req, 0)
	want(t, err, codes.Expired, decision.DetailEndedByApprover)
	if recs := e.audit.all(); recs[len(recs)-1].Kind != codes.KindRunCut {
		t.Errorf("%+v", recs[len(recs)-1])
	}
}
