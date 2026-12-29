package decision_test

import (
	"context"
	"testing"
	"time"

	"github.com/Tuhis/Nyyrikki/internal/approval"
	"github.com/Tuhis/Nyyrikki/internal/awstarget"
	"github.com/Tuhis/Nyyrikki/internal/codes"
	"github.com/Tuhis/Nyyrikki/internal/config"
	"github.com/Tuhis/Nyyrikki/internal/decision"
)

const awsRole = "arn:aws:iam::123456789012:role/nyyrikki-owner"

func withAWS(e *env) *env {
	e.cfg.Targets = append(e.cfg.Targets, config.Target{Name: "aws-prod", Humans: []string{"owner"},
		AWS: &config.AWSTarget{AccountID: "123456789012", Regions: []string{"eu-north-1", "us-east-1"}, HumanRoles: map[string]string{"owner": awsRole}}})
	return e
}

func awsReq(t *testing.T, target string) decision.RunRequest {
	t.Helper()
	r, err := awstarget.Parse([]string{"secretsmanager", "put-secret-value", "--secret-id", "X", "--secret-string", "hunter2"}, nil, false,
		[]string{"eu-north-1", "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return decision.RunRequest{Principal: principal("agent-a"), RunID: decision.NewRunID(), Target: target, Request: r, Reason: "because"}
}

// TestAWSOneOff covers docs/11 D8 at the decision point (G5): the prompt
// has the account, region, role and human, and the Grant binds to the
// role's ARN.
func TestAWSOneOff(t *testing.T) {
	e := withAWS(newEnv(t))
	r := awsReq(t, "aws-prod")
	ch := e.runAsync(context.Background(), r)
	id := e.prompt()
	p := e.asker.lastRun
	want := approval.AWSRequest{Command: "secretsmanager put-secret-value", Region: "eu-north-1", Account: "123456789012", Role: "nyyrikki-owner", Human: "owner"}
	if p.Type != codes.TypeAWS || p.AWS == nil || *p.AWS != want || p.SSH != nil || p.SOPS != nil || p.Argv != r.Request.DisplayCommand() {
		t.Fatalf("prompt %+v, aws %+v", p, p.AWS)
	}
	if ok, _ := e.p.Resolve(context.Background(), id, approval.ActionApprove, approverID); !ok {
		t.Fatal("approve")
	}
	res := get(t, ch)
	if res.err != nil {
		t.Fatal(res.err)
	}
	defer res.g.Release()
	if res.g.RunAs().User != awsRole || len(res.g.RunAs().Groups) != 0 || res.g.Digest() != r.Request.Digest("aws-prod", awsRole) {
		t.Fatalf("grant %+v", res.g.RunAs())
	}
}

func TestAWSTypeMismatch(t *testing.T) {
	e := withAWS(newEnv(t))
	for name, r := range map[string]decision.RunRequest{
		"kubectl on aws": runReq(t, "agent-a", "aws-prod", "get", "secrets"),
		"aws on kubectl": awsReq(t, "prod"),
	} {
		if _, err := e.p.DecideRun(context.Background(), r); codes.DetailOf(err) != "target_type_mismatch" {
			t.Errorf("%s: %v", name, err)
		}
	}
	e.noPrompt()
}

// A human without a role is a config error. Should one get this far, the
// request is denied and nobody is asked.
func TestAWSWithoutRole(t *testing.T) {
	e := withAWS(newEnv(t))
	e.cfg.Targets[len(e.cfg.Targets)-1].AWS.HumanRoles = nil
	if _, err := e.p.DecideRun(context.Background(), awsReq(t, "aws-prod")); codes.Of(err) != codes.Internal || codes.DetailOf(err) != "aws_prompt_missing" {
		t.Fatal(err)
	}
	e.noPrompt()
}

// TestElevationAWS covers docs/11 §5.3: the prompt has the account and
// role of each AWS target.
func TestElevationAWS(t *testing.T) {
	e := withAWS(newEnv(t))
	el := e.elevate("agent-a", []string{"aws-prod", "prod"}, 5*time.Minute)
	pr := e.asker.lastElev
	if len(pr.AWS) != 1 || pr.AWS[0] != (approval.AWSTarget{Target: "aws-prod", Account: "123456789012", Role: "nyyrikki-owner"}) {
		t.Fatalf("prompt's AWS part %+v", pr.AWS)
	}
	r := awsReq(t, "aws-prod")
	r.Handle = el.Handle
	g, err := e.p.DecideRun(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Release()
	if g.CoveredBy() != codes.CoveredElevation || g.RunAs().User != awsRole {
		t.Fatalf("grant %s %s", g.CoveredBy(), g.RunAs().User)
	}
	e.noPrompt()
}
