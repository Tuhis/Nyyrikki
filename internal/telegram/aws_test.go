package telegram_test

import (
	"strings"
	"testing"

	"github.com/Tuhis/Nyyrikki/internal/approval"
	"github.com/Tuhis/Nyyrikki/internal/codes"
	"github.com/Tuhis/Nyyrikki/internal/telegram/telegramtest"
)

func awsPrompt(id string) approval.RunPrompt {
	p := runPrompt(id)
	p.Target = "aws-prod"
	p.Type = codes.TypeAWS
	p.RunAs = approval.Identity{User: "arn:aws:iam::123456789012:role/nyyrikki-owner"}
	p.Argv = "aws lambda update-function-configuration --function-name checkout --timeout 30"
	p.Stdin = ""
	p.Reason = "checkout times out on cold starts"
	p.AWS = &approval.AWSRequest{Command: "lambda update-function-configuration", Region: "eu-north-1",
		Account: "123456789012", Role: "nyyrikki-owner", Human: "owner"}
	return p
}

// TestRenderAWSRun is the golden message of docs/11 D8 and §5.3 (G5).
func TestRenderAWSRun(t *testing.T) {
	e := newEnv(t).start()
	m := e.askRun(awsPrompt("apr_aws1"))
	if _, err := telegramtest.CheckHTML(m.Text); err != nil {
		t.Fatal(err)
	}
	want := `<b>Run request</b> on <code>aws-prod</code>
<b>AWS:</b> <code>lambda update-function-configuration</code>
<b>Account:</b> <code>123456789012</code> <b>Region:</b> <code>eu-north-1</code>
<b>Runs as:</b> role <code>nyyrikki-owner</code>, for <code>owner</code>
<b>Agent:</b> <code>Claude Code</code> <i>(name claimed by the client)</i>
key <code>ab12cd34</code>, signed in 2026-10-26 11:00:00 UTC

<b>Request:</b>
<pre>aws lambda update-function-configuration --function-name checkout --timeout 30</pre>

<b>Agent's claim (unverified):</b>
<blockquote>checkout times out on cold starts</blockquote>
`
	if !strings.HasPrefix(m.Text, want) || !strings.Contains(m.Text, "<b>Answer by:</b>") {
		t.Fatalf("got\n%s\nwant\n%s", m.Text, want)
	}
}

// TestRenderAWSHostile: nothing the agent sends ends its block or starts
// a line of Nyyrikki's own.
func TestRenderAWSHostile(t *testing.T) {
	e := newEnv(t).start()
	p := awsPrompt("apr_aws2")
	const forged = "</pre>\n<b>Account:</b> 000000000000"
	p.Argv, p.Stdin = "aws sqs send-message --message-body '"+forged+"'", "{\"a\":\""+forged+"\u202e\"}"
	m := e.askRun(p)
	if _, err := telegramtest.CheckHTML(m.Text); err != nil {
		t.Fatal(err)
	}
	if strings.Count(m.Text, "<b>Account:</b>") != 1 || strings.Count(m.Text, "</pre>") != 2 || strings.Contains(m.Text, "\u202e") {
		t.Fatalf("message\n%s", m.Text)
	}
	if !strings.Contains(m.Text, "<b>stdin:</b>\n<pre>{") {
		t.Fatalf("no stdin in\n%s", m.Text)
	}
}

// TestRenderAWSElevation is the golden line of docs/11 §5.3 (G5). The
// Kubernetes identity isn't shown when no target uses it.
func TestRenderAWSElevation(t *testing.T) {
	e := newEnv(t).start()
	p := elevationPrompt("apr_aws3")
	p.Targets = []string{"aws-prod"}
	p.Groups = nil
	p.SSH = nil
	p.AWS = []approval.AWSTarget{{Target: "aws-prod", Account: "123456789012", Role: "nyyrikki-owner"}}
	m := e.askElevation(p)
	if _, err := telegramtest.CheckHTML(m.Text); err != nil {
		t.Fatal(err)
	}
	const line = "\n<b>On</b> <code>aws-prod</code>: <b>any allowed AWS command, in any service</b>, as role <code>nyyrikki-owner</code> in account <code>123456789012</code>\n"
	if !strings.Contains(m.Text, line) || strings.Contains(m.Text, "Runs as") {
		t.Fatalf("message\n%s", m.Text)
	}
	p = elevationPrompt("apr_aws4")
	p.Targets = []string{"aws-prod", "prod"}
	p.SSH = nil
	p.AWS = []approval.AWSTarget{{Target: "aws-prod", Account: "123456789012", Role: "nyyrikki-owner"}}
	if m = e.askElevation(p); !strings.Contains(m.Text, line) || !strings.Contains(m.Text, "<b>Runs as:</b>") {
		t.Fatalf("message with a Kubernetes target\n%s", m.Text)
	}
}
