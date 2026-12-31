package table

import (
	"bytes"
	"compress/gzip"
	"slices"
	"strings"
	"testing"
)

func load(t *testing.T) *Table {
	t.Helper()
	tab, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return tab
}

func arg(t *testing.T, tab *Table, service, cmd, name string) Arg {
	t.Helper()
	c, ok := tab.Services[service][cmd]
	if !ok {
		t.Fatalf("no command %s %s", service, cmd)
	}
	i := slices.IndexFunc(c.Args, func(a Arg) bool { return a.Name == name })
	if i < 0 {
		t.Fatalf("no argument %s %s --%s", service, cmd, name)
	}
	return c.Args[i]
}

// The cases docs/11 names, in the embedded table itself.
func TestEmbedded(t *testing.T) {
	tab := load(t)
	if n := len(tab.Services); n < 400 {
		t.Errorf("only %d services", n)
	}

	for _, c := range []struct{ service, cmd, arg string }{
		{"s3api", "put-object", "body"},
		{"lambda", "invoke-async", "invoke-args"},
	} {
		if a := arg(t, tab, c.service, c.cmd, c.arg); a.Path != PathIn {
			t.Errorf("%v: path %q, want in", c, a.Path)
		}
	}
	if a := arg(t, tab, "s3api", "get-object", "outfile"); a.Path != PathOut || !a.Positional || !a.Required {
		t.Errorf("get-object outfile: %+v", a)
	}
	if a := arg(t, tab, "ec2", "get-password-data", "priv-launch-key"); !a.Refused {
		t.Error("--priv-launch-key reads a file and isn't refused")
	}

	for id, want := range map[[2]string]Refusal{
		{"sts", "assume-role"}:       RefusedCredentials,
		{"iam", "create-access-key"}: RefusedCredentials,
		{"mwaa", "create-cli-token"}: RefusedCredentials,
		// Names the first search missed: a password, a secret, and a
		// "value" in a structure called streamKey.
		{"gamelift", "get-instance-access"}:                    RefusedCredentials,
		{"emr", "get-cluster-session-credentials"}:             RefusedCredentials,
		{"mediapackage", "rotate-ingest-endpoint-credentials"}: RefusedCredentials,
		{"mediapackage", "describe-channel"}:                   RefusedCredentials,
		{"ivs", "create-stream-key"}:                           RefusedCredentials,
		{"cognito-idp", "describe-user-pool-client"}:           RefusedCredentials,
		{"ec2", "describe-vpn-connections"}:                    RefusedCredentials,
		{"sagemaker", "create-presigned-domain-url"}:           RefusedCredentials,
		// Found in the review of #93: codes, a plain "value", and links.
		{"ssm", "create-activation"}:                     RefusedCredentials,
		{"eks", "register-cluster"}:                      RefusedCredentials,
		{"apigateway", "get-api-key"}:                    RefusedCredentials,
		{"appsync", "create-api-key"}:                    RefusedCredentials,
		{"directconnect", "describe-virtual-interfaces"}: RefusedCredentials,
		{"devicefarm", "create-test-grid-url"}:           RefusedCredentials,
		{"location", "describe-key"}:                     RefusedCredentials,
		{"route53globalresolver", "get-access-token"}:    RefusedCredentials,
		// Consent links: whoever opens one can link an account of their own.
		{"partnercentral-marketing", "create-social-connection-authorization-url"}: RefusedCredentials,
		{"agent-registry-control", "create-registry-record"}:                       RefusedCredentials,
		{"inspector2", "create-code-security-integration"}:                         RefusedCredentials,
		{"codebuild", "update-project"}:                                            RefusedCredentials,
		{"appmonetization", "create-app-payment-registration"}:                     RefusedCredentials,
		{"eks", "describe-cluster"}:                                                "",
		// The account's own data (docs/11 §6).
		{"secretsmanager", "get-secret-value"}: "",
		{"rds", "describe-db-instances"}:       "",
		{"ssm", "start-session"}:               RefusedCLICode,
		{"ecs", "execute-command"}:             RefusedCLICode,
		{"emr", "describe-cluster"}:            RefusedCLICode,
		{"s3api", "get-object"}:                "",
	} {
		c, ok := tab.Services[id[0]][id[1]]
		if !ok || c.Refused != want {
			t.Errorf("%v: found %v, refused %q, want %q", id, ok, c.Refused, want)
		}
	}
	// A waiter runs the operation itself, and prints none of its result.
	if c, ok := tab.Services["emr"]["wait cluster-running"]; !ok || c.Refused != "" {
		t.Errorf("emr wait cluster-running: found %v, %+v", ok, c)
	}
	// The CLI's own commands aren't in it.
	for _, id := range [][2]string{{"s3", "sync"}, {"s3", "presign"}, {"s3", "website"}, {"s3", "mb"}, {"s3", "rb"}, {"configure", "export-credentials"}, {"ecr", "get-login-password"}, {"cloudformation", "deploy"}} {
		if _, ok := tab.Services[id[0]][id[1]]; ok {
			t.Errorf("%v is in the table", id)
		}
	}
	for s, cmds := range tab.Services {
		for n, c := range cmds {
			for _, a := range c.Args {
				if a.Name == "cli-input-yaml" || a.Name == "generate-cli-skeleton" || a.Name == "endpoint-url" {
					t.Errorf("%s %s has --%s", s, n, a.Name)
				}
			}
		}
	}

	// The aws s3 commands (docs/11 OD5).
	if n := len(tab.Services["s3"]); n != 4 {
		t.Errorf("%d aws s3 commands", n)
	}
	for cmd, want := range map[string]Arg{
		"ls": {NArgs: "?", Path: PathS3},
		"cp": {NArgs: "2", Path: PathS3Stream, Required: true},
		"mv": {NArgs: "2", Path: PathS3, Required: true},
		"rm": {NArgs: "1", Path: PathS3, Required: true},
	} {
		a := arg(t, tab, "s3", cmd, "paths")
		if !a.Positional || a.NArgs != want.NArgs || a.Path != want.Path || a.Required != want.Required {
			t.Errorf("s3 %s: %+v", cmd, a)
		}
	}
	for _, n := range []string{"sse-c-key", "sse-c-copy-source-key", "follow-symlinks", "no-follow-symlinks", "case-conflict"} {
		if !arg(t, tab, "s3", "cp", n).Refused || !arg(t, tab, "s3", "mv", n).Refused {
			t.Errorf("aws s3 --%s isn't refused", n)
		}
	}

	// Where the CLI's index is wrong about how many values follow.
	for id, want := range map[[3]string]string{
		{"ec2", "modify-instance-attribute", "source-dest-check"}:            "?",
		{"ec2", "modify-instance-attribute", "no-source-dest-check"}:         "0",
		{"ec2", "run-instances", "secondary-private-ip-addresses"}:           "*",
		{"ec2", "run-instances", "dry-run"}:                                  "0",
		{"cloudsearch", "define-index-field", "facet-enabled"}:               "1",
		{"lambda", "update-function-configuration", "timeout"}:               "",
		{"sqs", "receive-message", "attribute-names"}:                        "*",
		{"ec2", "wait instance-running", "instance-ids"}:                     "*",
		{"cloudfront", "create-invalidation", "paths"}:                       "+",
		{"s3api", "get-object", "outfile"}:                                   "",
		{"ec2", "modify-instance-attribute", "no-ena-support"}:               "0",
		{"ec2", "modify-subnet-attribute", "map-public-ip-on-launch"}:        "?",
		{"secretsmanager", "delete-secret", "force-delete-without-recovery"}: "0",
	} {
		if a := arg(t, tab, id[0], id[1], id[2]); a.NArgs != want {
			t.Errorf("%v takes %q values, want %q", id, a.NArgs, want)
		}
	}
}

func TestEmbeddedSecrets(t *testing.T) {
	tab := load(t)
	for id, want := range map[[3]string]bool{
		{"secretsmanager", "put-secret-value", "secret-string"}:   true,
		{"secretsmanager", "put-secret-value", "secret-id"}:       false,
		{"ssm", "put-parameter", "value"}:                         true,
		{"rds", "create-db-instance", "master-user-password"}:     true,
		{"elasticache", "create-replication-group", "auth-token"}: true, // no mark
		{"ec2", "bundle-instance", "owner-sak"}:                   true, // the CLI's own
		{"ec2", "describe-instances", "next-token"}:               false,
		{"apigateway", "put-integration", "credentials"}:          false, // a role
		{"s3api", "put-object", "sse-customer-key"}:               true,
	} {
		if a := arg(t, tab, id[0], id[1], id[2]); a.Secret != want {
			t.Errorf("%v: secret %v, want %v", id, a.Secret, want)
		}
	}

	env := arg(t, tab, "lambda", "update-function-configuration", "environment")
	if env.Secret || !env.SecretKey("Variables") {
		t.Errorf("--environment: %+v", env)
	}
	doc := arg(t, tab, "secretsmanager", "put-secret-value", "cli-input-json")
	for k, want := range map[string]bool{
		"SecretString": true, "secretstring": true, "SecretBinary": true,
		"SecretId": false, "VersionStages": false,
		// Not in the model: judged by its name.
		"DB_PASSWORD": true, "apiToken": true, "Colour": false,
	} {
		if got := doc.SecretKey(k); got != want {
			t.Errorf("--cli-input-json %s: secret %v, want %v", k, got, want)
		}
	}
	// A key shown in one command's value isn't shown in another's.
	tags := arg(t, tab, "lambda", "tag-resource", "tags")
	if !tags.SecretKey("SecretId") || tags.SecretKey("team") {
		t.Error("keys of --tags aren't judged by their names")
	}
	whole := Arg{Secret: true}
	if !whole.SecretKey("anything") {
		t.Error("a key of a secret argument is shown")
	}
}

func TestDecode(t *testing.T) {
	zip := func(s string) string {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, _ = z.Write([]byte(s))
		_ = z.Close()
		return b.String()
	}
	for name, in := range map[string]string{
		"not gzip":      "x",
		"cut short":     zip(`{"version":"2.1.0"}`)[:20],
		"not JSON":      zip("x"),
		"unknown field": zip(`{"version":"2.1.0","services":{"a":{}},"more":1}`),
		"no version":    zip(`{"services":{"a":{}}}`),
		"no services":   zip(`{"version":"2.1.0"}`),
	} {
		if _, err := Decode(strings.NewReader(in)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := Decode(strings.NewReader(zip(`{"version":"2.1.0","services":{"a":{}}}`))); err != nil {
		t.Error(err)
	}
}

func TestParsePin(t *testing.T) {
	sum := strings.Repeat("0a", 32)
	good := "version 2.44.9\nx86_64 " + sum + "\naarch64 " + sum + "\n"
	p, err := ParsePin(good)
	if err != nil || p.Version != "2.44.9" || p.SHA256["aarch64"] != sum || p.String() != good {
		t.Errorf("%+v, %v", p, err)
	}
	for _, bad := range []string{
		"",
		"version 2.44.9\nx86_64 " + sum + "\n",
		good + "more\n",
		strings.Replace(good, "2.44.9", "2.44.9/../x", 1),
		strings.Replace(good, "2.44.9", "1.44.9", 1),
		strings.Replace(good, "version ", "", 1),
		strings.Replace(good, "aarch64", "arm64", 1),
		strings.Replace(good, sum, sum[:62], 1),
		strings.Replace(good, sum, strings.ToUpper(sum), 1),
	} {
		if _, err := ParsePin(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
