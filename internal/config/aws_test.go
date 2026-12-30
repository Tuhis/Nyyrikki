package config

import (
	"strings"
	"testing"

	"github.com/Tuhis/Nyyrikki/internal/codes"
)

const awsTarget = `  - name: aws-prod
    description: Production AWS account
    humans: [owner]
    aws:
      account_id: "012345678901"
      regions: [eu-north-1, us-east-1]
      human_roles:
        owner: arn:aws:iam::012345678901:role/people/nyyrikki-owner
      credentials:
        web_identity:
          role_arn: arn:aws:iam::012345678901:role/nyyrikki-base
          token_file: /var/run/secrets/nyyrikki/aws/token
`

func withAWSTarget(t *testing.T) string {
	t.Helper()
	return strings.Replace(valid(t), "\nssh:\n", "\n"+awsTarget+"ssh:\n", 1)
}

// docs/11 §5.4: every knob is read, and has its default.
func TestAWSTarget(t *testing.T) {
	c, err := Parse([]byte(withAWSTarget(t)))
	if err != nil {
		t.Fatal(err)
	}
	a, ok := c.TargetByName("aws-prod")
	if !ok || a.Type() != codes.TypeAWS || a.AWS.AccountID != "012345678901" || len(a.AWS.Regions) != 2 || a.AWS.Regions[0] != "eu-north-1" ||
		a.AWS.HumanRoles["owner"] != "arn:aws:iam::012345678901:role/people/nyyrikki-owner" || a.AWS.Credentials.AccessKeyFile != "" ||
		a.AWS.Credentials.WebIdentity.RoleARN != "arn:aws:iam::012345678901:role/nyyrikki-base" ||
		a.AWS.Credentials.WebIdentity.TokenFile != "/var/run/secrets/nyyrikki/aws/token" {
		t.Fatalf("aws target %+v", a.AWS)
	}
	if c.AWS.ExecutorSocket != "/run/nyyrikki-aws/executor.sock" || c.AWS.MaxConcurrent != 4 {
		t.Fatalf("defaults %+v", c.AWS)
	}
	set := strings.Replace(withAWSTarget(t), "\nssh:\n", "\naws:\n  executor_socket: /run/x.sock\n  max_concurrent: 2\nssh:\n", 1)
	if c, err = Parse([]byte(set)); err != nil || c.AWS != (AWS{ExecutorSocket: "/run/x.sock", MaxConcurrent: 2}) {
		t.Fatalf("aws block %+v, %v", c, err)
	}
	web := awsTarget[strings.Index(awsTarget, "        web_identity:"):]
	key := strings.Replace(withAWSTarget(t), web, "        access_key_file: /etc/nyyrikki/aws/aws-prod/credentials.json\n", 1)
	if c, err = Parse([]byte(key)); err != nil {
		t.Fatal(err)
	}
	if a, _ = c.TargetByName("aws-prod"); a.AWS.Credentials.AccessKeyFile != "/etc/nyyrikki/aws/aws-prod/credentials.json" || a.AWS.Credentials.WebIdentity != nil {
		t.Fatalf("credentials %+v", a.AWS.Credentials)
	}
}

func TestAWSTargetInvalid(t *testing.T) {
	role := "        owner: arn:aws:iam::012345678901:role/people/nyyrikki-owner\n"
	web := awsTarget[strings.Index(awsTarget, "        web_identity:"):]
	block := func(s string) [2]string { return [2]string{"\nssh:\n", "\naws:\n  " + s + "\nssh:\n"} }
	for name, c := range map[string][2]string{
		"no account":             {"      account_id: \"012345678901\"\n", ""},
		"a short account":        {"account_id: \"012345678901\"", "account_id: \"12345678901\""},
		"no regions":             {"regions: [eu-north-1, us-east-1]", "regions: []"},
		"a region twice":         {"regions: [eu-north-1, us-east-1]", "regions: [us-east-1, us-east-1]"},
		"a host as region":       {"regions: [eu-north-1, us-east-1]", "regions: [evil.com/x]"},
		"no role":                {"      human_roles:\n" + role, ""},
		"a role for a stranger":  {role, role + "        ghost: arn:aws:iam::012345678901:role/ghost\n"},
		"another account's role": {role, "        owner: arn:aws:iam::999999999999:role/nyyrikki-owner\n"},
		"a user":                 {role, "        owner: arn:aws:iam::012345678901:user/nyyrikki-owner\n"},
		"a role with a space":    {role, "        owner: \"arn:aws:iam::012345678901:role/x y\"\n"},
		"a role with a newline":  {role, "        owner: \"arn:aws:iam::012345678901:role/x\\n\"\n"},
		"no credentials":         {"      credentials:\n" + web, ""},
		"both credentials":       {web, web + "        access_key_file: /etc/x\n"},
		"a relative key file":    {web, "        access_key_file: x\n"},
		"no base role":           {"          role_arn: arn:aws:iam::012345678901:role/nyyrikki-base\n", ""},
		"a relative token file":  {"token_file: /var/run", "token_file: var/run"},
		"an endpoint":            {"      account_id:", "      endpoint_url: https://evil.example\n      account_id:"},
		"aws and kubernetes":     {"    aws:\n", "    kubernetes:\n      in_cluster: true\n    aws:\n"},
		"aws and ssh":            {"    aws:\n", "    ssh:\n      address: db-2.example.com\n    aws:\n"},
		"aws and sops":           {"    aws:\n", "    sops:\n      gcp_kms:\n        credentials_file: /x\n    aws:\n"},
		"a relative socket":      block("executor_socket: x.sock"),
		"no runs":                block("max_concurrent: 0"),
		"too many runs":          block("max_concurrent: 33"),
	} {
		t.Run(name, func(t *testing.T) {
			src := withAWSTarget(t)
			if !strings.Contains(src, c[0]) {
				t.Fatalf("fixture lacks %q", c[0])
			}
			if _, err := Parse([]byte(strings.Replace(src, c[0], c[1], 1))); err == nil || !strings.Contains(strings.ToLower(err.Error()), "aws") {
				t.Fatalf("got %v", err)
			}
		})
	}
	unused := strings.Replace(valid(t), "\nssh:\n", "\naws:\n  max_concurrent: 2\nssh:\n", 1)
	if _, err := Parse([]byte(unused)); err == nil {
		t.Error("an aws block without an AWS target was accepted")
	}
}

func TestAWSRoleName(t *testing.T) {
	for arn, want := range map[string]string{
		"arn:aws:iam::123456789012:role/nyyrikki-owner":    "nyyrikki-owner",
		"arn:aws-cn:iam::123456789012:role/a/b/c":          "a/b/c",
		"arn:aws:sts::123456789012:assumed-role/a/session": "",
		"": "",
	} {
		if got := AWSRoleName(arn); got != want {
			t.Errorf("%s: %q", arn, got)
		}
	}
}

// STS takes a source identity of at least two characters.
func TestAWSShortHumanID(t *testing.T) {
	c, err := Parse([]byte(withAWSTarget(t)))
	if err != nil {
		t.Fatal(err)
	}
	target, _ := c.TargetByName("aws-prod")
	a := *target.AWS
	for id, ok := range map[string]bool{"o": false, "ow": true} {
		a.HumanRoles = map[string]string{id: "arn:aws:iam::012345678901:role/x"}
		if errs := validateAWSTarget(&a, []string{id}); (len(errs) == 0) != ok {
			t.Errorf("%q: %v", id, errs)
		}
	}
}
