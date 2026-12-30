//go:build e2e

package e2e

import (
	"strings"
	"testing"
	"time"

	"github.com/Tuhis/Nyyrikki/test/stack"
)

// AWS targets of both kinds next to the others (docs/11 §5.4). No request
// to them is ever approved here, so nothing calls AWS: the account and the
// key don't exist.
const (
	awsTargets = `  - name: aws-prod
    description: an account that starts from the ServiceAccount
    aws:
      accountID: "123456789012"
      regions: [eu-north-1]
      roleARN: arn:aws:iam::123456789012:role/nyyrikki-owner
      baseRoleARN: arn:aws:iam::123456789012:role/nyyrikki-base
  - name: aws-lab
    description: an account that starts from an access key
    aws:
      accountID: "210987654321"
      regions: [eu-north-1]
      roleARN: arn:aws:iam::210987654321:role/nyyrikki-owner
      secretName: nyyrikki-aws-lab
`
	awsValues = `aws: {executor: {image: {repository: nyyrikki-aws-executor}}}
`
)

func (e *env) createAWSSecret(t *testing.T) {
	t.Helper()
	e.kubectl(t, "-n", namespace, "create", "secret", "generic", "nyyrikki-aws-lab", "--from-literal=credentials.json={}")
}

// mounts returns where the container of nyyrikkid's pod has something
// mounted, as the node's kernel tells it.
func (e *env) mounts(t *testing.T, container string) []string {
	t.Helper()
	node := func(args ...string) string {
		out, err := stack.Run("docker", append([]string{"exec", clusterName + "-control-plane"}, args...)...)
		must(t, err)
		return strings.TrimSpace(out)
	}
	id := node("crictl", "ps", "--label", "io.kubernetes.pod.namespace="+namespace, "--label", "io.kubernetes.container.name="+container, "-q")
	if id == "" || strings.Contains(id, "\n") {
		t.Fatalf("containers named %s: %q", container, id)
	}
	pid := node("crictl", "inspect", "-o", "go-template", "--template", "{{.info.pid}}", id)
	var out []string
	for _, l := range strings.Split(node("cat", "/proc/"+pid+"/mountinfo"), "\n") {
		if f := strings.Fields(l); len(f) > 4 {
			out = append(out, f[4])
		}
	}
	return out
}

// checkAWS covers docs/11 G9 and the part of G13 a cluster decides: the
// executor starts next to nyyrikkid, can sandbox the CLI under the
// container runtime's seccomp profile, and has nothing mounted but its own
// two directories.
func (e *env) checkAWS(t *testing.T, agent *cli) {
	deadline := time.Now().Add(2 * time.Minute)
	for {
		log := e.kubectl(t, "-n", namespace, "logs", "deploy/"+stack.Release+"-nyyrikki", "-c", "aws-executor")
		if strings.Contains(log, "aws executor ready") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the executor isn't ready:\n%s", log)
		}
		time.Sleep(2 * time.Second)
	}

	const socketDir, token = "/run/nyyrikki-aws", "/var/run/secrets/kubernetes.io/serviceaccount"
	got := map[string]bool{}
	for _, m := range e.mounts(t, "aws-executor") {
		got[m] = true
		switch {
		case m == "/", m == socketDir, m == socketDir+"-runs":
		// What a container runtime gives every container.
		case m == "/etc/hosts", m == "/etc/hostname", m == "/etc/resolv.conf":
		case m == "/proc", m == "/dev", m == "/sys":
		case strings.HasPrefix(m, "/proc/"), strings.HasPrefix(m, "/dev/"), strings.HasPrefix(m, "/sys/"):
		default:
			t.Errorf("the executor has %s mounted", m)
		}
	}
	if !got[socketDir] || !got[socketDir+"-runs"] {
		t.Errorf("the executor's mounts: %v", got)
	}
	// The same look at nyyrikkid's container finds the token.
	found := false
	for _, m := range e.mounts(t, "nyyrikkid") {
		// /var/run may be a link to /run in the image.
		found = found || strings.TrimPrefix(m, "/var") == strings.TrimPrefix(token, "/var")
	}
	if !found {
		t.Error("nyyrikkid has no ServiceAccount token")
	}

	if r := agent.run(t, "", "targets"); r.code != 0 || !strings.Contains(r.stdout, "aws-prod") || !strings.Contains(r.stdout, "aws-lab") {
		t.Errorf("targets: %+v", r)
	}
	before := len(e.tg.Sent(t))
	if r := agent.run(t, "", "run", "--reason", "x", "aws-prod", "--", "iam", "create-access-key"); r.code == 0 || !strings.Contains(r.stderr, "invalid_request") {
		t.Errorf("a command that returns a credential: %+v", r)
	}
	if n := len(e.tg.Sent(t)); n != before {
		t.Error("a refused command reached the approver")
	}
}
