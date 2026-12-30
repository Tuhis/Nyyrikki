//go:build sshhost

package sshhost_test

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Tuhis/Nyyrikki/internal/audit"
	"github.com/Tuhis/Nyyrikki/internal/codes"
	"github.com/Tuhis/Nyyrikki/internal/sshca"
	"github.com/Tuhis/Nyyrikki/internal/sshtarget"
)

// noAudit is for a Runner that never runs anything.
type noAudit struct{}

func (noAudit) Append(context.Context, audit.Record) error { return nil }

// checkedHost is a set-up host and the Runner that checks it as nyyrikkid
// does after an enrollment, from outside the container.
type checkedHost struct {
	*host
	ip     string
	keys   *sshca.Set
	runner *sshtarget.Runner

	mu     sync.Mutex
	dialed func() // called after each connection made, if set
}

func newCheckedHost(t *testing.T, d distro) *checkedHost {
	t.Helper()
	c := &checkedHost{host: newHost(t, d)}
	user, hostCA := c.newCAKey("user"), c.newCAKey("host")
	dir := t.TempDir()
	files := sshca.Files{UserCA: filepath.Join(dir, "user-ca"), HostCA: filepath.Join(dir, "host-ca")}
	for f, k := range map[string]caKey{files.UserCA: user, files.HostCA: hostCA} {
		if err := os.WriteFile(f, k.pem, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keys := sshca.New(sshca.Options{Files: files})
	var err error
	if c.keys, err = keys.Load(); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.Gateway}}{{end}}", c.id).CombinedOutput()
	addrs := strings.Fields(string(out))
	if err != nil || len(addrs) != 2 {
		t.Fatalf("the container's address: %v\n%s", err, out)
	}
	c.ip = addrs[0]
	v := c.values("owner")
	v.caKeys, v.signers, v.sources = []string{user.line}, []string{user.line}, []string{addrs[1] + "/32"}
	c.mustSetup(v)
	c.runner, err = sshtarget.NewRunner(sshtarget.RunnerConfig{
		Targets:        map[string]sshtarget.Target{"db-1": {Name: "db-1", Address: net.JoinHostPort(c.ip, "22"), Host: c.ip}},
		CA:             sshtarget.NewCA(keys, v.sources, nil),
		ConnectTimeout: 10 * time.Second,
		Limits:         sshtarget.Limits{DefaultTimeout: time.Minute, MaxTimeout: time.Minute, MaxInteractive: time.Minute, MaxOutput: 1 << 20},
		Audit:          noAudit{},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			nc, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			c.mu.Lock()
			f := c.dialed
			c.mu.Unlock()
			if err == nil && f != nil {
				f()
			}
			return nc, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// installCert gives the host a new certificate, as an enrollment does,
// without reloading sshd.
func (c *checkedHost) installCert() *ssh.Certificate {
	c.t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.must("cat /etc/ssh/ssh_host_ed25519_key.pub")))
	if err != nil {
		c.t.Fatal(err)
	}
	cert, err := c.keys.SignHostCert(sshca.HostCert{Key: pub, Target: "db-1", Host: c.ip, Validity: time.Hour, Now: time.Now()})
	if err != nil {
		c.t.Fatal(err)
	}
	c.put(hostCertPath, string(ssh.MarshalAuthorizedKey(cert)))
	c.must("f=/etc/ssh/sshd_config.d/50-nyyrikki.conf; grep -q '^HostCertificate' $f || sed -i '1i HostCertificate " + hostCertPath + "' $f; $(command -v sshd || echo /usr/sbin/sshd) -t")
	return cert
}

// now runs cmd and returns as soon as it has: docker exec takes far
// longer to exit than sshd's gap lasts, so it reads cmd's output instead.
func (c *checkedHost) now(cmd string) {
	c.t.Helper()
	x := exec.Command("docker", "exec", c.id, "sh", "-c", cmd+" && echo done && sleep 1")
	p, err := x.StdoutPipe()
	if err != nil {
		c.t.Fatal(err)
	}
	if err := x.Start(); err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { _ = x.Wait() })
	if l, err := bufio.NewReader(p).ReadString('\n'); l != "done\n" {
		c.t.Fatalf("%s: %q %v", cmd, l, err)
	}
}

func (c *checkedHost) setDialed(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dialed = f
}

func (c *checkedHost) check(t *testing.T, cert *ssh.Certificate) ([]sshtarget.ProbeAccount, error) {
	t.Helper()
	return c.runner.Probe(t.Context(), "db-1", cert, []string{"owner"}, func(_, _, _ string) error { return nil })
}

func (c *checkedHost) mustCheck(t *testing.T, cert *ssh.Certificate) {
	t.Helper()
	got, err := c.check(t, cert)
	if err != nil || got[0].Status != sshtarget.ProbeOK {
		t.Fatalf("the check during sshd's reload: %+v %v", got, err)
	}
}

// TestEnrollCheckDuringReload: nyyrikkid's check after an enrollment
// (docs/08 D7) succeeds although the setup asks for it while sshd is
// still reloading, on each distribution's sshd; a host whose sshd is
// gone is still reported as unreachable, in bounded time.
func TestEnrollCheckDuringReload(t *testing.T) {
	t.Parallel()
	forEachDistro(t, func(t *testing.T, d distro) {
		c := newCheckedHost(t, d)

		// sshd is slow to act on the signal: it is stopped until the check
		// has connected, so the connection reaches the sshd that doesn't
		// have the certificate yet, or dies with its socket.
		t.Run("before the socket closes", func(t *testing.T) {
			cert := c.installCert()
			c.now(`p=$(cat /run/sshd.pid) && kill -STOP "$p" && kill -HUP "$p"`)
			var once sync.Once
			c.setDialed(func() { once.Do(func() { c.now(`kill -CONT "$(cat /run/sshd.pid)"`) }) })
			defer c.setDialed(nil)
			c.mustCheck(t, cert)
		})

		// sshd is slow to start again: a reload executes the path sshd was
		// started with, here a script that waits first, so the socket stays
		// closed for a second.
		t.Run("while the socket is closed", func(t *testing.T) {
			cert := c.installCert()
			c.must(`mv /usr/sbin/sshd /usr/sbin/sshd.real
printf '#!/bin/sh\nsleep 1\nexec /usr/sbin/sshd.real "$@"\n' > /usr/sbin/sshd
chmod 0755 /usr/sbin/sshd`)
			c.now(`kill -HUP "$(cat /run/sshd.pid)"`)
			c.mustCheck(t, cert)
		})

		t.Run("no sshd", func(t *testing.T) {
			cert := c.installCert()
			c.must("pkill -x 'sshd(.real)?' || pkill sshd")
			start := time.Now()
			if _, err := c.check(t, cert); codes.DetailOf(err) != codes.DetailHostUnreachable {
				t.Fatalf("the check of a host without sshd: %v", err)
			}
			if took := time.Since(start); took > 20*time.Second {
				t.Fatalf("an unreachable host was reported after %v", took)
			}
		})
	})
}
