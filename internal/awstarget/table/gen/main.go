// Command gen makes the table of AWS CLI commands from the pinned build of
// the CLI and the reviewed lists (docs/11 D12). See ../README.md.
//
//	go run ./internal/awstarget/table/gen                write the table
//	go run ./internal/awstarget/table/gen -check         fail if it would change
//	go run ./internal/awstarget/table/gen -pin 2.45.0    take a version in
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/Tuhis/Nyyrikki/internal/awstarget/table"
)

// The AWS CLI team's signing key, from AWS's installation guide.
//
//go:embed aws-cli-team.asc
var signingKey string

const (
	signerFingerprint = "fb5db77fd5c118b80511ada8a6310acc4672475c"
	downloads         = "https://awscli.amazonaws.com"
	maxZip            = 512 << 20
)

type tool struct {
	dir   string // the table package
	cache string // where downloads are kept
	base  string // where they come from
	out   io.Writer
}

func main() {
	check := flag.Bool("check", false, "fail if the table would change, instead of writing it")
	pin := flag.String("pin", "", "take in this CLI version: verify AWS's signature, then pin and generate")
	dir := flag.String("dir", "internal/awstarget/table", "the table package")
	unpack := flag.String("unpack", "", "only put the pinned build into this directory, for the executor image")
	arch := flag.String("arch", table.Arches[0], "the build to unpack")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cache, err := os.UserCacheDir()
	if err == nil {
		t := tool{dir: *dir, cache: filepath.Join(cache, "nyyrikki-awscli"), base: downloads, out: os.Stdout}
		if *unpack != "" {
			err = t.unpack(ctx, *arch, *unpack)
		} else {
			err = t.run(ctx, *pin, *check)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "aws-table:", err)
		os.Exit(1)
	}
}

func (t tool) run(ctx context.Context, newVersion string, check bool) error {
	if newVersion != "" {
		if check {
			return errors.New("-pin and -check don't go together")
		}
		if err := t.pin(ctx, newVersion); err != nil {
			return err
		}
	}
	raw, err := os.ReadFile(filepath.Join(t.dir, "pin.txt"))
	if err != nil {
		return err
	}
	pin, err := table.ParsePin(string(raw))
	if err != nil {
		return err
	}
	zip, err := t.fetch(ctx, pin, table.Arches[0])
	if err != nil {
		return err
	}
	return t.generate(zip, pin.Version, check)
}

// generate makes the table from the build at zip, and writes or compares it.
func (t tool) generate(zip, version string, check bool) error {
	b, err := readBuild(zip)
	if err != nil {
		return err
	}
	rev, err := readReviewed(filepath.Join(t.dir, "reviewed"))
	if err != nil {
		return err
	}
	tab, problems := generate(b, version, rev)
	if len(problems) > 0 {
		for _, p := range problems {
			_, _ = fmt.Fprintln(t.out, p)
		}
		return fmt.Errorf("%d things to review in %s", len(problems), filepath.Join(t.dir, "reviewed"))
	}
	name := filepath.Join(t.dir, "table.json.gz")
	old, err := readTable(name)
	if err != nil && (check || !errors.Is(err, os.ErrNotExist)) {
		return err
	}
	want, err := json.Marshal(tab)
	if err != nil {
		return err
	}
	// The content is compared, not the file: how well it compresses may
	// differ between Go versions.
	have, err := json.Marshal(old)
	if err != nil {
		return err
	}
	if bytes.Equal(want, have) {
		_, _ = fmt.Fprintf(t.out, "the table matches AWS CLI %s\n", version)
		return nil
	}
	t.report(old, tab)
	if check {
		return fmt.Errorf("the table doesn't match AWS CLI %s and the reviewed lists: run go run ./internal/awstarget/table/gen", version)
	}
	var buf bytes.Buffer
	z, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return err
	}
	if _, err := z.Write(want); err != nil {
		return err
	}
	if err := z.Close(); err != nil {
		return err
	}
	return os.WriteFile(name, buf.Bytes(), 0o644) //nolint:gosec // a source file
}

func readTable(name string) (*table.Table, error) {
	f, err := os.Open(name) //nolint:gosec // the repository's own file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return table.Decode(f)
}

// report lists the commands that appeared, went away or changed. The table
// is compressed, so its diff shows nothing.
func (t tool) report(old, now *table.Table) {
	flat := func(x *table.Table) map[string]table.Command {
		out := map[string]table.Command{}
		if x != nil {
			for s, cmds := range x.Services {
				for n, c := range cmds {
					out[s+" "+n] = c
				}
			}
		}
		return out
	}
	a, b := flat(old), flat(now)
	var lines []string
	for k, c := range b {
		was, ok := a[k]
		switch {
		case !ok && c.Refused != "":
			lines = append(lines, "+ "+k+" (refused: "+string(c.Refused)+")")
		case !ok:
			lines = append(lines, "+ "+k)
		case was.Refused != c.Refused:
			lines = append(lines, fmt.Sprintf("~ %s: refused %q, was %q", k, c.Refused, was.Refused))
		case !reflect.DeepEqual(was, c):
			lines = append(lines, "~ "+k+": "+argChanges(was.Args, c.Args))
		}
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			lines = append(lines, "- "+k)
		}
	}
	slices.SortFunc(lines, func(x, y string) int { return strings.Compare(x[2:]+x[:1], y[2:]+y[:1]) })
	_, _ = fmt.Fprintf(t.out, "%d commands changed\n", len(lines))
	for _, l := range lines {
		_, _ = fmt.Fprintln(t.out, l)
	}
}

func argChanges(old, now []table.Arg) string {
	var out []string
	find := func(in []table.Arg, name string) (table.Arg, bool) {
		i := slices.IndexFunc(in, func(a table.Arg) bool { return a.Name == name })
		if i < 0 {
			return table.Arg{}, false
		}
		return in[i], true
	}
	for _, a := range now {
		if was, ok := find(old, a.Name); !ok {
			out = append(out, "+--"+a.Name)
		} else if !reflect.DeepEqual(was, a) {
			out = append(out, "~--"+a.Name)
		}
	}
	for _, a := range old {
		if _, ok := find(now, a.Name); !ok {
			out = append(out, "---"+a.Name)
		}
	}
	if len(out) == 0 {
		return "order of arguments"
	}
	return strings.Join(out, " ")
}

func zipName(version, arch string) string {
	return "awscli-exe-linux-" + arch + "-" + version + ".zip"
}

// fetch returns the pinned zip from the cache, or downloads it. Either way
// its hash is the pinned one.
func (t tool) fetch(ctx context.Context, pin table.Pin, arch string) (string, error) {
	name := filepath.Join(t.cache, zipName(pin.Version, arch))
	if sum, err := hashFile(name); err == nil && sum == pin.SHA256[arch] {
		return name, nil
	}
	if err := t.download(ctx, zipName(pin.Version, arch), name); err != nil {
		return "", err
	}
	sum, err := hashFile(name)
	if err != nil {
		return "", err
	}
	if sum != pin.SHA256[arch] {
		return "", fmt.Errorf("%s has SHA-256 %s, not the pinned %s", filepath.Base(name), sum, pin.SHA256[arch])
	}
	return name, nil
}

// pin takes a version in: both builds must carry AWS's signature.
func (t tool) pin(ctx context.Context, version string) error {
	keys, err := readSigningKey(signingKey, signerFingerprint)
	if err != nil {
		return err
	}
	p := table.Pin{Version: version, SHA256: map[string]string{}}
	for _, arch := range table.Arches {
		n := zipName(version, arch)
		file := filepath.Join(t.cache, n)
		if err := t.download(ctx, n, file); err != nil {
			return err
		}
		if err := t.download(ctx, n+".sig", file+".sig"); err != nil {
			return err
		}
		if err := verify(keys, file, file+".sig"); err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		if p.SHA256[arch], err = hashFile(file); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(t.out, "%s: signature by the AWS CLI team verified\n", n)
	}
	if _, err := table.ParsePin(p.String()); err != nil {
		return err
	}
	// The table is generated from the first build only.
	first, second := filepath.Join(t.cache, zipName(version, table.Arches[0])), filepath.Join(t.cache, zipName(version, table.Arches[1]))
	if err := sameCommands(first, second); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(t.dir, "pin.txt"), []byte(p.String()), 0o644) //nolint:gosec // a source file
}

// sameCommands fails if two builds don't have the same commands and models.
func sameCommands(a, b string) error {
	x, err := readBuild(a)
	if err != nil {
		return err
	}
	y, err := readBuild(b)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(x, y) {
		return fmt.Errorf("%s and %s don't have the same commands", filepath.Base(a), filepath.Base(b))
	}
	return nil
}

func readSigningKey(armored, fingerprint string) (openpgp.EntityList, error) {
	keys, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armored))
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	if len(keys) != 1 || hex.EncodeToString(keys[0].PrimaryKey.Fingerprint) != fingerprint {
		return nil, fmt.Errorf("signing key: not the one key with fingerprint %s", fingerprint)
	}
	return keys, nil
}

func verify(keys openpgp.EntityList, file, sig string) error {
	f, err := os.Open(file) //nolint:gosec // just downloaded
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	s, err := os.Open(sig) //nolint:gosec // just downloaded
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	if _, err := openpgp.CheckDetachedSignature(keys, f, s, nil); err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	return nil
}

// download writes base/remote to name, whole or not at all.
func (t tool) download(ctx context.Context, remote, name string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.base+"/"+remote, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", remote, resp.Status)
	}
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(name), ".download-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // gone already if renamed
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxZip+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("%s: %w", remote, err)
	}
	if n > maxZip {
		return fmt.Errorf("%s: over %d bytes", remote, maxZip)
	}
	return os.Rename(f.Name(), name)
}

func hashFile(name string) (string, error) {
	f, err := os.Open(name) //nolint:gosec // the cache's own file
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
