package main

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Tuhis/Nyyrikki/internal/awstarget/table"
)

// unpack puts the pinned build for arch into dir, for the executor image
// (docs/11 D12): the CLI itself in aws-cli, its notices in licenses.
func (t tool) unpack(ctx context.Context, arch, dir string) error {
	raw, err := os.ReadFile(filepath.Join(t.dir, "pin.txt"))
	if err != nil {
		return err
	}
	pin, err := table.ParsePin(string(raw))
	if err != nil {
		return err
	}
	if pin.SHA256[arch] == "" {
		return fmt.Errorf("no pinned build for %q", arch)
	}
	name, err := t.fetch(ctx, pin, arch)
	if err != nil {
		return err
	}
	z, err := zip.OpenReader(name)
	if err != nil {
		return err
	}
	defer func() { _ = z.Close() }()
	found := map[string]bool{}
	for _, f := range z.File {
		to := ""
		if rest, ok := strings.CutPrefix(f.Name, "aws/dist/"); ok {
			to = "aws-cli/" + rest
		} else if f.Name == "aws/THIRD_PARTY_LICENSES" {
			to = "licenses/aws-cli/THIRD_PARTY_LICENSES"
		}
		if to == "" || strings.HasSuffix(to, "/") {
			continue
		}
		if !filepath.IsLocal(to) || !f.Mode().IsRegular() {
			return fmt.Errorf("unexpected entry %q", f.Name)
		}
		if err := extract(f, filepath.Join(dir, to)); err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
		found[to] = true
	}
	if !found["aws-cli/aws"] || !found["licenses/aws-cli/THIRD_PARTY_LICENSES"] {
		return errors.New("the build has no aws/dist/aws or no aws/THIRD_PARTY_LICENSES")
	}
	return nil
}

func extract(f *zip.File, name string) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil { //nolint:gosec // another user runs it
		return err
	}
	r, err := f.Open()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	mode := os.FileMode(0o644)
	if f.Mode()&0o100 != 0 {
		mode = 0o755
	}
	w, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode) //nolint:gosec // checked by unpack
	if err != nil {
		return err
	}
	_, err = io.Copy(w, r) //nolint:gosec // a pinned file
	return errors.Join(err, w.Close())
}
