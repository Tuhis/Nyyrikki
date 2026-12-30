package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tuhis/Nyyrikki/internal/awstarget/table"
)

func TestUnpack(t *testing.T) {
	type entry struct {
		name string
		mode os.FileMode
	}
	good := []entry{{"aws/install", 0o755}, {"aws/dist/", os.ModeDir | 0o755}, {"aws/dist/aws", 0o755}, {"aws/dist/awscli/data/x", 0o644}, {"aws/THIRD_PARTY_LICENSES", 0o644}}
	for name, c := range map[string]struct {
		entries []entry
		arch    string
		badSum  bool
		want    string
	}{
		"good":         {entries: good, arch: "aarch64"},
		"wrong hash":   {entries: good, arch: "aarch64", badSum: true, want: "not the pinned"},
		"unknown arch": {entries: good, arch: "riscv64", want: "no pinned build"},
		"outside":      {entries: append(good[:len(good):len(good)], entry{"aws/dist/../../x", 0o644}), arch: "aarch64", want: ""},
		"link":         {entries: append(good[:len(good):len(good)], entry{"aws/dist/l", os.ModeSymlink | 0o777}), arch: "aarch64", want: "unexpected entry"},
		"twice":        {entries: append(good[:len(good):len(good)], good[2]), arch: "aarch64", want: "exists"},
		"no licences":  {entries: good[:4], arch: "aarch64", want: "THIRD_PARTY_LICENSES"},
		"no CLI":       {entries: good[3:], arch: "aarch64", want: "no aws/dist/aws"},
	} {
		t.Run(name, func(t *testing.T) {
			site, dir, to := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "a", "b")
			file := filepath.Join(site, zipName("2.0.1", "aarch64"))
			f, err := os.Create(file)
			if err != nil {
				t.Fatal(err)
			}
			z := zip.NewWriter(f)
			for _, e := range c.entries {
				h := &zip.FileHeader{Name: e.name}
				h.SetMode(e.mode)
				w, err := z.CreateHeader(h)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.HasSuffix(e.name, "/") {
					w.Write([]byte(e.name))
				}
			}
			if err := z.Close(); err != nil {
				t.Fatal(err)
			}
			f.Close()
			sum, err := hashFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if c.badSum {
				sum = strings.Repeat("0", 64)
			}
			pin := table.Pin{Version: "2.0.1", SHA256: map[string]string{"x86_64": sum, "aarch64": sum}}
			if err := os.WriteFile(filepath.Join(dir, "pin.txt"), []byte(pin.String()), 0o600); err != nil {
				t.Fatal(err)
			}
			err = tool{dir: dir, cache: t.TempDir(), base: server(t, site)}.unpack(t.Context(), c.arch, to)
			if name == "outside" {
				if _, serr := os.Stat(filepath.Join(filepath.Dir(to), "x")); err == nil || serr == nil {
					t.Fatalf("%v, %v", err, serr)
				}
				return
			}
			if c.want != "" {
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("%v, want %q", err, c.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for n, mode := range map[string]os.FileMode{"aws-cli/aws": 0o755, "aws-cli/awscli/data/x": 0o644, "licenses/aws-cli/THIRD_PARTY_LICENSES": 0o644} {
				if st, err := os.Stat(filepath.Join(to, n)); err != nil || st.Mode() != mode {
					t.Errorf("%s: %v %v", n, st, err)
				}
			}
		})
	}
}
