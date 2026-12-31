// Package table is the list of AWS CLI commands and arguments Nyyrikki
// accepts, generated from one pinned build of the CLI (docs/11 D5–D8, D12).
//
// Don't edit table.json.gz. README.md says how it is made and updated.
package table

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:embed table.json.gz
var embedded []byte

//go:embed pin.txt
var embeddedPin string

// Table is every modelled command of one CLI build.
type Table struct {
	// Version is the CLI version the table was generated from.
	Version string `json:"version"`
	// Services maps a service, as typed, to its operations, as typed. A
	// waiter is under "wait <waiter>".
	Services map[string]map[string]Command `json:"services"`
}

// Command is one API operation or waiter.
type Command struct {
	// Operation is the API operation, as "service:Operation" with the
	// model's names. Empty for the aws s3 commands, which call several.
	Operation string `json:"op"`
	// Refused says why the command must not run; empty if it may.
	Refused Refusal `json:"refused,omitempty"`
	// Args is empty for a refused command.
	Args []Arg `json:"args,omitempty"`
}

// Refusal is why a command that exists isn't allowed.
type Refusal string

const (
	// RefusedCredentials: its result holds a credential (docs/11 D7).
	RefusedCredentials Refusal = "credentials"
	// RefusedCLICode: the CLI runs code of its own under the operation's
	// name, so the model doesn't describe what it does (docs/11 D5).
	RefusedCLICode Refusal = "cli-code"
)

// Arg is one argument of a command.
type Arg struct {
	// Name is the full name, without dashes in front.
	Name string `json:"n"`
	// Type is the CLI's type: string, boolean, structure, list, ….
	Type string `json:"t"`
	// NArgs is how many values follow, in Python's argparse notation: ""
	// is exactly one; "*" any number; "+" one or more; "?" at most one; a
	// number is that many, so "0" is a switch.
	NArgs string `json:"c,omitempty"`
	// Required arguments must be there, unless cli-input-json is.
	Required bool `json:"r,omitempty"`
	// Positional arguments are given without a flag.
	Positional bool `json:"p,omitempty"`
	// Path marks a value the CLI opens as a file.
	Path Path `json:"f,omitempty"`
	// Repeat arguments may be given more than once: the CLI keeps them all.
	Repeat bool `json:"m,omitempty"`
	// Region marks a value that is a region the command runs in.
	Region bool `json:"g,omitempty"`
	// Refused arguments exist, but must not be given.
	Refused bool `json:"x,omitempty"`
	// Fields marks a string with fields of its own: the models say it holds
	// JSON, or the CLI's own code reads JSON or key=value from it.
	Fields bool `json:"d,omitempty"`
	// Code marks a value that holds what will run, itself or in a field.
	// That is shown even where the models mark it (docs/11 OD9).
	Code bool `json:"e,omitempty"`
	// Secret values are never shown.
	Secret bool `json:"s,omitempty"`
	// SecretKeys are the keys, at any depth of the value, whose values are
	// never shown.
	SecretKeys []string `json:"k,omitempty"`
	// ShownKeys are the keys that sound secret, but aren't.
	ShownKeys []string `json:"o,omitempty"`
}

// Path is what the CLI does with a value that is a bare path (docs/11 D6).
type Path string

const (
	// PathIn is read: only /dev/stdin is allowed.
	PathIn Path = "in"
	// PathOut is written: only /dev/stdout is allowed.
	PathOut Path = "out"
	// PathS3 is an s3:// address: anything else is a local path to the CLI
	// (docs/11 OD5).
	PathS3 Path = "s3"
	// PathS3Stream is that, or "-" for stdin or stdout.
	PathS3Stream Path = "s3-stream"
)

// Sounds matches the names that may hold a secret (docs/11 D8).
var Sounds = regexp.MustCompile(`(?i)password|secret|token|credential`)

// SecretKey reports whether the value under key, at any depth of a's value,
// must not be shown. A key the model doesn't have, such as one the agent
// chose in a map, is judged by its name alone.
func (a Arg) SecretKey(key string) bool {
	if a.Secret {
		return true
	}
	for _, k := range a.SecretKeys {
		if strings.EqualFold(k, key) {
			return true
		}
	}
	return Sounds.MatchString(key) && !slices.Contains(a.ShownKeys, key)
}

// Load returns the embedded table. It fails if the table isn't for the
// pinned version.
var Load = sync.OnceValues(func() (*Table, error) {
	pin, err := ParsePin(embeddedPin)
	if err != nil {
		return nil, err
	}
	t, err := Decode(bytes.NewReader(embedded))
	if err != nil {
		return nil, err
	}
	if t.Version != pin.Version {
		return nil, fmt.Errorf("aws table: generated from CLI %s, but %s is pinned", t.Version, pin.Version)
	}
	return t, nil
})

// Decode reads a gzipped table.
func Decode(r io.Reader) (*Table, error) {
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("aws table: %w", err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		return nil, fmt.Errorf("aws table: %w", err)
	}
	var t Table
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("aws table: %w", err)
	}
	if t.Version == "" || len(t.Services) == 0 {
		return nil, errors.New("aws table: empty")
	}
	return &t, nil
}

// Pin is the CLI build Nyyrikki uses (docs/11 D12).
type Pin struct {
	Version string
	// SHA256 of the official Linux zip, by architecture as AWS names it.
	SHA256 map[string]string
}

// Arches are the builds that are pinned.
var Arches = []string{"x86_64", "aarch64"}

var (
	versionRE = regexp.MustCompile(`^2\.[0-9]+\.[0-9]+$`)
	sumRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ParsePin reads pin.txt: a line "version V", then "ARCH SHA256" for each
// of Arches, and nothing else.
func ParsePin(s string) (Pin, error) {
	p := Pin{SHA256: map[string]string{}}
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	if len(lines) != 1+len(Arches) {
		return Pin{}, fmt.Errorf("aws cli pin: %d lines, not %d", len(lines), 1+len(Arches))
	}
	v, ok := strings.CutPrefix(lines[0], "version ")
	if !ok || !versionRE.MatchString(v) {
		return Pin{}, fmt.Errorf("aws cli pin: bad version line %q", lines[0])
	}
	p.Version = v
	for i, arch := range Arches {
		sum, ok := strings.CutPrefix(lines[i+1], arch+" ")
		if !ok || !sumRE.MatchString(sum) {
			return Pin{}, fmt.Errorf("aws cli pin: bad line %q, want %q and a SHA-256", lines[i+1], arch)
		}
		p.SHA256[arch] = sum
	}
	return p, nil
}

// String is the content of pin.txt.
func (p Pin) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "version %s\n", p.Version)
	for _, arch := range Arches {
		fmt.Fprintf(&b, "%s %s\n", arch, p.SHA256[arch])
	}
	return b.String()
}
