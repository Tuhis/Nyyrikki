package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// reviewed is what people decided about the parts of a build that its models
// don't settle. Every entry must be used, so that the lists don't keep
// decisions about things that are gone.
type reviewed struct {
	args    map[string]*argReview    // "service command --arg"; "*" for service or command
	ops     map[string]*opReview     // "service:Operation"
	outputs map[string]*outputReview // "service:Shape.Member"
	secrets map[string]*nameReview   // "Name", or "service:Name" for one service
}

type argReview struct {
	class   string   // see arguments.txt
	members []string // the operation's parameters it sets
	nargs   *string  // where the CLI's index has it wrong
	wide    bool     // for every command of a service
	line    string
	used    bool
}

type opReview struct {
	class string   // credentials, cli-code, allow
	names []string // what an "allow" covers in the operation's result
	line  string
	used  bool
}

// opSetSyntax matches what opSet returns.
var opSetSyntax = regexp.MustCompile(`^[1-9][0-9]*:[0-9a-f]{8}$`)

// outputReview is a name in results that is no reason to refuse, in one set
// of operations (see opSet). Another operation needs another look.
type outputReview struct {
	set  string
	line string
	ops  map[string]bool
}

type nameReview struct {
	class string // secret, shown, identifier, code
	line  string
	used  bool
	// For code: what was reviewed, and what this build has (see opSet): where
	// each operation has it, and the fields below it.
	set   string
	found map[string]bool
}

func readReviewed(dir string) (*reviewed, error) {
	r := &reviewed{args: map[string]*argReview{}, ops: map[string]*opReview{}, outputs: map[string]*outputReview{}, secrets: map[string]*nameReview{}}
	err := readList(filepath.Join(dir, "arguments.txt"), func(line string, f []string) error {
		if len(f) < 4 || !strings.HasPrefix(f[2], "--") {
			return fmt.Errorf("want: service command --argument class [member…] [nargs=N]")
		}
		a := &argReview{class: f[3], wide: f[0] != "*" && f[1] == "*", line: line}
		for _, x := range f[4:] {
			if n, ok := strings.CutPrefix(x, "nargs="); ok {
				a.nargs = &n
			} else {
				a.members = append(a.members, x)
			}
		}
		switch a.class {
		case "value", "fields", "secret", "refuse", "stdin", "stdout", "repeat", "region", "s3", "s3-stream":
		default:
			return fmt.Errorf("unknown class %q", a.class)
		}
		if a.wide && f[0] != s3Service && len(a.members) == 0 {
			return fmt.Errorf("a whole service's entry must name the member it renames")
		}
		k := strings.Join(f[:3], " ")
		if r.args[k] != nil {
			return fmt.Errorf("a second entry for %s", k)
		}
		r.args[k] = a
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = readList(filepath.Join(dir, "operations.txt"), func(line string, f []string) error {
		if len(f) < 2 || strings.Count(f[0], ":") != 1 {
			return fmt.Errorf("want: service:Operation class [names] [reason]")
		}
		o := &opReview{class: f[1], line: line}
		switch f[1] {
		case "credentials", "cli-code":
		case "allow":
			if len(f) < 4 {
				return fmt.Errorf("allow needs the names it covers and a reason")
			}
			o.names = strings.Split(f[2], ",")
		default:
			return fmt.Errorf("unknown class %q", f[1])
		}
		if r.ops[f[0]] != nil {
			return fmt.Errorf("a second entry for %s", f[0])
		}
		r.ops[f[0]] = o
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = readList(filepath.Join(dir, "outputs.txt"), func(line string, f []string) error {
		if len(f) < 3 || strings.Count(f[0], ":") != 1 || !opSetSyntax.MatchString(f[1]) {
			return fmt.Errorf("want: service:Name operations:hash reason")
		}
		if r.outputs[f[0]] != nil {
			return fmt.Errorf("a second entry for %s", f[0])
		}
		r.outputs[f[0]] = &outputReview{set: f[1], line: line, ops: map[string]bool{}}
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = readList(filepath.Join(dir, "secrets.txt"), func(line string, f []string) error {
		if len(f) != 2 && (len(f) != 3 || f[1] != "code") {
			return fmt.Errorf("want: Name class, service:Name class, or service:Name code set")
		}
		n := &nameReview{class: f[1], line: line, found: map[string]bool{}}
		switch f[1] {
		case "secret", "shown", "identifier":
		case "code":
			if len(f) != 3 || !strings.Contains(f[0], ":") || !opSetSyntax.MatchString(f[2]) {
				return fmt.Errorf("want: service:Name code number:hash")
			}
			n.set = f[2]
		default:
			return fmt.Errorf("unknown class %q", f[1])
		}
		if r.secrets[f[0]] != nil {
			return fmt.Errorf("a second entry for %s", f[0])
		}
		r.secrets[f[0]] = n
		return nil
	})
	return r, err
}

// readList calls f for each line of name that isn't empty or a comment.
func readList(name string, f func(line string, fields []string) error) error {
	b, err := os.ReadFile(name) //nolint:gosec // the caller's own list
	if err != nil {
		return err
	}
	for i, line := range strings.Split(string(b), "\n") {
		text, _, _ := strings.Cut(line, "#")
		fields := strings.Fields(text)
		if len(fields) == 0 {
			continue
		}
		where := fmt.Sprintf("%s:%d: %s", filepath.Base(name), i+1, strings.Join(fields, " "))
		if err := f(where, fields); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
	}
	return nil
}

// arg finds the entry for one argument: its own, its service's, or the one
// for every service.
func (r *reviewed) arg(service, cmd, name string) *argReview {
	for _, k := range []string{service + " " + cmd, service + " *", "* *"} {
		if a := r.args[k+" --"+name]; a != nil {
			a.used = true
			return a
		}
	}
	return nil
}

// secret finds the entry for a name: the service's, or the general one.
func (r *reviewed) secret(service, name string) *nameReview {
	if n := r.secrets[service+":"+name]; n != nil {
		return n
	}
	return r.secrets[name]
}

func (r *reviewed) unused() []string {
	var out []string
	for _, a := range r.args {
		if !a.used {
			out = append(out, a.line)
		}
	}
	for _, o := range r.ops {
		if !o.used {
			out = append(out, o.line)
		}
	}
	for _, n := range r.outputs {
		if len(n.ops) == 0 {
			out = append(out, n.line)
		}
	}
	for _, n := range r.secrets {
		if !n.used {
			out = append(out, n.line)
		}
	}
	return out
}
