package main

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/Tuhis/Nyyrikki/internal/awstarget/table"
)

// aliases are the services whose command isn't their model's directory.
var aliases = map[string]string{"s3api": "s3", "deploy": "codedeploy", "configservice": "config"}

// s3Commands are the high-level "aws s3" commands that are offered (docs/11
// OD5). They are the CLI's own code, so every argument of theirs is reviewed.
// The service shares its name with the model of "aws s3api".
var s3Commands = map[string]bool{"ls": true, "cp": true, "mv": true, "rm": true}

const s3Service = "s3"

// left out of the table: docs/11 D5 refuses them for every command.
var leftOut = map[string]bool{"cli-input-yaml": true, "generate-cli-skeleton": true}

// The search for operations that return a credential (docs/11 D7). It goes by
// name, so it is broad: a name that holds none is on the reviewed list
// outputs.txt.
var (
	// credentialOutput matches an output member that may hold one.
	credentialOutput = regexp.MustCompile(`(?i)password|secret|token|credential|privatekey|apikey|passphrase|presharedkey|streamkey|` +
		`auth_?(code|key)|mackey|stringseed|keymaterial|contextassertion|gatewayconfiguration$|sampleconfiguration$|` +
		`activation(code|key)|(unlock|challenge|device|invite|credit)code$|registrationscript|personalpin`)
	// notCredentialOutput matches the endings that make it something else: a
	// pointer to a secret, a setting, or a paging or revision token.
	notCredentialOutput = regexp.MustCompile(`(?i)(arns?|ids?|names?|version|status|type|endpoint|url|jsonkey|xpath|param|header|expression|` +
		`(next|pagination|page|client|clientrequest|change|idempotency|update|lock|continuation|creation|forward|backward|sequence|version)token)$`)
	// credentialPart matches the member that holds the secret itself, in a
	// structure that has, or is used under, a matching name: "value" in an
	// ApiKey.
	credentialPart = regexp.MustCompile(`(?i)^(value|key|secret|literal)$`)
	// resultShape matches what the models add to the name of a whole result.
	resultShape = regexp.MustCompile(`(Response|Result|Output)$`)
	// credentialURL matches an output member for an address that lets in
	// whoever opens it, and urlOperation an operation that makes any address.
	credentialURL = regexp.MustCompile(`(?i)(signed|login|signin|stream|embed|authoriz(ed|ation)|registration|ui|webhook|invitation|bundle).*ur[li]s?$`)
	urlOperation  = regexp.MustCompile(`(?i)ur[li]s?$`)
)

// generator turns a build into a table, collecting everything nobody has
// reviewed instead of stopping at the first.
type generator struct {
	op       string // the operation being described
	rev      *reviewed
	problems map[string]bool
}

// keys are the names below an argument that sound secret or are.
type keys struct {
	secret, shown map[string]bool
	code          bool // one of them holds what will run
}

func newKeys() *keys { return &keys{secret: map[string]bool{}, shown: map[string]bool{}} }

// put stores them in a. A name that is both is secret.
func (k keys) put(a *table.Arg) {
	for n := range k.secret {
		delete(k.shown, n)
	}
	a.Code = k.code
	a.SecretKeys = slices.Sorted(maps.Keys(k.secret))
	a.ShownKeys = slices.Sorted(maps.Keys(k.shown))
}

func (g *generator) problem(format string, a ...any) { g.problems[fmt.Sprintf(format, a...)] = true }

// generate returns the table, or the problems that keep it from being made.
func generate(b *build, version string, rev *reviewed) (*table.Table, []string) {
	g := &generator{rev: rev, problems: map[string]bool{}}
	t := &table.Table{Version: version, Services: map[string]map[string]table.Command{}}
	for _, c := range b.commands {
		if c.service == s3Service {
			if s3Commands[c.name] {
				if t.Services[s3Service] == nil {
					t.Services[s3Service] = map[string]table.Command{}
				}
				t.Services[s3Service][c.name] = g.s3Command(c)
			}
			continue
		}
		dir := c.service
		if a, ok := aliases[c.service]; ok {
			dir = a
		}
		m := b.models[dir]
		if m == nil {
			continue // the CLI's own code; not in the table, so refused
		}
		name, opName := c.name, ""
		if c.waiter {
			name = "wait " + c.name
			w := find(m.waiters, c.name)
			if w == "" {
				g.problem("waiter without a model: %s wait %s", c.service, c.name)
				continue
			}
			opName = m.waiters[w]
		} else if opName = find(m.Operations, c.name); opName == "" {
			continue // as above
		}
		op := m.Operations[opName]
		if op == nil {
			g.problem("waiter for an unknown operation: %s wait %s", c.service, c.name)
			continue
		}
		if t.Services[c.service] == nil {
			t.Services[c.service] = map[string]table.Command{}
		}
		t.Services[c.service][name] = g.command(m, op, c, dir+":"+opName)
	}
	for _, o := range rev.outputs {
		if now := opSet(o.ops); len(o.ops) > 0 && now != o.set {
			g.problem("name in the results of other operations than reviewed, now %s: %s (%s)", now,
				o.line, strings.Join(slices.Sorted(maps.Keys(o.ops)), ", "))
		}
	}
	for _, n := range rev.secrets {
		if now := opSet(n.found); len(n.found) > 0 && now != n.set {
			g.problem("code in other operations or with other fields than reviewed, now %s: %s (%s)", now,
				n.line, strings.Join(slices.Sorted(maps.Keys(n.found)), ", "))
		}
	}
	for _, line := range rev.unused() {
		g.problem("reviewed, but not in this build: %s", line)
	}
	return t, slices.Sorted(maps.Keys(g.problems))
}

func (g *generator) command(m *model, op *operation, c command, id string) table.Command {
	g.op = id
	out := table.Command{Operation: id}
	rev := g.rev.ops[id]
	// A waiter calls the operation itself and prints nothing of its result.
	if rev != nil && !c.waiter {
		rev.used = true
		if rev.class != "allow" {
			out.Refused = table.Refusal(rev.class)
			return out
		}
	}
	if !c.waiter {
		if names := g.credentials(m, op, id, rev); len(names) > 0 {
			g.problem("operation that may return a credential: %s (%s)", id, strings.Join(names, ", "))
		}
	}
	hasJSON, hasOut := false, false
	members := map[string]*ref{}
	if op.Input != nil {
		members = m.Shapes[op.Input.Shape].Members
	}
	covered := map[string]bool{}
	for _, a := range c.args {
		hasJSON = hasJSON || a.name == "cli-input-json"
		if leftOut[a.name] {
			continue
		}
		arg, from := g.arg(m, op, c, a, members)
		hasOut = hasOut || arg.Path == table.PathOut && arg.Positional
		for _, n := range from {
			covered[n] = true
		}
		out.Args = append(out.Args, arg)
	}
	// Two signs that the CLI replaced the operation with code of its own:
	// the argument every generated command has is missing, or the command
	// has no way to give one of the operation's parameters.
	if !hasJSON && !hasOut {
		g.problem("operation replaced by the CLI's own code (no --cli-input-json): %s", id)
	}
	for _, n := range slices.Sorted(maps.Keys(members)) {
		if !covered[n] {
			g.problem("parameter without an argument: %s %s: %s", c.service, c.name, n)
		}
	}
	return out
}

// s3Command describes one of s3Commands, by the reviewed list alone.
func (g *generator) s3Command(c command) table.Command {
	var out table.Command
	for _, a := range c.args {
		arg := table.Arg{Name: a.name, Type: a.typ, NArgs: a.nargs, Positional: a.positional}
		if a.typ == "boolean" && a.nargs == "" {
			arg.NArgs = "0"
		}
		arg.Required = a.positional && a.nargs != "?"
		rev := g.rev.arg(c.service, c.name, a.name)
		if rev == nil {
			g.problem("argument the CLI added or changed: %s %s --%s (%s%s)", c.service, c.name, a.name, a.typ, a.nargs)
			continue
		}
		switch rev.class {
		case "value":
		case "refuse":
			arg.Refused = true
		case "repeat":
			arg.Repeat = true
		case "region":
			arg.Region = true
		case "s3":
			arg.Path = table.PathS3
		case "s3-stream":
			arg.Path = table.PathS3Stream
		default:
			g.problem("class not for an aws s3 command: %s", rev.line)
		}
		if a.positional != (arg.Path != "") {
			g.problem("a path without its class, or a class without a path: %s %s --%s", c.service, c.name, a.name)
		}
		if table.Sounds.MatchString(a.name) && !arg.Refused {
			g.problem("argument the CLI added with a secret-sounding name: %s %s --%s", c.service, c.name, a.name)
		}
		out.Args = append(out.Args, arg)
	}
	return out
}

// arg describes one argument, and returns the operation's parameters it sets.
func (g *generator) arg(m *model, op *operation, c command, a indexArg, members map[string]*ref) (table.Arg, []string) {
	out := table.Arg{Name: a.name, Type: a.typ, NArgs: a.nargs, Required: a.required, Positional: a.positional}
	if a.typ == "boolean" && a.nargs == "" {
		out.NArgs = "0"
	}
	name := find(members, a.name)
	if name == "" {
		if n, ok := strings.CutPrefix(a.name, "no-"); ok {
			name = find(members, n)
		}
	}
	if name != "" {
		r := members[name]
		s := m.Shapes[r.Shape]
		// EC2's {"Value": true} parameters: the CLI makes them a pair of
		// switches, --x [value] and --no-x. The index has neither right.
		if c.service == "ec2" && m.isSwitch(s) && a.typ == "structure" && a.nargs == "" {
			if strings.EqualFold(name, squash(a.name)) {
				out.NArgs = "?"
			} else {
				out.Type, out.NArgs = "boolean", "0"
			}
			return out, []string{name}
		}
		if asModelled(a, s) {
			if r.Streaming || s.Streaming {
				out.Path = table.PathIn
			}
			out.Fields = r.JSONValue
			below := newKeys()
			below.code = g.code(m, op.Input.Shape, name, r)
			if out.Secret = g.secret(m, op.Input.Shape, name, r); !out.Secret {
				g.below(m, r.Shape, map[string]bool{}, below)
			}
			below.put(&out)
			return out, []string{name}
		}
	}

	rev := g.rev.arg(c.service, c.name, a.name)
	if rev == nil {
		g.problem("argument the CLI added or changed: %s %s --%s (%s%s)", c.service, c.name, a.name, a.typ, a.nargs)
		return out, nil
	}
	if rev.nargs != nil {
		out.NArgs = *rev.nargs
	}
	switch rev.class {
	case "repeat", "region", "s3", "s3-stream":
		g.problem("class only for an aws s3 command: %s", rev.line)
	case "fields":
		out.Fields = true
	case "secret":
		out.Secret = true
	case "refuse":
		out.Refused = true
	case "stdin":
		out.Path = table.PathIn
	case "stdout":
		// The index lists it as a flag; the CLI's parser takes it as a
		// positional, and only for an operation whose result has a body.
		if op.Output == nil || !m.hasBody(op.Output.Shape) {
			g.problem("output file of an operation without a body: %s %s --%s", c.service, c.name, a.name)
		}
		out.Path, out.Positional, out.Required = table.PathOut, true, true
	}
	if a.name == "cli-input-json" {
		// The whole input as one document.
		if op.Input != nil {
			below := newKeys()
			g.below(m, op.Input.Shape, map[string]bool{}, below)
			below.put(&out)
		}
		return out, nil
	}
	var from []string
	below := newKeys()
	for _, n := range rev.members {
		r := members[n]
		if r == nil {
			g.problem("reviewed for a parameter that doesn't exist: %s %s --%s: %s", c.service, c.name, a.name, n)
			continue
		}
		if s := m.Shapes[r.Shape]; r.Streaming || s.Streaming {
			g.problem("reviewed argument sets a streamed parameter: %s %s --%s: %s", c.service, c.name, a.name, n)
		}
		if rev.wide && m.Shapes[r.Shape].Type != a.typ {
			g.problem("a whole service's entry must not change a type: %s %s --%s", c.service, c.name, a.name)
		}
		from = append(from, n)
		below.code = below.code || g.code(m, op.Input.Shape, n, r)
		if g.secret(m, op.Input.Shape, n, r) {
			out.Secret = true
		} else {
			g.below(m, r.Shape, map[string]bool{}, below)
		}
	}
	if !out.Secret {
		below.put(&out)
	}
	if table.Sounds.MatchString(a.name) && len(from) == 0 && !out.Secret && !out.Refused && a.name != "starting-token" {
		g.problem("argument the CLI added with a secret-sounding name, reviewed as a plain value: %s %s --%s", c.service, c.name, a.name)
	}
	return out, from
}

// asModelled reports whether the CLI takes the argument as it generates it
// for a parameter of this shape.
func asModelled(a indexArg, s *shape) bool {
	nargs := ""
	if s.Type == "list" {
		nargs = "*"
	}
	// S3's Expires is a string in the model that the CLI reads as a time.
	return !a.positional && a.nargs == nargs && (a.typ == s.Type || a.typ == "timestamp" && s.Type == "string")
}

// isSwitch reports whether a shape is {"Value": boolean}.
func (m *model) isSwitch(s *shape) bool {
	v := s.Members["Value"]
	return s.Type == "structure" && len(s.Members) == 1 && v != nil && m.Shapes[v.Shape].Type == "boolean"
}

// sensitive reports whether the models mark a member as sensitive.
func (m *model) sensitive(r *ref) bool { return r.Sensitive || m.marked(r.Shape, map[string]bool{}) }

// code reports whether a member of the shape in that the models mark as
// sensitive holds what will run, which is shown (docs/11 OD9).
func (g *generator) code(m *model, in, name string, r *ref) bool {
	rev := g.rev.secret(m.dir, name)
	if rev == nil || rev.class != "code" || !m.sensitive(r) {
		return false
	}
	rev.used = true
	rev.found[g.op+" "+in+"."+name] = true
	m.fields(r.Shape, map[string]bool{}, rev.found)
	return true
}

// fields adds the members at any depth below a shape to found, and whether
// they are marked.
func (m *model) fields(name string, seen, found map[string]bool) {
	if seen[name] {
		return
	}
	seen[name] = true
	s := m.Shapes[name]
	for n, r := range s.Members {
		id := name + "." + n
		if m.sensitive(r) {
			id += " (marked)"
		}
		found[id] = true
		m.fields(r.Shape, seen, found)
	}
	for _, r := range []*ref{s.Member, s.Key, s.Value} {
		if r != nil {
			m.fields(r.Shape, seen, found)
		}
	}
}

// secret reports whether a member's whole value is secret (docs/11 D8).
func (g *generator) secret(m *model, in, name string, r *ref) bool {
	if g.code(m, in, name, r) {
		return false
	}
	marked := m.sensitive(r)
	if !table.Sounds.MatchString(name) {
		return marked
	}
	rev := g.rev.secret(m.dir, name)
	if rev != nil && rev.class == "identifier" {
		rev.used = true
		return false
	}
	// Settled without a review.
	if marked {
		return true
	}
	if r.IdempotencyToken || !holdsText(m.Shapes[r.Shape]) {
		return false
	}
	if rev == nil {
		g.problem("secret-sounding name: %s (%s)", name, m.dir)
		return true
	}
	rev.used = true
	return rev.class == "secret"
}

// below collects the keys at any depth below a shape, except below a secret
// one.
func (g *generator) below(m *model, name string, seen map[string]bool, found *keys) {
	if seen[name] {
		return
	}
	seen[name] = true
	s := m.Shapes[name]
	for n, r := range s.Members {
		if g.secret(m, name, n, r) {
			found.secret[n] = true
			continue
		}
		found.code = found.code || g.code(m, name, n, r)
		if table.Sounds.MatchString(n) {
			found.shown[n] = true
		}
		g.below(m, r.Shape, seen, found)
	}
	for _, r := range []*ref{s.Member, s.Key, s.Value} {
		if r != nil {
			g.below(m, r.Shape, seen, found)
		}
	}
}

// marked reports whether the models mark the shape as sensitive, or what a
// list or map of it holds.
func (m *model) marked(name string, seen map[string]bool) bool {
	s := m.Shapes[name]
	if s.Sensitive {
		return true
	}
	if seen[name] {
		return false
	}
	seen[name] = true
	for _, r := range []*ref{s.Member, s.Key, s.Value} {
		if r != nil && (r.Sensitive || m.marked(r.Shape, seen)) {
			return true
		}
	}
	return false
}

// holdsText reports whether a value of the shape can hold a secret at all:
// numbers, booleans, times and fixed sets of words can't.
func holdsText(s *shape) bool {
	switch s.Type {
	case "boolean", "integer", "long", "float", "double", "timestamp":
		return false
	}
	return len(s.Enum) == 0
}

// hasBody reports whether an operation's result has a member the CLI writes
// to a file.
func (m *model) hasBody(output string) bool {
	s := m.Shapes[output]
	if s.Payload != "" {
		return true
	}
	for _, r := range s.Members {
		if r.Streaming || m.Shapes[r.Shape].Streaming {
			return true
		}
	}
	return false
}

// opSet identifies a set of operations: how many, and a hash of their names,
// so that one can't take another's place.
func opSet(ops map[string]bool) string {
	sum := sha256.Sum256([]byte(strings.Join(slices.Sorted(maps.Keys(ops)), "\n")))
	return fmt.Sprintf("%d:%x", len(ops), sum[:4])
}

// credentials returns what in an operation's result may be a credential, by
// name, at any depth, and neither rev, the operation's own entry, nor the list
// of names covers.
func (g *generator) credentials(m *model, op *operation, id string, rev *opReview) []string {
	found := m.credentialNames(op, id)
	if rev != nil {
		for _, n := range rev.names {
			if !found[n] {
				g.problem("reviewed, but not in the result of %s: %s", id, n)
			}
			delete(found, n)
		}
	}
	for n := range found {
		if o := g.rev.outputs[m.dir+":"+n]; o != nil {
			o.ops[id] = true
			delete(found, n)
		}
	}
	return slices.Sorted(maps.Keys(found))
}

// credentialNames returns the names in an operation's result that may be a
// credential's: "Shape.Member", because a name reviewed in one structure says
// nothing about another, or the operation's own name.
func (m *model) credentialNames(op *operation, id string) map[string]bool {
	found, seen := map[string]bool{}, map[string]bool{}
	if op.Output == nil {
		return found
	}
	if _, name, _ := strings.Cut(id, ":"); urlOperation.MatchString(name) {
		found[name] = true
	}
	named := func(n string) bool {
		return credentialURL.MatchString(n) || credentialOutput.MatchString(n) && !notCredentialOutput.MatchString(n)
	}
	parts := func(shape string) {
		for p := range m.Shapes[shape].Members {
			if credentialPart.MatchString(p) {
				found[shape+"."+p] = true
			}
		}
	}
	var walk func(string)
	walk = func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		s := m.Shapes[name]
		if s.Type == "structure" && named(resultShape.ReplaceAllString(name, "")) {
			parts(name)
		}
		for n, r := range s.Members {
			walk(r.Shape)
			if r.IdempotencyToken || !named(n) {
				continue
			}
			inner := r.Shape
			for m.Shapes[inner].Type == "list" {
				inner = m.Shapes[inner].Member.Shape
			}
			switch t := m.Shapes[inner]; t.Type {
			case "string", "blob", "map":
				if len(t.Enum) == 0 {
					found[name+"."+n] = true
				}
			case "structure":
				parts(inner)
			}
		}
		for _, r := range []*ref{s.Member, s.Key, s.Value} {
			if r != nil {
				walk(r.Shape)
			}
		}
	}
	walk(op.Output.Shape)
	return found
}

// find returns the key of m that the CLI writes as name: "DBName" is
// "db-name", so dashes and case don't count. It returns "" if there is none
// or more than one.
func find[V any](m map[string]V, name string) string {
	want, got := squash(name), ""
	for k := range m {
		if strings.EqualFold(squash(k), want) {
			if got != "" {
				return ""
			}
			got = k
		}
	}
	return got
}

func squash(s string) string { return strings.ReplaceAll(s, "-", "") }
