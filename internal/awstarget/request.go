// Package awstarget runs AWS CLI commands on one AWS account as the
// human's own role (docs/11): the check of a command against the table
// of what the pinned CLI build accepts (D5–D7), and the request's digest,
// display and redaction (D8).
package awstarget

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Tuhis/Nyyrikki/internal/approval"
	"github.com/Tuhis/Nyyrikki/internal/audit"
	"github.com/Tuhis/Nyyrikki/internal/awstarget/table"
	"github.com/Tuhis/Nyyrikki/internal/codes"
	"github.com/Tuhis/Nyyrikki/internal/textsafe"
)

// Detail values of the refusals Parse returns: all codes.InvalidRequest,
// except DetailTable.
const (
	DetailInteractive     = "interactive"
	DetailText            = "invalid_text"
	DetailNoCommand       = "no_command"
	DetailUnknownCommand  = "unknown_command"
	DetailCredentials     = "returns_credentials"
	DetailCLICode         = "cli_code"
	DetailUnknownFlag     = "unknown_flag"
	DetailRefusedFlag     = "refused_flag"
	DetailDuplicateFlag   = "duplicate_flag"
	DetailFlagValue       = "flag_value"
	DetailMissingArgument = "missing_argument"
	DetailArguments       = "arguments"
	DetailRegion          = "region"
	DetailPath            = "path"
	DetailJSON            = "json"
	DetailStdin           = "stdin"
	// DetailTable: the embedded table is unusable (codes.Internal).
	DetailTable = "table_unavailable"
)

// The only paths the CLI may be given (docs/11 D6). The first two are for
// arguments whose value can come from a file, the others for arguments
// that take a bare path.
const (
	stdinText   = "file:///dev/stdin"
	stdinBinary = "fileb:///dev/stdin"
	stdinPath   = "/dev/stdin"
	stdoutPath  = "/dev/stdout"
)

const (
	flagRegion = "region"
	flagJSON   = "cli-input-json"
)

// The aws s3 commands (docs/11 OD5). Their paths are s3:// addresses or, for
// cp, "-": the CLI takes anything else for a local path.
const (
	serviceS3     = "s3"
	s3Scheme      = "s3://"
	s3Stream      = "-"
	flagRecursive = "recursive"
)

// globalFlags are the CLI's own flags a request may set (docs/11 D5):
// whether each takes a value, and the values it may take, if they are
// fixed. The region's are the target's.
var globalFlags = map[string]struct {
	value  bool
	values []string
}{
	flagRegion:          {value: true},
	"output":            {value: true, values: []string{"json", "text", "table", "yaml", "yaml-stream", "off"}},
	"query":             {value: true},
	"no-paginate":       {},
	"no-cli-pager":      {},
	"cli-binary-format": {value: true, values: []string{"base64", "raw-in-base64-out"}},
}

// element is one element of the argv, with what the redaction needs to
// know of it.
type element struct {
	// flag is "--name=" when the element holds a flag and its value.
	flag string
	text string
	// arg is set when text is a value of a command's argument.
	arg *table.Arg
}

// Request is a checked AWS CLI request (docs/11 D5). What was checked is
// the argv as sent, and nothing rewrites it. It is immutable once Parse
// returns it.
type Request struct {
	command string // "<service> <operation>" or "<service> wait <waiter>"
	argv    []string
	stdin   []byte
	region  string

	elements []element
	stdinArg *table.Arg // the argument that reads stdin, if one does
}

// invalid is a refusal of the request. Its message goes to the agent and
// never repeats a value, which could be a secret.
func invalid(detail, format string, args ...any) error {
	return codes.WithDetail(codes.InvalidRequest, detail, format, args...)
}

// shown makes a name the agent sent safe to put in an error message.
func shown(s string) string {
	if r := []rune(s); len(r) > 60 {
		s = string(r[:60]) + "…"
	}
	return textsafe.Quote(s)
}

// Parse checks args, an AWS CLI command line without the leading "aws",
// and stdin against the table of the pinned CLI build (docs/11 D5–D7).
// regions are the target's; the first is used when the request names
// none. It refuses whatever the CLI could read in another way than this
// does, so a mistake here refuses a good command.
func Parse(args []string, stdin []byte, interactive bool, regions []string) (*Request, error) {
	if interactive {
		return nil, invalid(DetailInteractive, "an aws target has no interactive runs")
	}
	t, err := table.Load()
	if err != nil {
		return nil, &codes.Error{Code: codes.Internal, Detail: DetailTable, Message: "the table of AWS CLI commands is unavailable", Err: err}
	}
	if len(regions) == 0 {
		return nil, codes.WithDetail(codes.Internal, DetailRegion, "the target has no region")
	}
	for _, a := range args {
		if !utf8.ValidString(a) || strings.ContainsRune(a, 0) {
			return nil, invalid(DetailText, "each argument must be valid UTF-8 without NUL characters")
		}
	}
	name, cmd, rest, err := lookup(t, args)
	if err != nil {
		return nil, err
	}
	p := &parser{
		cmd: cmd, seen: map[string]bool{}, regions: regions,
		r: &Request{command: name, argv: slices.Clone(args), stdin: bytes.Clone(stdin), region: regions[0]},
	}
	for _, a := range args[:len(args)-len(rest)] {
		p.add(element{text: a})
	}
	if err := p.arguments(rest); err != nil {
		return nil, err
	}
	if err := p.required(); err != nil {
		return nil, err
	}
	if p.streams && p.seen[flagRecursive] {
		return nil, invalid(DetailArguments, "aws %s can't use - with --%s", name, flagRecursive)
	}
	if len(stdin) > 0 && p.r.stdinArg == nil {
		if p.s3() {
			return nil, invalid(DetailStdin, "stdin was sent, but nothing reads it: only aws s3 cp - s3://BUCKET/KEY does")
		}
		return nil, invalid(DetailStdin, "stdin was sent, but no argument reads it: use %s as an argument's value", stdinText)
	}
	return p.r, nil
}

// lookup finds the command args start with, and returns the arguments
// after it.
func lookup(t *table.Table, args []string) (string, table.Command, []string, error) {
	none := func(err error) (string, table.Command, []string, error) { return "", table.Command{}, nil, err }
	if len(args) < 2 {
		return none(invalid(DetailNoCommand, "args are an AWS CLI command without the leading aws: <service> <operation>, then flags"))
	}
	if strings.HasPrefix(args[0], "-") || strings.HasPrefix(args[1], "-") {
		return none(invalid(DetailNoCommand, "the service and the operation come first; flags, --region and --output included, go after them"))
	}
	service, op, rest := args[0], args[1], args[2:]
	ops, ok := t.Services[service]
	if !ok {
		return none(invalid(DetailUnknownCommand, "%s is not an AWS service this CLI build has operations for; the CLI's own commands are not offered", shown(service)))
	}
	if op == "wait" {
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			return none(invalid(DetailNoCommand, "aws %s wait needs the name of a waiter", service))
		}
		op, rest = "wait "+rest[0], rest[1:]
	} else if strings.Contains(op, " ") {
		// "wait x" as one argument is not how the CLI is called.
		return none(invalid(DetailUnknownCommand, "the operation must be one argument without spaces"))
	}
	cmd, ok := ops[op]
	if !ok && service == serviceS3 {
		return none(invalid(DetailUnknownCommand, "of the aws s3 commands only ls, cp, mv and rm are offered; for anything else use the operations of s3api"))
	}
	if !ok {
		return none(invalid(DetailUnknownCommand, "%s is not an operation of %s; only API operations and waiters are offered, by their full names", shown(op), service))
	}
	name := service + " " + op
	switch cmd.Refused {
	case "":
		return name, cmd, rest, nil
	case table.RefusedCredentials:
		return none(invalid(DetailCredentials, "aws %s is refused: its result holds a credential, which would outlive the approval", name))
	default:
		return none(invalid(DetailCLICode, "aws %s is refused: the CLI runs code of its own under that name", name))
	}
}

// parser reads the arguments after the command.
type parser struct {
	cmd         table.Command
	r           *Request
	regions     []string
	seen        map[string]bool
	positionals int
	// open is set after a flag that takes any number of values.
	open bool
	// jsonGiven is set when --cli-input-json is an element of its own.
	// Only then does the CLI lift the other arguments' "required".
	jsonGiven bool
	// streams is set when a path of aws s3 cp is "-".
	streams bool
}

// s3 reports whether this is one of the aws s3 commands.
func (p *parser) s3() bool { return strings.HasPrefix(p.r.command, serviceS3+" ") }

// isValue reports whether a belongs to what is before it rather than being
// a flag. "-" alone is a value to the CLI; only aws s3 has a use for one.
func (p *parser) isValue(a string) bool {
	return !strings.HasPrefix(a, "-") || a == s3Stream && p.s3()
}

func (p *parser) add(e element) { p.r.elements = append(p.r.elements, e) }

func (p *parser) arguments(rest []string) error {
	for i := 0; i < len(rest); {
		a := rest[i]
		if p.isValue(a) {
			next := i + 1
			for next < len(rest) && p.isValue(rest[next]) {
				next++
			}
			taken, err := p.positional(rest[i:next])
			if err != nil {
				return err
			}
			i += taken
			continue
		}
		flag, inline, hasInline := strings.Cut(a, "=")
		name, ok := strings.CutPrefix(flag, "--")
		if !ok || name == "" {
			return invalid(DetailUnknownFlag, "an argument may not start with a single - or be --; write a value that starts with - as --flag=-value")
		}
		// The values that belong to the flag: the one after "=", or
		// everything up to the next element that starts with "-", which
		// is where the CLI stops too.
		values, next := []string{inline}, i+1
		if !hasInline {
			for next < len(rest) && p.isValue(rest[next]) {
				next++
			}
			values = rest[i+1 : next]
		}
		if p.seen[name] && !p.repeats(name) {
			return invalid(DetailDuplicateFlag, "flag --%s is given twice", name)
		}
		taken, err := p.flag(name, values, hasInline)
		if err != nil {
			return err
		}
		p.seen[name] = true
		if !hasInline {
			next = i + 1 + taken
		}
		i = next
	}
	return nil
}

// flag checks one flag and those of values that belong to it, and
// returns how many do. The others are left for a positional argument.
func (p *parser) flag(name string, values []string, inline bool) (int, error) {
	if g, ok := globalFlags[name]; ok {
		return p.global(name, g.value, g.values, values, inline)
	}
	i := slices.IndexFunc(p.cmd.Args, func(a table.Arg) bool { return a.Name == name && !a.Positional })
	if i < 0 {
		return 0, invalid(DetailUnknownFlag, "flag %s is not offered for aws %s; flags must be written in full, and most of the CLI's global flags are refused", shown("--"+name), p.r.command)
	}
	arg := &p.cmd.Args[i]
	if arg.Refused {
		return 0, invalid(DetailRefusedFlag, "flag --%s is refused", name)
	}
	lo, hi, err := arity(arg.NArgs)
	if err != nil {
		return 0, err
	}
	n := len(values)
	if hi >= 0 && n > hi {
		if inline {
			return 0, invalid(DetailFlagValue, "flag --%s takes no value", name)
		}
		n = hi
	}
	if n < lo {
		return 0, invalid(DetailFlagValue, "flag --%s needs %s; write one that starts with - as --%s=-value", name, plural(lo), name)
	}
	p.open = hi < 0 || n < hi
	if name == flagJSON && !inline {
		p.jsonGiven = true
	}
	return n, p.values(arg, values[:n], inline)
}

// global checks one of the CLI's own flags.
func (p *parser) global(name string, takes bool, allowed, values []string, inline bool) (int, error) {
	if !takes {
		if inline {
			return 0, invalid(DetailFlagValue, "flag --%s takes no value", name)
		}
		p.add(element{text: "--" + name})
		return 0, nil
	}
	if len(values) == 0 {
		return 0, invalid(DetailFlagValue, "flag --%s needs a value", name)
	}
	v := values[0]
	if namesFile(v) {
		return 0, invalid(DetailPath, "flag --%s may not take its value from a file", name)
	}
	switch {
	case name == flagRegion:
		if !slices.Contains(p.regions, v) {
			return 0, invalid(DetailRegion, "--region must be one of the target's regions: %s", strings.Join(p.regions, ", "))
		}
		p.r.region = v
	case allowed != nil && !slices.Contains(allowed, v):
		return 0, invalid(DetailFlagValue, "--%s must be one of %s", name, strings.Join(allowed, ", "))
	}
	if inline {
		p.add(element{flag: "--" + name + "=", text: v})
	} else {
		p.add(element{text: "--" + name})
		p.add(element{text: v})
	}
	return 1, nil
}

// repeats reports whether a flag may be given more than once.
func (p *parser) repeats(name string) bool {
	return slices.ContainsFunc(p.cmd.Args, func(a table.Arg) bool { return a.Name == name && a.Repeat })
}

// positional checks an argument given without a flag, which takes one or
// more of values, and returns how many.
func (p *parser) positional(values []string) (int, error) {
	n := 0
	for i := range p.cmd.Args {
		arg := &p.cmd.Args[i]
		if !arg.Positional {
			continue
		}
		if n < p.positionals {
			n++
			continue
		}
		// The CLI takes its global flags out before it reads the rest, so
		// it would give this value to the open flag before them.
		if p.open {
			return 0, invalid(DetailArguments, "write %s before the flags, or after one that takes a fixed number of values", arg.Name)
		}
		take := 1
		if arg.Path == table.PathS3 || arg.Path == table.PathS3Stream {
			_, hi, err := arity(arg.NArgs)
			if err != nil {
				return 0, err
			}
			if take = hi; len(values) < take {
				return 0, invalid(DetailMissingArgument, "aws %s needs %d paths, next to each other", p.r.command, take)
			}
		}
		p.positionals++
		p.seen[arg.Name] = true
		return take, p.values(arg, values[:take], true)
	}
	return 0, invalid(DetailArguments, "aws %s has a value that belongs to no flag; quote a value with spaces, and write one that starts with - as --flag=-value", p.r.command)
}

func (p *parser) required() error {
	for _, a := range p.cmd.Args {
		if a.Required && !p.seen[a.Name] && (a.Positional || !p.jsonGiven) {
			if a.Path == table.PathS3 || a.Path == table.PathS3Stream {
				return invalid(DetailMissingArgument, "aws %s needs its paths, as s3://BUCKET/KEY", p.r.command)
			}
			if a.Positional {
				return invalid(DetailMissingArgument, "aws %s needs %s, an argument without a flag; use %s", p.r.command, a.Name, stdoutPath)
			}
			return invalid(DetailMissingArgument, "aws %s needs --%s", p.r.command, a.Name)
		}
	}
	return nil
}

// arity is how many values nargs allows; hi is -1 for any number.
func arity(nargs string) (lo, hi int, err error) {
	switch nargs {
	case "":
		return 1, 1, nil
	case "*":
		return 0, -1, nil
	case "+":
		return 1, -1, nil
	case "?":
		return 0, 1, nil
	}
	n, err := strconv.Atoi(nargs)
	if err != nil || n < 0 {
		return 0, 0, codes.WithDetail(codes.Internal, DetailTable, "the table of AWS CLI commands has an unknown value count")
	}
	return n, n, nil
}

func plural(n int) string {
	if n == 1 {
		return "a value"
	}
	return strconv.Itoa(n) + " values"
}

// namesFile reports whether v could make the CLI read a file.
func namesFile(v string) bool {
	return strings.Contains(v, "file://") || strings.Contains(v, "fileb://")
}

// structured reports whether the CLI parses a's value, as JSON or as its
// shorthand, or its own code reads fields from it.
func structured(a *table.Arg) bool {
	return a.Type == "structure" || a.Type == "list" || a.Type == "map" || a.Fields
}

// values checks the values of one argument (docs/11 D6) and adds them to
// the argv's elements. inline is set when the only value shares its
// element with the flag, or has no flag.
func (p *parser) values(arg *table.Arg, values []string, inline bool) error {
	if !inline {
		p.add(element{text: "--" + arg.Name})
	}
	for i, v := range values {
		if v == s3Stream && arg.Path == table.PathS3Stream {
			if err := p.stream(arg, i == 0); err != nil {
				return err
			}
		} else if err := p.value(arg, v, len(values)); err != nil {
			return err
		}
		e := element{text: v, arg: arg}
		if p.s3() && arg.NArgs == "2" && !arg.Positional && i == 1 && arg.SecretKey(values[0]) {
			// --tags KEY VALUE: judged by its key, as in a map (D8).
			e.arg = &table.Arg{Name: arg.Name, Secret: true}
		}
		if inline && !arg.Positional {
			e.flag = "--" + arg.Name + "="
		}
		p.add(e)
	}
	return nil
}

// stream checks a "-" among the paths of aws s3 cp: as the source it is
// stdin, as the destination stdout.
func (p *parser) stream(arg *table.Arg, source bool) error {
	if p.streams {
		return invalid(DetailPath, "one of the two paths must be an s3:// address")
	}
	p.streams = true
	if source {
		return p.readsStdin(arg)
	}
	return nil
}

func (p *parser) value(arg *table.Arg, v string, of int) error {
	switch arg.Path {
	case table.PathS3, table.PathS3Stream:
		if !strings.HasPrefix(v, s3Scheme) {
			if arg.Path == table.PathS3Stream {
				return invalid(DetailPath, "a path must start with s3://, or be - for stdin or stdout: local files can't be reached")
			}
			return invalid(DetailPath, "a path must start with s3://: local files can't be reached")
		}
		if namesFile(v) {
			return invalid(DetailPath, "a path may not contain file://")
		}
		return nil
	case table.PathIn:
		// Not file:///dev/stdin: the CLI would open that, and then take
		// what it read for the path of the file to send.
		if v != stdinPath {
			return invalid(DetailPath, "%s takes a path, and only %s is allowed; send the content as stdin", arg.Name, stdinPath)
		}
		return p.readsStdin(arg)
	case table.PathOut:
		if v != stdoutPath {
			return invalid(DetailPath, "%s takes a path, and only %s is allowed; the content comes back in the output", arg.Name, stdoutPath)
		}
		return nil
	}
	if p.s3() && namesFile(v) {
		return invalid(DetailPath, "--%s names a file; aws s3 reads only stdin, with cp - s3://BUCKET/KEY", arg.Name)
	}
	if arg.Region && !slices.Contains(p.regions, v) {
		return invalid(DetailRegion, "--%s must be one of the target's regions: %s", arg.Name, strings.Join(p.regions, ", "))
	}
	if v == stdinText || v == stdinBinary {
		if of != 1 {
			return invalid(DetailPath, "%s must be the only value of --%s", v, arg.Name)
		}
		if err := p.readsStdin(arg); err != nil {
			return err
		}
		return checkJSON(arg, string(p.r.stdin), true)
	}
	if namesFile(v) {
		return invalid(DetailPath, "--%s names a file; only %s or %s is allowed, as the whole value, with the content sent as stdin", arg.Name, stdinText, stdinBinary)
	}
	return checkJSON(arg, v, false)
}

func (p *parser) readsStdin(arg *table.Arg) error {
	if p.r.stdinArg != nil {
		return invalid(DetailStdin, "only one argument may read stdin")
	}
	p.r.stdinArg = arg
	return nil
}

// checkJSON refuses a value that should be JSON and isn't. For
// --cli-input-json that is any value; for one the CLI parses, whatever
// looks like JSON, and all of stdin, since the CLI would read anything
// else there as shorthand, which can name files (docs/11 D6, M6).
func checkJSON(arg *table.Arg, v string, stdin bool) error {
	switch {
	case arg.Name == flagJSON:
		if !isJSON(v, "{") {
			return invalid(DetailJSON, "--%s must be one JSON object", arg.Name)
		}
	case structured(arg) && stdin:
		if !isJSON(v, "{[") {
			return invalid(DetailJSON, "stdin for --%s must be one JSON object or array", arg.Name)
		}
	case structured(arg) && looksJSON(v):
		if !isJSON(v, "{[") {
			return invalid(DetailJSON, "a value of --%s starts like JSON, but isn't valid JSON", arg.Name)
		}
	}
	return nil
}

// Type is the target type AWS requests are for.
func (r *Request) Type() string { return codes.TypeAWS }

// Interactive is always false (docs/11 D1).
func (r *Request) Interactive() bool { return false }

// Argv returns the argv as sent, without "aws".
func (r *Request) Argv() []string { return slices.Clone(r.argv) }

// Stdin returns stdin, as sent.
func (r *Request) Stdin() []byte { return bytes.Clone(r.stdin) }

// Region is the region the command runs in: --region, or the target's
// first.
func (r *Request) Region() string { return r.region }

const digestPrefix = "nyyrikki-aws-request-v1\x00"

// Digest is what an approval binds to (docs/11 D8): SHA-256 over the
// prefix, then the target, the ARN of the role it runs as, the region,
// the number of arguments, each argument, and stdin. Each but the number
// is preceded by its length, as 8 bytes big-endian like the number, so no
// two requests share an encoding.
func (r *Request) Digest(target, role string) [32]byte {
	h := sha256.New()
	h.Write([]byte(digestPrefix))
	var n [8]byte
	number := func(v int) {
		binary.BigEndian.PutUint64(n[:], uint64(v))
		h.Write(n[:])
	}
	field := func(b []byte) {
		number(len(b))
		h.Write(b)
	}
	field([]byte(target))
	field([]byte(role))
	field([]byte(r.region))
	number(len(r.argv))
	for _, a := range r.argv {
		field([]byte(a))
	}
	field(r.stdin)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// Audit is the audited form: the argv, redacted, the region, and
// stdin's size and hash (docs/11 D8, docs/03 D6).
func (r *Request) Audit() audit.Request {
	a := audit.Request{Argv: r.redactedArgv(), Region: r.region}
	if len(r.stdin) > 0 {
		sum := sha256.Sum256(r.stdin)
		a.StdinBytes, a.StdinSHA256 = len(r.stdin), hex.EncodeToString(sum[:])
	}
	return a
}

// DisplayCommand is what the approver sees of the command line: "aws" and
// the argv as sent, with only secret values replaced, each element
// shell-quoted when needed (docs/04 §5.2). It is not HTML-escaped.
func (r *Request) DisplayCommand() string {
	var b strings.Builder
	b.WriteString("aws")
	for _, a := range r.redactedArgv() {
		b.WriteByte(' ')
		b.WriteString(textsafe.Quote(a))
	}
	return b.String()
}

// Prompt is what the approver is shown of the request besides the command
// (docs/11 D8). The decision point adds the account and the role, which
// come from config.
func (r *Request) Prompt() *approval.AWSRequest {
	return &approval.AWSRequest{Command: r.command, Region: r.region}
}
