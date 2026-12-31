package awstarget

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Tuhis/Nyyrikki/internal/awstarget/table"
	"github.com/Tuhis/Nyyrikki/internal/codes"
	"github.com/Tuhis/Nyyrikki/internal/textsafe"
)

var regions = []string{"eu-north-1", "us-east-1"}

func parse(args []string, stdin string) (*Request, error) {
	return Parse(args, []byte(stdin), false, regions)
}

func mustParse(t *testing.T, stdin string, args ...string) *Request {
	t.Helper()
	r, err := parse(args, stdin)
	if err != nil {
		t.Fatalf("%q: %v", args, err)
	}
	return r
}

// TestAccepts: good commands pass, unchanged.
func TestAccepts(t *testing.T) {
	for name, c := range map[string]struct {
		args  []string
		stdin string
	}{
		"plain":               {args: []string{"lambda", "update-function-configuration", "--function-name", "checkout", "--timeout", "30"}},
		"flag=value":          {args: []string{"sqs", "send-message", "--queue-url=https://q", "--message-body=-1"}},
		"empty value":         {args: []string{"sqs", "send-message", "--queue-url", "q", "--message-body", ""}},
		"no arguments":        {args: []string{"sts", "get-caller-identity"}},
		"switch":              {args: []string{"ec2", "stop-instances", "--instance-ids", "i-1", "i-2", "--dry-run"}},
		"list with no values": {args: []string{"ec2", "describe-instances", "--filters"}},
		"waiter":              {args: []string{"ec2", "wait", "instance-running", "--instance-ids", "i-1"}},
		"globals": {args: []string{"ec2", "describe-instances", "--region", "us-east-1", "--output=text", "--query", "Reservations[].Instances[]",
			"--no-paginate", "--no-cli-pager", "--cli-binary-format", "raw-in-base64-out"}},
		"output file":              {args: []string{"s3api", "get-object", "--bucket", "b", "--key", "k", "/dev/stdout"}},
		"output file first":        {args: []string{"s3api", "get-object", "/dev/stdout", "--bucket", "b", "--key", "k"}},
		"output file after region": {args: []string{"s3api", "get-object", "--bucket", "b", "--key", "k", "--region", "us-east-1", "/dev/stdout"}},
		"body from stdin":          {args: []string{"s3api", "put-object", "--bucket", "b", "--key", "k", "--body", "/dev/stdin"}, stdin: "hello"},
		"empty body":               {args: []string{"s3api", "put-object", "--bucket", "b", "--key", "k", "--body", "/dev/stdin"}},
		"text from stdin":          {args: []string{"iam", "put-role-policy", "--role-name", "r", "--policy-name", "p", "--policy-document", "file:///dev/stdin"}, stdin: "{}"},
		"structure from stdin":     {args: []string{"dynamodb", "put-item", "--table-name", "t", "--item", "file:///dev/stdin"}, stdin: ` {"id":{"S":"1"}} `},
		"cli-input-json":           {args: []string{"sqs", "send-message", "--cli-input-json", `{"QueueUrl":"q","MessageBody":"b"}`}},
		"cli-input-json on stdin":  {args: []string{"sqs", "send-message", "--cli-input-json", "file:///dev/stdin"}, stdin: `{"QueueUrl":"q","MessageBody":"b"}`},
		"shorthand":                {args: []string{"ec2", "create-tags", "--resources", "i-1", "--tags", "Key=a,Value=b", "Key=c,Value=d"}},
		"inline JSON list":         {args: []string{"ec2", "create-tags", "--resources", "i-1", "--tags", `[{"Key":"a","Value":"b"}]`}},
	} {
		t.Run(name, func(t *testing.T) {
			r := mustParse(t, c.stdin, c.args...)
			if !slices.Equal(r.Argv(), c.args) || string(r.Stdin()) != c.stdin {
				t.Fatalf("argv %q, stdin %q", r.Argv(), r.Stdin())
			}
			if r.Type() != codes.TypeAWS || r.Interactive() {
				t.Fatal("type")
			}
			if a := r.Audit(); a.Region != r.Region() || len(a.Argv) != len(c.args) || a.StdinBytes != len(c.stdin) {
				t.Fatalf("audit %+v", a)
			}
		})
	}
}

// TestRefuses has a case per rule of docs/11 D5 and D6 (G1, G3).
func TestRefuses(t *testing.T) {
	const secret = "hunter2-value"
	send := []string{"sqs", "send-message", "--queue-url", "q", "--message-body", "b"}
	put := []string{"s3api", "put-object", "--bucket", "b", "--key", "k"}
	get := []string{"s3api", "get-object", "--bucket", "b", "--key", "k"}
	with := func(base []string, more ...string) []string { return append(slices.Clone(base), more...) }
	attr := []string{"sqs", "send-message", "--queue-url", "q", "--message-body", "b", "--message-attributes"}
	for name, c := range map[string]struct {
		args   []string
		stdin  string
		detail string
	}{
		"nothing":                 {args: nil, detail: DetailNoCommand},
		"service only":            {args: []string{"sqs"}, detail: DetailNoCommand},
		"global flag first":       {args: []string{"--region", "us-east-1", "sqs", "list-queues"}, detail: DetailNoCommand},
		"flag before operation":   {args: []string{"sqs", "--region", "us-east-1", "list-queues"}, detail: DetailNoCommand},
		"unknown service":         {args: []string{"sqss", "list-queues"}, detail: DetailUnknownCommand},
		"unknown operation":       {args: []string{"sqs", "list-queue"}, detail: DetailUnknownCommand},
		"help":                    {args: []string{"sqs", "help"}, detail: DetailUnknownCommand},
		"configure":               {args: []string{"configure", "export-credentials"}, detail: DetailUnknownCommand},
		"CLI command of service":  {args: []string{"cloudformation", "deploy"}, detail: DetailUnknownCommand},
		"wait alone":              {args: []string{"ec2", "wait"}, detail: DetailNoCommand},
		"wait and a flag":         {args: []string{"ec2", "wait", "--instance-ids", "i"}, detail: DetailNoCommand},
		"unknown waiter":          {args: []string{"ec2", "wait", "instance-runnin"}, detail: DetailUnknownCommand},
		"waiter as one argument":  {args: []string{"ec2", "wait instance-running", "--instance-ids", "i"}, detail: DetailUnknownCommand},
		"credentials":             {args: []string{"sts", "assume-role", "--role-arn", "r", "--role-session-name", "s"}, detail: DetailCredentials},
		"the CLI's own code":      {args: []string{"ssm", "start-session", "--target", "i"}, detail: DetailCLICode},
		"abbreviated flag":        {args: []string{"sqs", "send-message", "--queue-u", "q", "--message-body", "b"}, detail: DetailUnknownFlag},
		"abbreviated region":      {args: with(send, "--regio", "us-east-1"), detail: DetailUnknownFlag},
		"unknown flag":            {args: with(send, "--nope="+secret), detail: DetailUnknownFlag},
		"flag of the other case":  {args: with(send, "--Region", "us-east-1"), detail: DetailUnknownFlag},
		"endpoint-url":            {args: with(send, "--endpoint-url", "https://evil.example"), detail: DetailUnknownFlag},
		"endpoint-url short":      {args: with(send, "--endpoint-u=https://evil.example"), detail: DetailUnknownFlag},
		"profile":                 {args: with(send, "--profile", "p"), detail: DetailUnknownFlag},
		"debug":                   {args: with(send, "--debug"), detail: DetailUnknownFlag},
		"no-verify-ssl":           {args: with(send, "--no-verify-ssl"), detail: DetailUnknownFlag},
		"ca-bundle":               {args: with(send, "--ca-bundle", "/dev/stdin"), detail: DetailUnknownFlag},
		"no-sign-request":         {args: with(send, "--no-sign-request"), detail: DetailUnknownFlag},
		"cli-auto-prompt":         {args: with(send, "--cli-auto-prompt"), detail: DetailUnknownFlag},
		"cli-input-yaml":          {args: []string{"sqs", "send-message", "--cli-input-yaml", "a: b"}, detail: DetailUnknownFlag},
		"generate-cli-skeleton":   {args: with(send, "--generate-cli-skeleton"), detail: DetailUnknownFlag},
		"refused argument":        {args: []string{"ec2", "get-password-data", "--instance-id", "i", "--priv-launch-key", "/dev/stdin"}, detail: DetailRefusedFlag},
		"single dash":             {args: with(send, "-v"), detail: DetailUnknownFlag},
		"double dash":             {args: with(send, "--"), detail: DetailUnknownFlag},
		"double dash and value":   {args: with(send, "--="+secret), detail: DetailUnknownFlag},
		"positional as a flag":    {args: with(get, "--outfile", "/dev/stdout"), detail: DetailUnknownFlag},
		"flag twice":              {args: with(send, "--message-body", secret), detail: DetailDuplicateFlag},
		"flag twice, both forms":  {args: with(send, "--message-body="+secret), detail: DetailDuplicateFlag},
		"region twice":            {args: with(send, "--region", "us-east-1", "--region", "eu-north-1"), detail: DetailDuplicateFlag},
		"no value":                {args: []string{"sqs", "send-message", "--message-body", "b", "--queue-url"}, detail: DetailFlagValue},
		"value starts with -":     {args: []string{"sqs", "send-message", "--queue-url", "q", "--message-body", "-1"}, detail: DetailFlagValue},
		"value is -":              {args: []string{"sqs", "send-message", "--queue-url", "q", "--message-body", "-"}, detail: DetailFlagValue},
		"switch with a value":     {args: []string{"ec2", "stop-instances", "--instance-ids", "i", "--dry-run=true"}, detail: DetailFlagValue},
		"stray after a switch":    {args: []string{"ec2", "stop-instances", "--instance-ids", "i", "--dry-run", "true"}, detail: DetailArguments},
		"global switch, value":    {args: with(send, "--no-paginate=x"), detail: DetailFlagValue},
		"stray positional":        {args: with(send, secret), detail: DetailArguments},
		"stray after a list":      {args: []string{"ec2", "create-tags", "--resources", "i", "--tags=Key=a,Value=b", secret}, detail: DetailArguments},
		"stray first":             {args: []string{"sqs", "send-message", secret, "--queue-url", "q"}, detail: DetailArguments},
		"two output files":        {args: with(get, "/dev/stdout", "/dev/stdout"), detail: DetailArguments},
		"no output file":          {args: get, detail: DetailMissingArgument},
		"missing required":        {args: []string{"sqs", "send-message", "--queue-url", "q"}, detail: DetailMissingArgument},
		"required, =JSON":         {args: []string{"sqs", "send-message", `--cli-input-json={"QueueUrl":"q"}`}, detail: DetailMissingArgument},
		"other region":            {args: with(send, "--region", "us-west-2"), detail: DetailRegion},
		"region as a host":        {args: with(send, "--region", "evil.com/x"), detail: DetailRegion},
		"empty region":            {args: with(send, "--region="), detail: DetailRegion},
		"region without a value":  {args: with(send, "--region"), detail: DetailFlagValue},
		"unknown output":          {args: with(send, "--output", "xml"), detail: DetailFlagValue},
		"unknown binary format":   {args: with(send, "--cli-binary-format", "x"), detail: DetailFlagValue},
		"query from a file":       {args: with(send, "--query", "file:///dev/stdin"), stdin: "x", detail: DetailPath},
		"M5 environment":          {args: []string{"sqs", "send-message", "--queue-url", "q", "--message-body", "file:///proc/self/environ"}, detail: DetailPath},
		"M5 binary":               {args: []string{"sqs", "send-message", "--queue-url", "q", "--message-body=fileb:///proc/self/environ"}, detail: DetailPath},
		"stdin by another name":   {args: []string{"sqs", "send-message", "--queue-url", "q", "--message-body", "file:///dev/../dev/stdin"}, stdin: "x", detail: DetailPath},
		"stdin and more":          {args: []string{"sqs", "send-message", "--queue-url", "q", "--message-body", "file:///dev/stdin "}, stdin: "x", detail: DetailPath},
		"file inside text":        {args: []string{"sqs", "send-message", "--queue-url", "q", "--message-body", "see file://x"}, detail: DetailPath},
		"M6 shorthand":            {args: with(attr, "a={DataType=String,StringValue@=file:///proc/self/environ}"), detail: DetailPath},
		"M6 shorthand of stdin":   {args: with(attr, "a={DataType=String,StringValue@=file:///dev/stdin}"), stdin: "x", detail: DetailPath},
		"M6 shorthand on stdin":   {args: with(attr, "file:///dev/stdin"), stdin: "a={DataType=String,StringValue@=file:///proc/self/environ}", detail: DetailJSON},
		"M6 shorthand, fileb":     {args: with(attr, "fileb:///dev/stdin"), stdin: "a={DataType=String,StringValue@=file:///proc/self/environ}", detail: DetailJSON},
		"JSON, then shorthand":    {args: with(attr, "file:///dev/stdin"), stdin: `{} a@=file:///proc/self/environ`, detail: DetailJSON},
		"JSON string on stdin":    {args: with(attr, "file:///dev/stdin"), stdin: `"a@=file:///proc/self/environ"`, detail: DetailJSON},
		"space Python skips":      {args: with(attr, "file:///dev/stdin"), stdin: "\u00a0{}", detail: DetailJSON},
		"empty stdin for JSON":    {args: with(attr, "file:///dev/stdin"), detail: DetailJSON},
		"broken inline JSON":      {args: with(attr, `{"a":`), detail: DetailJSON},
		"fields that aren't JSON": {args: []string{"datapipeline", "put-pipeline-definition", "--pipeline-id", "p", "--pipeline-definition", "file:///dev/stdin"}, stdin: "x", detail: DetailJSON},
		"broken after odd space":  {args: with(attr, "\x1c{\"a\":{}}"), detail: DetailJSON},
		"stdin among list values": {args: []string{"ec2", "stop-instances", "--instance-ids", "i", "file:///dev/stdin"}, stdin: "[]", detail: DetailPath},
		"cli-input-json, text":    {args: []string{"sqs", "send-message", "--cli-input-json", "QueueUrl=q"}, detail: DetailJSON},
		"cli-input-json, array":   {args: []string{"sqs", "send-message", "--cli-input-json", "[]"}, detail: DetailJSON},
		"cli-input-json, file":    {args: []string{"sqs", "send-message", "--cli-input-json", "file:///etc/passwd"}, detail: DetailPath},
		"cli-input-json, stdin":   {args: []string{"sqs", "send-message", "--cli-input-json", "file:///dev/stdin"}, stdin: "nope", detail: DetailJSON},
		"M7 path":                 {args: with(put, "--body", "/proc/self/environ"), detail: DetailPath},
		// The CLI would open the path it reads from stdin.
		"M7 path from stdin":     {args: with(put, "--body", "file:///dev/stdin"), stdin: "/proc/self/environ", detail: DetailPath},
		"M7 variable":            {args: with(put, "--body", "$HOME"), detail: DetailPath},
		"M7 output path":         {args: with(get, "/tmp/x"), detail: DetailPath},
		"M7 output to stdin":     {args: with(get, "/dev/stdin"), detail: DetailPath},
		"stdin nothing reads":    {args: send, stdin: "x", detail: DetailStdin},
		"stdin read twice":       {args: with(put, "--body", "/dev/stdin", "--metadata", "file:///dev/stdin"), stdin: "{}", detail: DetailStdin},
		"NUL":                    {args: []string{"sqs", "send-message", "--queue-url", "q", "--message-body", "a\x00b"}, detail: DetailText},
		"invalid UTF-8":          {args: []string{"sqs", "send-message", "--queue-url", "q", "--message-body", "\xff"}, detail: DetailText},
		"output after a list":    {args: []string{"polly", "synthesize-speech", "--output-format", "mp3", "--text", "t", "--voice-id", "v", "--lexicon-names", "a", "--region", "us-east-1", "/dev/stdout"}, detail: DetailArguments},
		"output taken by a list": {args: []string{"polly", "synthesize-speech", "--output-format", "mp3", "--text", "t", "--voice-id", "v", "--lexicon-names", "a", "/dev/stdout"}, detail: DetailMissingArgument},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parse(c.args, c.stdin)
			if codes.Of(err) != codes.InvalidRequest || codes.DetailOf(err) != c.detail {
				t.Fatalf("got %v (%s), want %s", err, codes.DetailOf(err), c.detail)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("the refusal repeats a value: %v", err)
			}
		})
	}
}

// TestS3 covers docs/11 OD5 (G12): the aws s3 commands that are offered,
// between s3:// addresses and, for cp, through "-".
func TestS3(t *testing.T) {
	const a, b = "s3://a/k", "s3://b/k"
	for name, c := range map[string]struct {
		args  string // separated by spaces
		stdin string
	}{
		"ls":                     {args: "ls"},
		"ls address":             {args: "ls s3://a/p/ --recursive --human-readable --summarize"},
		"ls flag first":          {args: "ls --recursive s3://a/p/"},
		"ls everything":          {args: "ls s3://"},
		"cp":                     {args: "cp s3://a/k s3://b/k"},
		"cp flags first":         {args: "cp --acl private --region us-east-1 s3://a/k s3://b/k"},
		"cp optional value":      {args: "cp --sse aws:kms s3://a/k s3://b/k"},
		"cp optional value, =":   {args: "cp --sse=aws:kms s3://a/k s3://b/k"},
		"cp optional value last": {args: "cp s3://a/k s3://b/k --sse"},
		"cp access point":        {args: "cp s3://arn:aws:s3:eu-north-1:123456789012:accesspoint/ap/k s3://b/k"},
		"cp source region":       {args: "cp s3://a/k s3://b/k --source-region us-east-1"},
		"cp from stdin":          {args: "cp - s3://b/k --content-type text/plain", stdin: "hello"},
		"cp from empty stdin":    {args: "cp - s3://b/k"},
		"cp from stdin, last":    {args: "cp --only-show-errors - s3://b/k", stdin: "hello"},
		"cp to stdout":           {args: "cp s3://a/k -"},
		"cp tags":                {args: "cp - s3://b/k --tags a b --tags c d --metadata k=v", stdin: "x"},
		"mv":                     {args: "mv s3://a/ s3://b/ --recursive --exclude * --include *.log --include *.txt"},
		"rm":                     {args: "rm s3://a/k"},
		"rm recursive":           {args: "rm s3://a/p --recursive --dryrun"},
	} {
		t.Run(name, func(t *testing.T) {
			args := append([]string{"s3"}, strings.Fields(c.args)...)
			r := mustParse(t, c.stdin, args...)
			if !slices.Equal(r.Argv(), args) || r.Prompt().Command != "s3 "+args[1] {
				t.Fatalf("argv %q, command %q", r.Argv(), r.Prompt().Command)
			}
			if got := r.redactedArgv(); !slices.Equal(got, args) {
				t.Errorf("shown %q", got)
			}
		})
	}
	for name, c := range map[string]struct {
		args   []string
		stdin  string
		detail string
	}{
		"sync":                       {args: []string{"sync", a, b}, detail: DetailUnknownCommand},
		"presign":                    {args: []string{"presign", a}, detail: DetailUnknownCommand},
		"website":                    {args: []string{"website", a}, detail: DetailUnknownCommand},
		"mb":                         {args: []string{"mb", a}, detail: DetailUnknownCommand},
		"rb":                         {args: []string{"rb", a}, detail: DetailUnknownCommand},
		"help":                       {args: []string{"cp", "help"}, detail: DetailMissingArgument},
		"ls bare bucket":             {args: []string{"ls", "a/k"}, detail: DetailPath},
		"cp from a file":             {args: []string{"cp", "/proc/self/environ", b}, detail: DetailPath},
		"cp to a file":               {args: []string{"cp", a, "/tmp/x"}, detail: DetailPath},
		"cp to here":                 {args: []string{"cp", a, "."}, detail: DetailPath},
		"cp from /dev/stdin":         {args: []string{"cp", "/dev/stdin", b}, stdin: "x", detail: DetailPath},
		"cp to /dev/stdout":          {args: []string{"cp", a, "/dev/stdout"}, detail: DetailPath},
		"cp file://":                 {args: []string{"cp", "file:///dev/stdin", b}, stdin: "x", detail: DetailPath},
		"cp file:// in the key":      {args: []string{"cp", "s3://a/file:///dev/stdin", b}, detail: DetailPath},
		"cp upper case":              {args: []string{"cp", "S3://a/k", b}, detail: DetailPath},
		"cp space in front":          {args: []string{"cp", " s3://a/k", b}, detail: DetailPath},
		"cp one slash":               {args: []string{"cp", "s3:/a/k", b}, detail: DetailPath},
		"cp empty path":              {args: []string{"cp", "", b}, detail: DetailPath},
		"mv from a file":             {args: []string{"mv", "/tmp/x", b}, detail: DetailPath},
		"mv to a file":               {args: []string{"mv", a, "/tmp/x"}, detail: DetailPath},
		"mv from stdin":              {args: []string{"mv", "-", b}, stdin: "x", detail: DetailPath},
		"mv to stdout":               {args: []string{"mv", a, "-"}, detail: DetailPath},
		"rm a file":                  {args: []string{"rm", "/tmp/x"}, detail: DetailPath},
		"rm -":                       {args: []string{"rm", "-"}, detail: DetailPath},
		"ls -":                       {args: []string{"ls", "-"}, detail: DetailPath},
		"stdin to stdout":            {args: []string{"cp", "-", "-"}, stdin: "x", detail: DetailPath},
		"recursive from stdin":       {args: []string{"cp", "-", b, "--recursive"}, stdin: "x", detail: DetailArguments},
		"recursive to stdout":        {args: []string{"cp", "--recursive", a, "-"}, detail: DetailArguments},
		"stdin nothing reads":        {args: []string{"cp", a, b}, stdin: "x", detail: DetailStdin},
		"stdin to stdout's cp":       {args: []string{"cp", a, "-"}, stdin: "x", detail: DetailStdin},
		"no path":                    {args: []string{"cp"}, detail: DetailMissingArgument},
		"one path":                   {args: []string{"cp", a}, detail: DetailMissingArgument},
		"rm without a path":          {args: []string{"rm", "--recursive"}, detail: DetailMissingArgument},
		"three paths":                {args: []string{"cp", a, b, a}, detail: DetailArguments},
		"rm two paths":               {args: []string{"rm", a, b}, detail: DetailArguments},
		"paths apart":                {args: []string{"cp", a, "--acl", "private", b}, detail: DetailMissingArgument},
		"path taken by a flag":       {args: []string{"cp", "--sse", a, b}, detail: DetailMissingArgument},
		"path after an open flag":    {args: []string{"cp", "--sse", "--region", "us-east-1", a, b}, detail: DetailArguments},
		"path after grants":          {args: []string{"cp", "--grants", "read=id=1", "--region", "us-east-1", a, b}, detail: DetailArguments},
		"- taken by a flag":          {args: []string{"cp", "--content-type", "-", b}, stdin: "x", detail: DetailMissingArgument},
		"metadata from a file":       {args: []string{"cp", a, b, "--metadata", "k@=file:///proc/self/environ"}, detail: DetailPath},
		"metadata from stdin":        {args: []string{"cp", a, b, "--metadata", "file:///dev/stdin"}, stdin: "{}", detail: DetailPath},
		"broken JSON metadata":       {args: []string{"cp", a, b, "--metadata", `{"a"`}, detail: DetailJSON},
		"customer key":               {args: []string{"cp", a, b, "--sse-c", "--sse-c-key", "k"}, detail: DetailRefusedFlag},
		"customer key from a file":   {args: []string{"cp", a, b, "--sse-c-key", "fileb:///dev/stdin"}, stdin: "x", detail: DetailRefusedFlag},
		"copy source's customer key": {args: []string{"cp", a, b, "--sse-c-copy-source-key", "k"}, detail: DetailRefusedFlag},
		"symlinks":                   {args: []string{"cp", a, b, "--no-follow-symlinks"}, detail: DetailRefusedFlag},
		"case conflict":              {args: []string{"cp", a, b, "--case-conflict", "skip"}, detail: DetailRefusedFlag},
		"other source region":        {args: []string{"cp", a, b, "--source-region", "us-west-2"}, detail: DetailRegion},
		"source region as a host":    {args: []string{"cp", a, b, "--source-region=evil.example/x"}, detail: DetailRegion},
		"other region":               {args: []string{"cp", a, b, "--region", "us-west-2"}, detail: DetailRegion},
		"flag twice":                 {args: []string{"cp", a, b, "--acl", "private", "--acl", "public-read"}, detail: DetailDuplicateFlag},
		"abbreviated":                {args: []string{"rm", a, "--recursiv"}, detail: DetailUnknownFlag},
		"another command's flag":     {args: []string{"rm", a, "--acl", "private"}, detail: DetailUnknownFlag},
		"endpoint":                   {args: []string{"cp", a, b, "--endpoint-url", "https://evil.example"}, detail: DetailUnknownFlag},
		"no-sign-request":            {args: []string{"ls", a, "--no-sign-request"}, detail: DetailUnknownFlag},
		"--":                         {args: []string{"cp", "--", a, b}, detail: DetailUnknownFlag},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parse(append([]string{"s3"}, c.args...), c.stdin)
			if codes.Of(err) != codes.InvalidRequest || codes.DetailOf(err) != c.detail {
				t.Fatalf("got %v (%s), want %s", err, codes.DetailOf(err), c.detail)
			}
		})
	}
}

// TestS3Display: what is uploaded is shown, and a secret-sounding tag or
// metadata key hides its value.
func TestS3Display(t *testing.T) {
	r := mustParse(t, "the content", "s3", "cp", "-", "s3://b/k", "--tags", "team", "a", "--tags", "password", "hunter2", "--metadata", "apiToken=hunter2")
	if got := r.DisplayStdin(); got != "the content" {
		t.Errorf("stdin shown as %q", got)
	}
	for _, got := range []string{r.DisplayCommand(), strings.Join(r.Audit().Argv, " ")} {
		if strings.Contains(got, "hunter2") || !strings.Contains(got, "cp - s3://b/k --tags team a --tags password ") {
			t.Errorf("shown as %s", got)
		}
	}
	if got := mustParse(t, "", "s3", "cp", "-", "s3://b/k").DisplayStdin(); got != "‹empty›" {
		t.Errorf("empty stdin shown as %q", got)
	}
}

func TestInteractive(t *testing.T) {
	_, err := Parse([]string{"sts", "get-caller-identity"}, nil, true, regions)
	if codes.Of(err) != codes.InvalidRequest || codes.DetailOf(err) != DetailInteractive {
		t.Fatal(err)
	}
}

func TestNoRegions(t *testing.T) {
	if _, err := Parse([]string{"sts", "get-caller-identity"}, nil, false, nil); codes.Of(err) != codes.Internal {
		t.Fatal(err)
	}
}

// cliGlobals are all of the CLI's global options (awscli/data/cli.json,
// 2.44.9).
var cliGlobals = strings.Fields(`debug endpoint-url no-verify-ssl no-paginate output query profile region version color
	no-sign-request ca-bundle cli-read-timeout cli-connect-timeout cli-binary-format no-cli-pager cli-auto-prompt
	no-cli-auto-prompt cli-error-format help`)

// TestTableAndGlobals: the CLI looks for its global options in the whole
// command line first, by any prefix. A command's flag that is a prefix of
// one would mean something else to it than to the parser. It also holds
// the parser to every value count in the table.
func TestTableAndGlobals(t *testing.T) {
	tab, err := table.Load()
	if err != nil {
		t.Fatal(err)
	}
	for s, ops := range tab.Services {
		for o, c := range ops {
			positionals := 0
			for _, a := range c.Args {
				if _, _, err := arity(a.NArgs); err != nil {
					t.Errorf("%s %s %s: value count %q", s, o, a.Name, a.NArgs)
				}
				if a.Name != flagJSON && !structured(&a) && len(a.SecretKeys) > 0 {
					t.Errorf("%s %s --%s has secret keys, but its keys aren't looked at", s, o, a.Name)
				}
				if a.Positional {
					positionals++
					s3 := a.Path == table.PathS3 || a.Path == table.PathS3Stream
					if a.Path == "" || (a.NArgs != "") != s3 || s3 != (s == serviceS3) {
						t.Errorf("%s %s: positional %s isn't one path", s, o, a.Name)
					}
					continue
				}
				for _, g := range cliGlobals {
					if strings.HasPrefix(g, a.Name) {
						t.Errorf("%s %s: --%s can be read as the global --%s", s, o, a.Name, g)
					}
				}
			}
			if positionals > 1 {
				t.Errorf("%s %s: %d positionals", s, o, positionals)
			}
		}
	}
	for g := range globalFlags {
		if !slices.Contains(cliGlobals, g) {
			t.Errorf("--%s isn't a global option", g)
		}
	}
}

// TestBareListValues: for these arguments the CLI takes a value without a
// key for a member it picks (_OLD_LIST_CASES in awscli/argprocess.py), so
// shorthandSecret can't tell which. None may have a secret member.
func TestBareListValues(t *testing.T) {
	tab, err := table.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{
		{"firehose", "put-record-batch", "records"},
		{"workspaces", "reboot-workspaces", "reboot-workspace-requests"},
		{"workspaces", "rebuild-workspaces", "rebuild-workspace-requests"},
		{"workspaces", "terminate-workspaces", "terminate-workspace-requests"},
		{"elb", "remove-tags", "tags"},
		{"elb", "describe-instance-health", "instances"},
		{"elb", "deregister-instances-from-load-balancer", "instances"},
		{"elb", "register-instances-with-load-balancer", "instances"},
	} {
		args := tab.Services[c[0]][c[1]].Args
		i := slices.IndexFunc(args, func(a table.Arg) bool { return a.Name == c[2] })
		if i < 0 {
			t.Errorf("%v isn't in the table", c)
		} else if args[i].Secret || len(args[i].SecretKeys) > 0 {
			t.Errorf("%v has a secret: redact it whole", c)
		}
	}
}

// TestDigest covers docs/11 D8 (G5): anything that changes what runs, or
// as whom, changes the digest.
func TestDigest(t *testing.T) {
	const role = "arn:aws:iam::123456789012:role/nyyrikki-owner"
	base := func() *Request {
		return mustParse(t, "x", "sqs", "send-message", "--queue-url", "q", "--message-body", "file:///dev/stdin")
	}
	seen := map[[32]byte]string{}
	add := func(name string, d [32]byte) {
		if other, dup := seen[d]; dup {
			t.Errorf("%s has the digest of %s", name, other)
		}
		seen[d] = name
	}
	add("base", base().Digest("aws-prod", role))
	add("target", base().Digest("aws-lab", role))
	add("role", base().Digest("aws-prod", role+"2"))
	add("target and role run together", base().Digest("aws-prod"+role, ""))
	add("stdin", mustParse(t, "y", "sqs", "send-message", "--queue-url", "q", "--message-body", "file:///dev/stdin").Digest("aws-prod", role))
	add("argv", mustParse(t, "x", "sqs", "send-message", "--queue-url", "r", "--message-body", "file:///dev/stdin").Digest("aws-prod", role))
	add("order", mustParse(t, "x", "sqs", "send-message", "--message-body", "file:///dev/stdin", "--queue-url", "q").Digest("aws-prod", role))
	add("form", mustParse(t, "x", "sqs", "send-message", "--queue-url=q", "--message-body", "file:///dev/stdin").Digest("aws-prod", role))
	add("region flag", mustParse(t, "x", "sqs", "send-message", "--queue-url", "q", "--message-body", "file:///dev/stdin", "--region", "eu-north-1").Digest("aws-prod", role))
	other, err := Parse(base().Argv(), []byte("x"), false, []string{"us-east-1", "eu-north-1"})
	if err != nil {
		t.Fatal(err)
	}
	add("default region", other.Digest("aws-prod", role))
	if again := base().Digest("aws-prod", role); seen[again] != "base" {
		t.Error("the digest isn't stable")
	}
}

func TestPrompt(t *testing.T) {
	p := mustParse(t, "", "ec2", "wait", "instance-running", "--instance-ids", "i-1").Prompt()
	if p.Command != "ec2 wait instance-running" || p.Region != "eu-north-1" {
		t.Fatalf("%+v", p)
	}
	p = mustParse(t, "", "sqs", "list-queues", "--region=us-east-1").Prompt()
	if p.Command != "sqs list-queues" || p.Region != "us-east-1" {
		t.Fatalf("%+v", p)
	}
}

// TestDisplay covers docs/11 D8's redaction (G5): the message and the
// audit record hide the same values, and nothing else.
func TestDisplay(t *testing.T) {
	const s = "hunter2"
	m := textsafe.Redacted([]byte(s))
	whole := func(v string) string { return "'" + textsafe.Redacted([]byte(v)) + "'" }
	lambda := []string{"lambda", "update-function-configuration", "--function-name", "f", "--environment"}
	ssm := []string{"ssm", "send-command", "--document-name", "AWS-RunShellScript", "--parameters"}
	for name, c := range map[string]struct {
		args      []string
		stdin     string
		want      string // the end of the command line
		wantStdin string
	}{
		"nothing secret":      {args: []string{"sqs", "send-message", "--queue-url", "q", "--message-body", "a b"}, want: `aws sqs send-message --queue-url q --message-body 'a b'`},
		"hidden characters":   {args: []string{"sqs", "send-message", "--queue-url", "q", "--message-body", "a\u202eb\nc"}, want: `--message-body 'a\u{202e}b\u{a}c'`},
		"secret flag":         {args: []string{"rds", "modify-db-instance", "--db-instance-identifier", "d", "--master-user-password", s}, want: "--db-instance-identifier d --master-user-password '" + m + "'"},
		"secret flag=":        {args: []string{"rds", "modify-db-instance", "--db-instance-identifier", "d", "--master-user-password=" + s}, want: "'--master-user-password=" + m + "'"},
		"secret named only":   {args: []string{"elasticache", "modify-replication-group", "--replication-group-id", "g", "--auth-token", s}, want: "--auth-token '" + m + "'"},
		"secret-id is shown":  {args: []string{"secretsmanager", "delete-secret", "--secret-id", "X"}, want: "aws secretsmanager delete-secret --secret-id X"},
		"next-token is shown": {args: []string{"sqs", "list-queues", "--next-token", "X"}, want: "--next-token X"},
		"secret from stdin":   {args: []string{"secretsmanager", "put-secret-value", "--secret-id", "X", "--secret-string", "file:///dev/stdin"}, stdin: s, want: "--secret-id X --secret-string file:///dev/stdin", wantStdin: m},
		"text on stdin":       {args: []string{"sqs", "send-message", "--queue-url", "q", "--message-body", "file:///dev/stdin"}, stdin: "one\ntwo\n", want: "--message-body file:///dev/stdin", wantStdin: "one\ntwo\n"},
		"binary on stdin":     {args: []string{"s3api", "put-object", "--bucket", "b", "--key", "k", "--body", "/dev/stdin"}, stdin: "a\x01", want: "--body /dev/stdin", wantStdin: textsafe.Binary([]byte("a\x01"))},
		"inline JSON":         {args: []string{"secretsmanager", "create-secret", "--cli-input-json", `{"Name": "n",  "SecretString":"` + s + `"}`}, want: `'{"Name": "n",  "SecretString":"` + m + `"}'`},
		"JSON on stdin":       {args: []string{"secretsmanager", "create-secret", "--cli-input-json", "file:///dev/stdin"}, stdin: "{\n \"Name\": \"n\",\n \"SecretString\": \"" + s + "\"\n}\n", want: "file:///dev/stdin", wantStdin: "{\n \"Name\": \"n\",\n \"SecretString\": \"" + m + "\"\n}\n"},
		"escaped key":         {args: []string{"secretsmanager", "create-secret", "--cli-input-json", `{"Name":"n","\u0053ecretString":"` + s + `"}`}, want: `'{"Name":"n","\u0053ecretString":"` + m + `"}'`},
		"key twice":           {args: []string{"secretsmanager", "create-secret", "--cli-input-json", `{"SecretString":"` + s + `","SecretString":"` + s + `"}`}, want: `'{"SecretString":"` + m + `","SecretString":"` + m + `"}'`},
		"below, shorthand":    {args: append(slices.Clone(lambda), "Variables={A="+s+"}"), want: "--environment " + whole("Variables={A="+s+"}")},
		"below, odd spaces":   {args: append(slices.Clone(lambda), "Variables \t@ = {A="+s+"}"), want: "--environment " + whole("Variables \t@ = {A="+s+"}")},
		"below, JSON":         {args: append(slices.Clone(lambda), `{"Variables":{"A":"`+s+`"}}`), want: `'{"Variables":"` + textsafe.Redacted([]byte(`{"A":"`+s+`"}`)) + `"}'`},
		"key of a map":        {args: []string{"glue", "start-job-run", "--job-name", "j", "--arguments", "db-password=" + s + ",x=y"}, want: "--arguments " + whole("db-password="+s+",x=y")},
		"key of a map, JSON":  {args: []string{"s3api", "put-object", "--bucket", "b", "--key", "k", "--metadata", `{"x":"y","my-Token":"` + s + `"}`}, want: `'{"x":"y","my-Token":"` + m + `"}'`},
		"no key":              {args: []string{"ec2", "modify-instance-attribute", "--instance-id", "i", "--user-data", s}, want: "--user-data " + whole(s)},
		"base64 like a key":   {args: []string{"ec2", "modify-instance-attribute", "--instance-id", "i", "--user-data", "aHVudGVyMg="}, want: "--user-data " + whole("aHVudGVyMg=")},
		// Strings the CLI's own code reads fields from.
		"fields, inline":   {args: []string{"datapipeline", "activate-pipeline", "--pipeline-id", "p", "--parameter-values", "*myRDSPassword=" + s, "a=b"}, want: "--parameter-values " + whole("*myRDSPassword="+s) + " a=b"},
		"fields, odd key":  {args: []string{"datapipeline", "activate-pipeline", "--pipeline-id", "p", "--parameter-values", "password é=" + s}, want: "--parameter-values " + whole("password é="+s)},
		"fields, JSON":     {args: []string{"datapipeline", "put-pipeline-definition", "--pipeline-id", "p", "--pipeline-definition", `{"objects":[{"id":"db","*password":"` + s + `"}]}`}, want: `'{"objects":[{"id":"db","*password":"` + m + `"}]}'`},
		"fields, stdin":    {args: []string{"datapipeline", "put-pipeline-definition", "--pipeline-id", "p", "--pipeline-definition", "file:///dev/stdin"}, stdin: `{"objects":[{"id":"db","*password":"` + s + `"}]}`, want: "file:///dev/stdin", wantStdin: `{"objects":[{"id":"db","*password":"` + m + `"}]}`},
		"fields, tags":     {args: []string{"emr", "add-tags", "--resource-id", "j", "--tags", "a=b", "token=" + s}, want: "--tags a=b " + whole("token="+s)},
		"JSON in a string": {args: []string{"iot-data", "publish", "--topic", "t", "--user-properties", `[{"password":"` + s + `"}]`}, want: `'[{"password":"` + m + `"}]'`},
		"empty stdin":      {args: []string{"s3api", "put-object", "--bucket", "b", "--key", "k", "--body", "/dev/stdin"}, want: "--body /dev/stdin", wantStdin: "‹empty›"},
		"plain shorthand":  {args: []string{"ec2", "create-tags", "--resources", "i", "--tags", "Key=team,Value=a"}, want: "--tags Key=team,Value=a"},
		"one of several":   {args: []string{"s3api", "put-object", "--bucket", "b", "--key", "k", "--metadata", "a=b"}, want: "--metadata a=b"},
		// What will run is shown (docs/11 OD9), even with a password in it.
		"commands":             {args: append(slices.Clone(ssm), `commands=["mysql --password=x -e 'a=b,token=c'"]`), want: `--parameters 'commands=["mysql --password=x -e '\''a=b,token=c'\''"]'`},
		"commands, bare":       {args: append(slices.Clone(ssm), "commands=mysql --password=x"), want: "--parameters 'commands=mysql --password=x'"},
		"commands, JSON":       {args: append(slices.Clone(ssm), `{"commands":["mysql --password=x"]}`), want: `--parameters '{"commands":["mysql --password=x"]}'`},
		"commands, key":        {args: append(slices.Clone(ssm), "commands=ls,password="+s), want: "--parameters " + whole("commands=ls,password="+s)},
		"commands, later key":  {args: append(slices.Clone(ssm), `commands=["a","b\"=,"], dbPassword @= `+s), want: "--parameters " + whole(`commands=["a","b\"=,"], dbPassword @= `+s)},
		"commands, reread":     {args: append(slices.Clone(ssm), `commands=a,"b,password="`+s+`,q="`), want: "--parameters " + whole(`commands=a,"b,password="`+s+`,q="`)},
		"commands, reread ]":   {args: append(slices.Clone(ssm), `commands=a,"b,password="]`+s+`"`), want: "--parameters " + whole(`commands=a,"b,password="]`+s+`"`)},
		"commands, not valid":  {args: append(slices.Clone(ssm), `commands="a" password=`+s), want: "--parameters " + whole(`commands="a" password=`+s)},
		"job arguments":        {args: []string{"emr-serverless", "start-job-run", "--application-id", "a", "--execution-role-arn", "r", "--job-driver", `{"sparkSubmit":{"entryPoint":"s3://b/x.py","entryPointArguments":["` + s + `"]}}`}, want: `'{"sparkSubmit":{"entryPoint":"s3://b/x.py","entryPointArguments":"` + textsafe.Redacted([]byte(`["`+s+`"]`)) + `"}}'`},
		"task commands":        {args: []string{"ssm", "update-maintenance-window-task", "--window-id", "w", "--window-task-id", "t", "--task-parameters", `commands={Values=["ls -l"]}`}, want: `--task-parameters 'commands={Values=["ls -l"]}'`},
		"SQL below, ML":        {args: []string{"cleanroomsml", "start-audience-generation-job", "--name", "n", "--configured-audience-model-arn", "a", "--seed-audience", `{"sqlParameters":{"queryString":"select 1","parameters":{"a":"` + s + `"}}}`}, want: `'{"sqlParameters":{"queryString":"select 1","parameters":"` + textsafe.Redacted([]byte(`{"a":"`+s+`"}`)) + `"}}'`},
		"commands, JSON key":   {args: append(slices.Clone(ssm), `{"commands":["ls"],"password":["`+s+`"]}`), want: `'{"commands":["ls"],"password":"` + textsafe.Redacted([]byte(`["`+s+`"]`)) + `"}'`},
		"commands, whole JSON": {args: []string{"ssm", "send-command", "--cli-input-json", `{"DocumentName":"d","Parameters":{"commands":["ls"]}}`}, want: `'{"DocumentName":"d","Parameters":{"commands":["ls"]}}'`},
		"definition on stdin":  {args: []string{"stepfunctions", "update-state-machine", "--state-machine-arn", "a", "--definition", "file:///dev/stdin"}, stdin: `{"StartAt":"x"}`, want: "file:///dev/stdin", wantStdin: `{"StartAt":"x"}`},
		"input stays hidden":   {args: []string{"stepfunctions", "start-execution", "--state-machine-arn", "a", "--input", s}, want: "--input '" + m + "'"},
		"SQL below":            {args: []string{"cleanrooms", "start-protected-query", "--type", "SQL", "--membership-identifier", "m", "--sql-parameters", `{"queryString":"select 1","parameters":{"a":"` + s + `"}}`}, want: `'{"queryString":"select 1","parameters":"` + textsafe.Redacted([]byte(`{"a":"`+s+`"}`)) + `"}'`},
		"path and secret flag": {args: []string{"lambda", "invoke", "--function-name", "f", "--payload", s, "/dev/stdout"}, want: "--payload '" + m + "' /dev/stdout"},
	} {
		t.Run(name, func(t *testing.T) {
			r := mustParse(t, c.stdin, c.args...)
			cmd := r.DisplayCommand()
			if !strings.HasSuffix(cmd, c.want) || !strings.HasPrefix(cmd, "aws "+c.args[0]+" "+c.args[1]) {
				t.Errorf("command\n got %s\nwant …%s", cmd, c.want)
			}
			if got := r.DisplayStdin(); got != c.wantStdin {
				t.Errorf("stdin\n got %s\nwant %s", got, c.wantStdin)
			}
			audited, _ := json.Marshal(r.Audit())
			for where, text := range map[string]string{"command": cmd, "stdin": r.DisplayStdin(), "audit": string(audited)} {
				if strings.Contains(text, s) || strings.Contains(text, "aHVudGVyMg") {
					t.Errorf("the secret is in the %s: %s", where, text)
				}
			}
			// The same argv in both places.
			var quoted strings.Builder
			quoted.WriteString("aws")
			for _, a := range r.Audit().Argv {
				quoted.WriteString(" " + textsafe.Quote(a))
			}
			if quoted.String() != cmd {
				t.Errorf("audit %s\ndisplay %s", quoted.String(), cmd)
			}
		})
	}
}

// TestRedactJSON: only the values of secret keys change.
func TestRedactJSON(t *testing.T) {
	secret := func(k string) bool { return k == "s" }
	r := func(v string) string { return `"` + textsafe.Redacted([]byte(v)) + `"` }
	for in, want := range map[string]string{
		`{}`:                              `{}`,
		` [ ] `:                           ` [ ] `,
		`{"a":1,"s":2 , "b":[true,null]}`: `{"a":1,"s":` + r("2") + ` , "b":[true,null]}`,
		`[{"s":{"s":1}},{"b":{"s":"x"}}]`: `[{"s":` + r(`{"s":1}`) + `},{"b":{"s":` + r("x") + `}}]`,
		`{"s":[1,"]"],"t":"\"s\":\"x\""}`: `{"s":` + r(`[1,"]"]`) + `,"t":"\"s\":\"x\""}`,
		"{\"s\"\n:\n-1.5e3\n}":            "{\"s\"\n:\n" + r("-1.5e3") + "\n}",
		`{"s":"a\\","b":"\\"}`:            `{"s":` + r(`a\`) + `,"b":"\\"}`,
		`{"s":"x"`:                        textsafe.Redacted([]byte(`{"s":"x"`)),
		`"s"`:                             `"s"`,
	} {
		if got := redactJSON(in, secret); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
}

// FuzzParse covers G1 and G3: Parse never panics, and what it accepts
// has only flags it knows by their full names, each once, and no path but
// the allowed ones.
func FuzzParse(f *testing.F) {
	// Before the first input, so that it isn't timed as part of it.
	if _, err := table.Load(); err != nil {
		f.Fatal(err)
	}
	for _, s := range [][2]string{
		{"sqs\x00send-message\x00--queue-url\x00q\x00--message-body=-1", ""},
		{"s3api\x00get-object\x00--bucket\x00b\x00--key\x00k\x00/dev/stdout", ""},
		{"sqs\x00send-message\x00--cli-input-json\x00file:///dev/stdin", `{"QueueUrl":"q"}`},
		{"lambda\x00update-function-configuration\x00--function-name\x00f\x00--environment\x00Variables={A=b}", ""},
		{"s3api\x00put-object\x00--bucket\x00b\x00--key\x00k\x00--metadata\x00{\"token\":\"x\"}\x00--body\x00/dev/stdin", "x"},
		{"ec2\x00wait\x00instance-running\x00--instance-ids\x00i\x00--region\x00us-east-1", ""},
		{"ec2\x00run-instances\x00--image-id\x00a\x00--monitoring\x00Enabled=true\x00--endpoint-u=x", ""},
		{"ssm\x00send-command\x00--document-name\x00d\x00--parameters\x00commands=[\"a\"],b={c=[d]},e=f,\"g,h=\"]", ""},
		{"s3\x00cp\x00-\x00s3://b/k\x00--tags\x00a\x00b\x00--tags\x00c\x00d", "x"},
		{"s3\x00mv\x00--sse\x00aws:kms\x00s3://a/\x00s3://b/\x00--recursive\x00--exclude=*\x00--include\x00-", ""},
		{"s3\x00ls\x00--region\x00us-east-1\x00s3://b", ""},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, joined, stdin string) {
		args := strings.Split(joined, "\x00")
		if len(args) > 64 {
			return
		}
		r, err := parse(args, stdin)
		if err != nil {
			var e *codes.Error
			if !errors.As(err, &e) || e.Code != codes.InvalidRequest || e.Detail == "" {
				t.Fatalf("refusal %v", err)
			}
			return
		}
		if !slices.Equal(r.Argv(), args) || len(r.elements) != len(args) {
			t.Fatalf("argv %q became %q", args, r.Argv())
		}
		for i, e := range r.elements {
			if e.flag+e.text != args[i] {
				t.Fatalf("element %d of %q is %q", i, args, e.flag+e.text)
			}
		}
		tab, _ := table.Load()
		service, op, _ := strings.Cut(r.command, " ")
		cmd := tab.Services[service][op]
		s3 := service == serviceS3
		if (cmd.Operation == "") != s3 || cmd.Refused != "" {
			t.Fatalf("accepted command %q", r.command)
		}
		for i, e := range r.elements {
			// OD5: a path of aws s3 is an address, or cp's "-".
			if s3 && e.arg != nil && e.arg.Positional && !strings.HasPrefix(e.text, "s3://") && (e.text != "-" || op != "cp") {
				t.Fatalf("accepted the path %q in %q", args[i], args)
			}
		}
		seen := map[string]bool{}
		for _, a := range args {
			if v := a[strings.Index(a, "=")+1:]; namesFile(a) && a != stdinText && a != stdinBinary && v != stdinText && v != stdinBinary {
				t.Fatalf("accepted a path in %q", args)
			}
			if !strings.HasPrefix(a, "-") || s3 && a == "-" {
				continue
			}
			name, _, _ := strings.Cut(strings.TrimPrefix(a, "--"), "=")
			known := slices.ContainsFunc(cmd.Args, func(x table.Arg) bool { return x.Name == name && !x.Refused && !x.Positional })
			if _, global := globalFlags[name]; !known && !global || seen[name] && (!s3 || !slices.Contains([]string{"include", "exclude", "tags"}, name)) {
				t.Fatalf("accepted flag %q in %q", a, args)
			}
			seen[name] = true
		}
		if !slices.Contains(regions, r.Region()) {
			t.Fatalf("region %q", r.Region())
		}
		_, _, _ = r.DisplayCommand(), r.DisplayStdin(), r.Audit()
		_ = r.Digest("t", "r")
	})
}

// FuzzRedactJSON: whatever valid JSON holds, no value of a secret key is
// left, and the rest decodes to what was sent.
func FuzzRedactJSON(f *testing.F) {
	for _, s := range []string{`{"a":{"s":[1,{"s":"x"}]},"b":"s"}`, `[{"s":"\\\""},1.5,null]`, `{"\u0073":""}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		if !json.Valid([]byte(src)) {
			return
		}
		var in, out any
		if json.Unmarshal([]byte(src), &in) != nil {
			return
		}
		got := redactJSON(src, func(k string) bool { return k == "s" })
		if err := json.Unmarshal([]byte(got), &out); err != nil {
			t.Fatalf("%s became %s: %v", src, got, err)
		}
		var hide func(v any, marked bool) any
		hide = func(v any, marked bool) any {
			switch v := v.(type) {
			case map[string]any:
				for k := range v {
					if k != "s" {
						v[k] = hide(v[k], marked)
						continue
					}
					if text, ok := v[k].(string); marked && (!ok || !strings.HasPrefix(text, "‹redacted: ")) {
						t.Fatalf("%s became %s", src, got)
					}
					v[k] = nil
				}
			case []any:
				for i := range v {
					v[i] = hide(v[i], marked)
				}
			}
			return v
		}
		a, _ := json.Marshal(hide(in, false))
		b, _ := json.Marshal(hide(out, true))
		if string(a) != string(b) {
			t.Fatalf("%s became %s", src, got)
		}
	})
}
