package main

import (
	"archive/zip"
	"bytes"
	"crypto"
	"database/sql"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/Tuhis/Nyyrikki/internal/awstarget/table"
)

// fakeModel has one service, "thing", with what the generator must tell
// apart.
const fakeModel = `{
 "operations": {
  "PutThing":  {"input": {"shape": "PutIn"}, "output": {"shape": "Empty"}},
  "GetThing":  {"input": {"shape": "GetIn"}, "output": {"shape": "GetOut"}},
  "GetLogin":  {"input": {"shape": "GetIn"}, "output": {"shape": "LoginOut"}},
  "OpenShell": {"input": {"shape": "GetIn"}, "output": {"shape": "Empty"}}
 },
 "shapes": {
  "Empty":    {"type": "structure", "members": {}},
  "Str":      {"type": "string"},
  "Hidden":   {"type": "string", "sensitive": true},
  "Hidden2":  {"type": "structure", "sensitive": true, "members": {"New": {"shape": "Str"}}},
  "Bool":     {"type": "boolean"},
  "Data":     {"type": "blob", "streaming": true},
  "HiddenMap":{"type": "map", "key": {"shape": "Str"}, "value": {"shape": "Hidden"}},
  "Nested":   {"type": "structure", "members": {
     "Self": {"shape": "Nested"}, "Plain": {"shape": "Str"}, "Env": {"shape": "HiddenMap"},
     "AuthToken": {"shape": "Str"}, "SecretArn": {"shape": "Str"}, "UseToken": {"shape": "Bool"}}},
  "Job":      {"type": "structure", "members": {"Script": {"shape": "Script"}, "Input": {"shape": "Hidden"}}},
  "Script":   {"type": "structure", "sensitive": true, "members": {"Text": {"shape": "Str"}, "Arg": {"shape": "Hidden"}}},
  "Nesteds":  {"type": "list", "member": {"shape": "Nested"}},
  "PutIn":    {"type": "structure", "members": {
     "ThingID": {"shape": "Str"}, "Version": {"shape": "Str"}, "Doc": {"shape": "Str", "jsonvalue": true}, "Force": {"shape": "Bool"},
     "Body": {"shape": "Data"}, "Code": {"shape": "Hidden"}, "Script": {"shape": "HiddenMap"}, "Job": {"shape": "Job"}, "Parts": {"shape": "Nesteds"},
     "ClientToken": {"shape": "Str", "idempotencyToken": true}, "SecretId": {"shape": "Hidden"}}},
  "GetIn":    {"type": "structure", "members": {"ThingID": {"shape": "Str"}}},
  "GetOut":   {"type": "structure", "payload": "Body", "members": {"Body": {"shape": "Data"}}},
  "Creds":    {"type": "structure", "members": {"SecretAccessKey": {"shape": "Str"}}},
  "CredList": {"type": "list", "member": {"shape": "Creds"}},
  "LoginOut": {"type": "structure", "members": {"Logins": {"shape": "CredList"}}}
 }}`

const fakeWaiters = `{"waiters": {"ThingReady": {"operation": "GetThing"}, "ShellOpen": {"operation": "OpenShell"}}}`

type row struct {
	parent, cmd, arg, typ string
	nargs                 any
	required              bool
}

func generated(parent, cmd string, rows ...row) []row {
	for i := range rows {
		rows[i].parent, rows[i].cmd = parent, cmd
	}
	return append(rows,
		row{parent, cmd, "cli-input-json", "string", nil, false},
		row{parent, cmd, "cli-input-yaml", "string", nil, false},
		row{parent, cmd, "generate-cli-skeleton", "string", "?", false})
}

func fakeRows() []row {
	id := row{arg: "thing-id", typ: "string", required: true}
	rows := generated("aws.thing", "put-thing", id,
		row{arg: "thing-version", typ: "string"}, // renamed from Version
		row{arg: "doc", typ: "string"},
		row{arg: "force", typ: "boolean"}, row{arg: "no-force", typ: "boolean"},
		row{arg: "body", typ: "blob"}, row{arg: "code", typ: "string"},
		row{arg: "script", typ: "map"}, row{arg: "job", typ: "structure"},
		row{arg: "parts", typ: "list", nargs: "*"},
		row{arg: "client-token", typ: "string"}, row{arg: "secret-id", typ: "string"})
	rows = append(rows, row{"aws.thing", "get-thing", "thing-id", "string", nil, true},
		row{"aws.thing", "get-thing", "outfile", "string", nil, false})
	rows = append(rows, generated("aws.thing", "get-login", id)...)
	rows = append(rows, row{"aws.thing", "open-shell", "thing-id", "string", nil, true})
	rows = append(rows, generated("aws.thing.wait", "thing-ready", id)...)
	rows = append(rows, generated("aws.thing.wait", "shell-open", id)...)
	return append(rows, row{"aws.thing", "own-command", "path", "string", nil, false},
		row{"aws.thing.own-command", "sub", "x", "string", nil, false},
		row{"aws.local", "do", "path", "string", nil, false})
}

const (
	fakeArguments = `
* * --cli-input-json value
* * --outfile stdout
thing * --thing-version value Version
`
	fakeOperations = `
thing:GetLogin credentials
thing:OpenShell cli-code draws on a terminal
`
	fakeSecrets = `
AuthToken secret
SecretArn shown # an ARN
SecretId identifier
thing:Script code 4:2aa8e616
`
)

// writeBuild writes a zip as AWS lays it out, from the rows and models.
func writeBuild(t *testing.T, name string, rows []row, files map[string]string) {
	t.Helper()
	index := filepath.Join(t.TempDir(), "ac.index")
	db, err := sql.Open("sqlite", index)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	exec := func(q string, a ...any) {
		t.Helper()
		if _, err := db.Exec(q, a...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`BEGIN`) // one write to disk, not one per row
	exec(`CREATE TABLE command_table (command TEXT, full_name TEXT, parent TEXT, PRIMARY KEY (command, parent))`)
	exec(`CREATE TABLE param_table (param_id INTEGER PRIMARY KEY, argname TEXT, type_name TEXT, command TEXT,
		parent TEXT, nargs TEXT, positional_arg TEXT, required INTEGER)`)
	for _, r := range rows {
		exec(`INSERT OR IGNORE INTO command_table (command, parent) VALUES (?, ?)`, r.cmd, r.parent)
		exec(`INSERT INTO param_table (argname, type_name, command, parent, nargs, positional_arg, required)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, r.arg, r.typ, r.cmd, r.parent, r.nargs, map[bool]string{true: "1", false: "0"}[r.arg == "paths"], r.required)
	}
	exec(`COMMIT`)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(index)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	add := func(n string, c []byte) {
		w, err := z.Create(n)
		if err == nil {
			_, err = w.Write(c)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	add(indexPath, raw)
	for _, n := range slices.Sorted(maps.Keys(files)) {
		add(modelsPath+n, []byte(files[n]))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func fakeFiles() map[string]string {
	return map[string]string{
		"thing/2020-01-01/service-2.json": fakeModel,
		"thing/2020-01-01/waiters-2.json": fakeWaiters,
		"thing/2020-01-01/other.json":     "not read",
	}
}

// writeLists writes a table package's own files.
func writeLists(t *testing.T, dir, arguments, operations, outputs, secrets string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "reviewed"), 0o700); err != nil {
		t.Fatal(err)
	}
	for n, c := range map[string]string{"arguments": arguments, "operations": operations, "outputs": outputs, "secrets": secrets} {
		if err := os.WriteFile(filepath.Join(dir, "reviewed", n+".txt"), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func fakeGenerate(t *testing.T, rows []row, files map[string]string, arguments, operations, secrets string) (*table.Table, []string) {
	t.Helper()
	dir := t.TempDir()
	name := filepath.Join(dir, "cli.zip")
	writeBuild(t, name, rows, files)
	writeLists(t, dir, arguments, operations, "", secrets)
	b, err := readBuild(name)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := readReviewed(filepath.Join(dir, "reviewed"))
	if err != nil {
		t.Fatal(err)
	}
	return generate(b, "2.0.1", rev)
}

func TestGenerate(t *testing.T) {
	tab, problems := fakeGenerate(t, fakeRows(), fakeFiles(), fakeArguments, fakeOperations, fakeSecrets)
	if len(problems) > 0 {
		t.Fatalf("problems: %q", problems)
	}
	if got := slices.Sorted(maps.Keys(tab.Services)); !slices.Equal(got, []string{"thing"}) {
		t.Fatalf("services %q", got)
	}
	cmds := tab.Services["thing"]
	if got := slices.Sorted(maps.Keys(cmds)); !slices.Equal(got,
		[]string{"get-login", "get-thing", "open-shell", "put-thing", "wait shell-open", "wait thing-ready"}) {
		t.Errorf("commands %q", got)
	}
	if c := cmds["get-login"]; c.Refused != table.RefusedCredentials || c.Args != nil || c.Operation != "thing:GetLogin" {
		t.Errorf("get-login: %+v", c)
	}
	if c := cmds["open-shell"]; c.Refused != table.RefusedCLICode {
		t.Errorf("open-shell: %+v", c)
	}
	if c := cmds["wait shell-open"]; c.Refused != "" || len(c.Args) == 0 {
		t.Errorf("wait shell-open: %+v", c)
	}

	args := map[string]table.Arg{}
	for _, a := range cmds["put-thing"].Args {
		args[a.Name] = a
	}
	if args["body"].Path != table.PathIn || args["force"].NArgs != "0" || args["parts"].NArgs != "*" || !args["thing-id"].Required {
		t.Errorf("put-thing: %+v", args)
	}
	if !args["doc"].Fields || args["thing-version"].Fields {
		t.Errorf("put-thing fields: %+v", args)
	}
	if !args["code"].Secret || args["secret-id"].Secret || args["client-token"].Secret || args["thing-version"].Secret {
		t.Errorf("put-thing secrets: %+v", args)
	}
	if a := args["parts"]; a.Secret || !slices.Equal(a.SecretKeys, []string{"AuthToken", "Env"}) ||
		!slices.Equal(a.ShownKeys, []string{"SecretArn", "UseToken"}) {
		t.Errorf("parts: %+v", a)
	}
	if a := args["cli-input-json"]; !slices.Equal(a.SecretKeys, []string{"Arg", "AuthToken", "Code", "Env", "Input"}) || !slices.Contains(a.ShownKeys, "SecretId") {
		t.Errorf("cli-input-json: %+v", a)
	}
	// What will run is shown, though marked; what is next to it isn't.
	if a := args["script"]; a.Secret || !a.Code || a.SecretKeys != nil {
		t.Errorf("script: %+v", a)
	}
	if a := args["job"]; a.Secret || !a.Code || !slices.Equal(a.SecretKeys, []string{"Arg", "Input"}) {
		t.Errorf("job: %+v", a)
	}
	if args["parts"].Code || args["code"].Code {
		t.Errorf("put-thing code: %+v", args)
	}
	if _, ok := args["cli-input-yaml"]; ok {
		t.Error("cli-input-yaml is in the table")
	}
	out := cmds["get-thing"].Args[1]
	if out.Path != table.PathOut || !out.Positional || !out.Required {
		t.Errorf("outfile: %+v", out)
	}
}

// Whatever a CLI update brings that nobody has reviewed must stop the
// generator (docs/11 G10).
func TestUnreviewed(t *testing.T) {
	model := func(old, now string) map[string]string {
		f := fakeFiles()
		k := "thing/2020-01-01/service-2.json"
		if !strings.Contains(f[k], old) {
			t.Fatalf("the model has no %s", old)
		}
		f[k] = strings.Replace(f[k], old, now, 1)
		return f
	}
	add := func(r ...row) []row { return append(fakeRows(), r...) }
	for name, c := range map[string]struct {
		rows                           []row
		files                          map[string]string
		arguments, operations, secrets string // added
		want                           string
	}{
		"added argument": {rows: add(row{"aws.thing", "put-thing", "key-file", "string", nil, false}),
			want: "argument the CLI added or changed: thing put-thing --key-file"},
		"changed type": {files: model(`"ThingID": {"shape": "Str"}, "Version"`, `"ThingID": {"shape": "Nested"}, "Version"`),
			want: "argument the CLI added or changed: thing put-thing --thing-id"},
		"parameter without an argument": {files: model(`"PutIn":    {"type": "structure", "members": {`, `"PutIn":    {"type": "structure", "members": {"New": {"shape": "Str"},`),
			want: "parameter without an argument: thing put-thing: New"},
		"credential in a result": {files: model(`"Body": {"shape": "Data"}}},
  "Creds"`, `"Body": {"shape": "Data"}, "sessionToken": {"shape": "Str"}}},
  "Creds"`), want: "operation that may return a credential: thing:GetThing (GetOut.sessionToken)"},
		"secret-sounding name": {files: model(`"Plain"`, `"ProxyPassword"`), want: "secret-sounding name: ProxyPassword (thing)"},
		"waiter without a model": {rows: add(row{"aws.thing.wait", "gone", "x", "string", nil, false}),
			want: "waiter without a model: thing wait gone"},
		"stale argument":         {arguments: "thing put-thing --gone value\n", want: "reviewed, but not in this build: arguments.txt"},
		"stale operation":        {operations: "thing:Gone allow Password because\n", want: "reviewed, but not in this build: operations.txt"},
		"stale name":             {secrets: "GoneToken shown\n", want: "reviewed, but not in this build: secrets.txt"},
		"code that isn't marked": {secrets: "thing:Version code 1:00000000\n", want: "reviewed, but not in this build: secrets.txt"},
		"code of another operation": {files: model(`"GetIn":    {"type": "structure", "members": {`, `"GetIn":    {"type": "structure", "members": {"Script": {"shape": "Hidden"}, `),
			rows: add(row{"aws.thing", "get-thing", "script", "string", nil, false}),
			want: "code in other operations or with other fields than reviewed, now "},
		"code in another place": {files: model(`"Self": {"shape": "Nested"}`, `"Self": {"shape": "Nested"}, "Script": {"shape": "Hidden"}`),
			want: "code in other operations or with other fields than reviewed, now "},
		"code with a field that lost its mark": {files: model(`"Arg": {"shape": "Hidden"}`, `"Arg": {"shape": "Str"}`),
			want: "code in other operations or with other fields than reviewed, now "},
		"code with another field": {files: model(`"value": {"shape": "Hidden"}`, `"value": {"shape": "Hidden2"}`),
			want: "code in other operations or with other fields than reviewed, now "},
		"unknown parameter":      {rows: add(row{"aws.thing", "put-thing", "x", "string", nil, false}), arguments: "thing put-thing --x value Gone\n", want: "a parameter that doesn't exist"},
		"streamed parameter":     {rows: add(row{"aws.thing", "put-thing", "x", "string", nil, false}), arguments: "thing put-thing --x value Body\n", want: "sets a streamed parameter"},
		"wide entry, other type": {rows: add(row{"aws.thing", "put-thing", "x", "blob", nil, false}), arguments: "thing * --x value ThingID\n", want: "must not change a type"},
		"secret added argument":  {rows: add(row{"aws.thing", "put-thing", "my-password", "string", nil, false}), arguments: "thing put-thing --my-password value\n", want: "reviewed as a plain value: thing put-thing --my-password"},
		"output without a body":  {rows: add(row{"aws.thing", "put-thing", "outfile", "string", nil, false}), want: "output file of an operation without a body"},
	} {
		t.Run(name, func(t *testing.T) {
			if c.rows == nil {
				c.rows = fakeRows()
			}
			if c.files == nil {
				c.files = fakeFiles()
			}
			_, problems := fakeGenerate(t, c.rows, c.files, fakeArguments+c.arguments, fakeOperations+c.operations, fakeSecrets+c.secrets)
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, c.want) }) {
				t.Errorf("problems %q, want %q", problems, c.want)
			}
		})
	}
	// An operation the CLI replaced has no --cli-input-json.
	_, problems := fakeGenerate(t, fakeRows(), fakeFiles(), fakeArguments, "thing:GetLogin credentials\n", fakeSecrets)
	if len(problems) != 1 || !strings.Contains(problems[0], "replaced by the CLI's own code (no --cli-input-json): thing:OpenShell") {
		t.Errorf("problems %q", problems)
	}
}

// The search for credentials in results is broad, and only a reviewed name or
// operation passes it.
func TestCredentialSearch(t *testing.T) {
	const old = `"Body": {"shape": "Data"}}},
  "Creds"`
	find := func(members, shapes, operations, outputs string) []string {
		t.Helper()
		files := fakeFiles()
		k := "thing/2020-01-01/service-2.json"
		if !strings.Contains(files[k], old) {
			t.Fatal("the model has no GetOut to change")
		}
		files[k] = strings.Replace(files[k], old, `"Body": {"shape": "Data"}, `+members+`}}, `+shapes+`
  "Creds"`, 1)
		dir := t.TempDir()
		name := filepath.Join(dir, "cli.zip")
		writeBuild(t, name, fakeRows(), files)
		writeLists(t, dir, fakeArguments, fakeOperations+operations, outputs, fakeSecrets)
		b, err := readBuild(name)
		if err != nil {
			t.Fatal(err)
		}
		rev, err := readReviewed(filepath.Join(dir, "reviewed"))
		if err != nil {
			t.Fatal(err)
		}
		_, problems := generate(b, "2.0.1", rev)
		return problems
	}
	const part = `"Part": {"type": "structure", "members": {"value": {"shape": "Str"}, "arn": {"shape": "Str"}}},
  "Parts2": {"type": "list", "member": {"shape": "Part"}}, "Strs": {"type": "list", "member": {"shape": "Str"}},
  "ApiKey": {"type": "structure", "members": {"value": {"shape": "Str"}}},
  "GetAccessTokenOutput": {"type": "structure", "members": {"value": {"shape": "Str"}}},`
	for _, c := range []struct{ members, want string }{
		{`"Password": {"shape": "Str"}`, "GetOut.Password"},
		{`"Secret": {"shape": "Str"}`, "GetOut.Secret"},
		{`"ServiceCredentials": {"shape": "HiddenMap"}`, "GetOut.ServiceCredentials"},
		{`"BackupTokens": {"shape": "Strs"}`, "GetOut.BackupTokens"},
		{`"streamKey": {"shape": "Part"}`, "Part.value"},
		{`"streamKeys": {"shape": "Parts2"}`, "Part.value"},
		{`"PresignedURL": {"shape": "Str"}`, "GetOut.PresignedURL"},
		{`"authorizationUrl": {"shape": "Str"}`, "GetOut.authorizationUrl"},
		{`"registrationUrl": {"shape": "Str"}`, "GetOut.registrationUrl"},
		{`"ActivationCode": {"shape": "Str"}`, "GetOut.ActivationCode"},
		{`"item": {"shape": "ApiKey"}`, "ApiKey.value"},
		{`"item": {"shape": "GetAccessTokenOutput"}`, "GetAccessTokenOutput.value"},
		{`"NextToken": {"shape": "Str"}, "SecretArn": {"shape": "Str"}, "HasPassword": {"shape": "Bool"}, "Plain": {"shape": "Part"}`, ""},
		{`"RequestToken": {"shape": "Str", "idempotencyToken": true}`, ""},
	} {
		problems := find(c.members, part, "", "")
		if c.want == "" {
			if len(problems) > 0 {
				t.Errorf("%s: %q", c.members, problems)
			}
			continue
		}
		if want := "operation that may return a credential: thing:GetThing (" + c.want + ")"; !slices.Equal(problems, []string{want}) {
			t.Errorf("%s: %q, want %q", c.members, problems, want)
		}
	}

	const two = `"Password": {"shape": "Str"}, "Secret": {"shape": "Str"}`
	one := func(name string, p []string, want string) {
		t.Helper()
		if want == "" && len(p) > 0 || want != "" && (len(p) != 1 || !strings.Contains(p[0], want)) {
			t.Errorf("%s: %q, want %q", name, p, want)
		}
	}
	const gone = "aaaaaaaa" // a hash of other names
	get := strings.TrimPrefix(opSet(map[string]bool{"thing:GetThing": true}), "1:")
	pass := "thing:GetOut.Password 1:" + get + " because\n"
	secret := "thing:GetOut.Secret 1:" + get + " because\n"
	one("both names reviewed", find(two, "", "", pass+secret), "")
	one("one name reviewed", find(two, "", "", pass), "thing:GetThing (GetOut.Secret)")
	one("one operation too many", find(two, "", "", pass+"thing:GetOut.Secret 2:"+get+" because\n"), "now 1:"+get+": outputs.txt")
	one("an operation in place of another", find(two, "", "", pass+"thing:GetOut.Secret 1:"+gone+" because\n"), "(thing:GetThing)")
	const second = `, "Other": {"shape": "Other"}`
	const other = `"Other": {"type": "structure", "members": {"Password": {"shape": "Str"}}},`
	one("the name in another structure", find(two+second, other, "", pass+secret), "thing:GetThing (Other.Password)")
	one("operation reviewed", find(two, "", "thing:GetThing allow GetOut.Password,GetOut.Secret because\n", ""), "")
	one("a name in each list", find(two, "", "thing:GetThing allow GetOut.Password because\n", secret), "")
	// An "allow" covers the names it lists and no others.
	one("a new name in an allowed operation", find(two, "", "thing:GetThing allow GetOut.Password because\n", ""), "thing:GetThing (GetOut.Secret)")
	one("the name elsewhere in an allowed operation", find(two+second, other, "thing:GetThing allow GetOut.Password,GetOut.Secret because\n", ""), "thing:GetThing (Other.Password)")
	one("an allowed name that is gone", find(two, "", "thing:GetThing allow GetOut.Password,GetOut.Secret,Gone because\n", ""), "not in the result of thing:GetThing: Gone")
	one("an entry nothing uses", find(two, "", "thing:GetThing allow GetOut.Password,GetOut.Secret because\n", pass), "not in this build: outputs.txt")
}

func TestReviewedArguments(t *testing.T) {
	rows := append(fakeRows(),
		row{"aws.thing", "put-thing", "in", "string", nil, false}, row{"aws.thing", "put-thing", "no", "string", nil, false},
		row{"aws.thing", "put-thing", "key", "string", nil, false}, row{"aws.thing", "put-thing", "many", "string", nil, false},
		row{"aws.thing", "put-thing", "copy", "string", nil, false},
		row{"aws.thing", "put-thing", "text", "string", nil, false})
	tab, problems := fakeGenerate(t, rows, fakeFiles(), fakeArguments+`
thing put-thing --in stdin
thing put-thing --no refuse
thing put-thing --key secret
thing put-thing --many value Parts nargs=*
thing put-thing --copy value Code
thing put-thing --text fields
`, fakeOperations, fakeSecrets)
	if len(problems) > 0 {
		t.Fatalf("problems: %q", problems)
	}
	args := map[string]table.Arg{}
	for _, a := range tab.Services["thing"]["put-thing"].Args {
		args[a.Name] = a
	}
	if args["in"].Path != table.PathIn || !args["no"].Refused || !args["key"].Secret || args["many"].NArgs != "*" ||
		!args["copy"].Secret || !args["text"].Fields || args["copy"].Fields || !slices.Contains(args["many"].SecretKeys, "Env") {
		t.Errorf("%+v", args)
	}
}

// TestS3Commands: nothing of an aws s3 command gets into the table without
// a review, and only the commands that are offered do (docs/11 OD5).
func TestS3Commands(t *testing.T) {
	rows := append(fakeRows(),
		row{"aws.s3", "cp", "paths", "string", "2", false}, row{"aws.s3", "cp", "recursive", "boolean", nil, false},
		row{"aws.s3", "cp", "include", "string", "1", false}, row{"aws.s3", "cp", "source-region", "string", nil, false},
		row{"aws.s3", "cp", "links", "boolean", nil, false},
		row{"aws.s3", "ls", "paths", "string", "?", false},
		row{"aws.s3", "sync", "paths", "string", "2", false})
	const lists = `
s3 cp --paths s3-stream
s3 ls --paths s3
s3 * --recursive value
s3 * --include repeat
s3 * --source-region region
s3 * --links refuse
`
	gen := func(rows []row, lists string) (*table.Table, []string) {
		return fakeGenerate(t, rows, fakeFiles(), fakeArguments+lists, fakeOperations, fakeSecrets)
	}
	tab, problems := gen(rows, lists)
	if len(problems) > 0 {
		t.Fatalf("problems: %q", problems)
	}
	want := []table.Arg{
		{Name: "paths", Type: "string", NArgs: "2", Required: true, Positional: true, Path: table.PathS3Stream},
		{Name: "recursive", Type: "boolean", NArgs: "0"},
		{Name: "include", Type: "string", NArgs: "1", Repeat: true},
		{Name: "source-region", Type: "string", Region: true},
		{Name: "links", Type: "boolean", NArgs: "0", Refused: true},
	}
	if got := tab.Services["s3"]["cp"].Args; !reflect.DeepEqual(got, want) {
		t.Errorf("s3 cp: %+v", got)
	}
	if ls := tab.Services["s3"]["ls"].Args; len(ls) != 1 || ls[0].Required || ls[0].Path != table.PathS3 {
		t.Errorf("s3 ls: %+v", ls)
	}
	if _, ok := tab.Services["s3"]["sync"]; ok {
		t.Error("s3 sync is in the table")
	}

	for name, c := range map[string]struct {
		more  []row
		lists string
		want  string
	}{
		"new argument":     {[]row{{"aws.s3", "ls", "new", "string", nil, false}}, lists, "added or changed: s3 ls --new"},
		"secret-sounding":  {[]row{{"aws.s3", "ls", "token", "string", nil, false}}, lists + "s3 ls --token value\n", "secret-sounding name: s3 ls --token"},
		"path as a value":  {nil, strings.Replace(lists, "ls --paths s3", "ls --paths value", 1), "a path without its class"},
		"value as a path":  {nil, strings.Replace(lists, "--links refuse", "--links s3", 1), "a path without its class"},
		"another class":    {nil, strings.Replace(lists, "--links refuse", "--links stdin", 1), "class not for an aws s3 command"},
		"entry for no one": {nil, lists + "s3 * --gone value\n", "not in this build"},
		"class elsewhere":  {[]row{{"aws.thing", "put-thing", "x", "string", nil, false}}, lists + "thing put-thing --x repeat\n", "class only for an aws s3 command"},
	} {
		_, problems := gen(append(slices.Clone(rows), c.more...), c.lists)
		if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, c.want) }) {
			t.Errorf("%s: problems %q, want %q", name, problems, c.want)
		}
	}
}

func TestReviewedSyntax(t *testing.T) {
	for _, c := range [][4]string{
		{"thing put-thing --x\n", "", ""},
		{"thing put-thing x value\n", "", ""},
		{"thing put-thing --x maybe\n", "", ""},
		{"thing * --x value\n", "", ""},
		{"thing a --x value\nthing a --x refuse\n", "", ""},
		{"", "GetThing credentials\n", ""},
		{"", "thing:GetThing maybe\n", ""},
		{"", "thing:GetThing allow because\n", ""},
		{"", "thing:GetThing cli-code\nthing:GetThing allow Name really\n", ""},
		{"", "", "Token\n"},
		{"", "", "Token maybe\n"},
		{"", "", "Token shown\nToken secret\n"},
		{"", "", "", "Token 1:01234567 because\n"},
		{"", "", "", "thing:Token because it is\n"},
		{"", "", "", "thing:Token 1:01234567 because\nthing:Token 1:01234567 really\n"},
	} {
		dir := t.TempDir()
		writeLists(t, dir, c[0], c[1], c[3], c[2])
		if _, err := readReviewed(filepath.Join(dir, "reviewed")); err == nil {
			t.Errorf("accepted %q", c)
		}
	}
	if _, err := readReviewed(t.TempDir()); err == nil {
		t.Error("no lists, no error")
	}
}

func TestReadBuildErrors(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"no models":       {},
		"bad model":       {"thing/1/service-2.json": "x"},
		"two versions":    {"thing/1/service-2.json": "{}", "thing/2/service-2.json": "{}"},
		"compressed":      {"thing/1/service-2.json.gz": "x"},
		"bad waiters":     {"thing/1/service-2.json": "{}", "thing/1/waiters-2.json": "x"},
		"waiters, no one": {"other/1/service-2.json": "{}", "thing/1/waiters-2.json": "{}"},
	} {
		n := filepath.Join(t.TempDir(), "cli.zip")
		writeBuild(t, n, fakeRows(), files)
		if _, err := readBuild(n); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := readBuild(filepath.Join(t.TempDir(), "none.zip")); err == nil {
		t.Error("no file, no error")
	}
	bad := filepath.Join(t.TempDir(), "ac.index")
	if err := os.WriteFile(bad, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readIndex(bad); err == nil {
		t.Error("a broken index was read")
	}
}

// server serves dir as the download site.
func server(t *testing.T, dir string) string {
	t.Helper()
	s := httptest.NewServer(http.FileServer(http.Dir(dir)))
	t.Cleanup(s.Close)
	return s.URL
}

func TestRun(t *testing.T) {
	site, dir := t.TempDir(), t.TempDir()
	zipFile := filepath.Join(site, zipName("2.0.1", "x86_64"))
	writeBuild(t, zipFile, fakeRows(), fakeFiles())
	writeLists(t, dir, fakeArguments, fakeOperations, "", fakeSecrets)
	sum, err := hashFile(zipFile)
	if err != nil {
		t.Fatal(err)
	}
	pin := table.Pin{Version: "2.0.1", SHA256: map[string]string{"x86_64": sum, "aarch64": sum}}
	write := func(p table.Pin) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "pin.txt"), []byte(p.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(pin)
	var out bytes.Buffer
	tl := tool{dir: dir, cache: t.TempDir(), base: server(t, site), out: &out}
	run := func(check bool) error { out.Reset(); return tl.run(t.Context(), "", check) }

	if err := run(true); err == nil {
		t.Error("-check passed without a table")
	}
	if err := run(false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "+ thing get-login (refused: credentials)") {
		t.Errorf("report: %s", out.String())
	}
	if err := run(true); err != nil {
		t.Errorf("-check: %v", err)
	}

	// A decision changes, and the table doesn't.
	writeLists(t, dir, fakeArguments, strings.Replace(fakeOperations, "credentials", "allow Creds.SecretAccessKey no it doesn't", 1), "",
		strings.Replace(fakeSecrets, "AuthToken secret", "AuthToken shown", 1))
	err = run(true)
	if err == nil || !strings.Contains(err.Error(), "the table doesn't match AWS CLI 2.0.1") {
		t.Errorf("-check: %v", err)
	}
	for _, want := range []string{`~ thing get-login: refused "", was "credentials"`, "~ thing put-thing: ~--parts ~--cli-input-json"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("report has no %q: %s", want, out.String())
		}
	}

	// Something unreviewed.
	writeLists(t, dir, fakeArguments, fakeOperations, "", "SecretArn shown\nSecretId identifier\n")
	if err := run(false); err == nil || !strings.Contains(out.String(), "secret-sounding name: AuthToken") {
		t.Errorf("%v: %s", err, out.String())
	}

	// Another file than the pinned one, in the cache and then on the site.
	writeLists(t, dir, fakeArguments, fakeOperations, "", fakeSecrets)
	cached := filepath.Join(tl.cache, filepath.Base(zipFile))
	if err := os.WriteFile(cached, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(true); err != nil {
		t.Errorf("a bad cached file wasn't replaced: %v", err)
	}
	pin.SHA256["x86_64"] = strings.Repeat("0", 64)
	write(pin)
	if err := run(true); err == nil || !strings.Contains(err.Error(), "not the pinned") {
		t.Errorf("another hash: %v", err)
	}
	pin.Version = "2.0.2"
	write(pin)
	if err := run(true); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("a version that isn't there: %v", err)
	}
	if err := tl.run(t.Context(), "2.0.1", true); err == nil {
		t.Error("-pin with -check")
	}
}

func TestReport(t *testing.T) {
	cmd := func(names ...string) table.Command {
		var c table.Command
		for _, n := range names {
			c.Args = append(c.Args, table.Arg{Name: n})
		}
		return c
	}
	var out bytes.Buffer
	tool{out: &out}.report(
		&table.Table{Services: map[string]map[string]table.Command{"a": {"gone": cmd(), "same": cmd("x"), "args": cmd("x", "y"), "order": cmd("x", "y")}}},
		&table.Table{Services: map[string]map[string]table.Command{"a": {"new": cmd(), "same": cmd("x"), "args": cmd("x", "z"), "order": cmd("y", "x")}}})
	want := "4 commands changed\n~ a args: +--z ---y\n- a gone\n+ a new\n~ a order: order of arguments\n"
	if out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
	// The pull request has no other view of the changes, so none is left out.
	many := map[string]table.Command{}
	for i := range 500 {
		many[strings.Repeat("x", i+1)] = cmd()
	}
	out.Reset()
	tool{out: &out}.report(&table.Table{}, &table.Table{Services: map[string]map[string]table.Command{"a": many}})
	if n := strings.Count(out.String(), "\n+ "); n != 500 {
		t.Errorf("%d of 500 changes reported", n)
	}
}

func TestSigningKey(t *testing.T) {
	if _, err := readSigningKey(signingKey, signerFingerprint); err != nil {
		t.Errorf("the embedded key: %v", err)
	}
	if _, err := readSigningKey(signingKey, strings.Repeat("0", 40)); err == nil {
		t.Error("another fingerprint was accepted")
	}
	if _, err := readSigningKey("x", signerFingerprint); err == nil {
		t.Error("no key was accepted")
	}
}

func TestVerify(t *testing.T) {
	conf := &packet.Config{DefaultHash: crypto.SHA256}
	signer, err := openpgp.NewEntity("t", "", "t@example.com", conf)
	if err != nil {
		t.Fatal(err)
	}
	other, err := openpgp.NewEntity("o", "", "o@example.com", conf)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	file, sig := filepath.Join(dir, "f"), filepath.Join(dir, "f.sig")
	var b bytes.Buffer
	if err := openpgp.DetachSign(&b, signer, strings.NewReader("content"), conf); err != nil {
		t.Fatal(err)
	}
	for n, c := range map[string][]byte{file: []byte("content"), sig: b.Bytes()} {
		if err := os.WriteFile(n, c, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := verify(openpgp.EntityList{signer}, file, sig); err != nil {
		t.Error(err)
	}
	if err := verify(openpgp.EntityList{other}, file, sig); err == nil {
		t.Error("another key's signature was accepted")
	}
	if err := os.WriteFile(file, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verify(openpgp.EntityList{signer}, file, sig); err == nil {
		t.Error("a changed file was accepted")
	}
	if verify(nil, filepath.Join(dir, "none"), sig) == nil || verify(nil, file, filepath.Join(dir, "none")) == nil {
		t.Error("a missing file was accepted")
	}
}

// Taking a version in must stop at a build AWS hasn't signed, and leave the
// pin alone.
func TestPinRefusesUnsigned(t *testing.T) {
	site, dir := t.TempDir(), t.TempDir()
	zipFile := filepath.Join(site, zipName("2.0.1", "x86_64"))
	writeBuild(t, zipFile, fakeRows(), fakeFiles())
	tl := tool{dir: dir, cache: t.TempDir(), base: server(t, site), out: &bytes.Buffer{}}
	if err := tl.run(t.Context(), "2.0.1", false); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("no signature: %v", err)
	}
	if err := os.WriteFile(zipFile+".sig", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tl.run(t.Context(), "2.0.1", false); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("a bad signature: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "pin.txt")); err == nil {
		t.Error("the version was pinned")
	}
}

func TestSameCommands(t *testing.T) {
	dir := t.TempDir()
	a, b, c := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "c")
	writeBuild(t, a, fakeRows(), fakeFiles())
	writeBuild(t, b, fakeRows(), fakeFiles())
	writeBuild(t, c, fakeRows()[1:], fakeFiles())
	if err := sameCommands(a, b); err != nil {
		t.Error(err)
	}
	if err := sameCommands(a, c); err == nil {
		t.Error("different builds pass as the same")
	}
}
