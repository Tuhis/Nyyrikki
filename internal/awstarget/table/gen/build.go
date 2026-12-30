package main

import (
	"archive/zip"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite" // reads the CLI's command index
)

// build is what the generator reads from an unpacked CLI: its command index
// and its service models.
type build struct {
	commands []command
	models   map[string]*model // by botocore's directory name
}

// command is one row of the CLI's index, with its arguments.
type command struct {
	service, name string
	waiter        bool
	args          []indexArg
}

type indexArg struct {
	name, typ, nargs     string
	positional, required bool
}

type model struct {
	Operations map[string]*operation `json:"operations"`
	Shapes     map[string]*shape     `json:"shapes"`
	waiters    map[string]string     // waiter → operation
	dir        string                // its directory's name
}

type operation struct {
	Input  *ref `json:"input"`
	Output *ref `json:"output"`
}

type ref struct {
	Shape            string `json:"shape"`
	Sensitive        bool   `json:"sensitive"`
	Streaming        bool   `json:"streaming"`
	IdempotencyToken bool   `json:"idempotencyToken"`
	// JSONValue: a string that holds JSON.
	JSONValue bool `json:"jsonvalue"`
}

type shape struct {
	Type        string          `json:"type"`
	Sensitive   bool            `json:"sensitive"`
	Streaming   bool            `json:"streaming"`
	EventStream bool            `json:"eventstream"`
	Payload     string          `json:"payload"`
	Enum        []string        `json:"enum"`
	Members     map[string]*ref `json:"members"`
	Member      *ref            `json:"member"`
	Key         *ref            `json:"key"`
	Value       *ref            `json:"value"`
}

const (
	indexPath  = "aws/dist/awscli/data/ac.index"
	modelsPath = "aws/dist/awscli/botocore/data/"
	// maxFile bounds one file read from the zip; the largest model is
	// about 10 MB, the index 23 MB.
	maxFile = 256 << 20
)

// readBuild reads the official zip at name.
func readBuild(name string) (*build, error) {
	z, err := zip.OpenReader(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = z.Close() }()
	b := &build{models: map[string]*model{}}
	waiters := map[string][]byte{}
	for _, f := range z.File {
		if f.Name == indexPath {
			if b.commands, err = readIndexFile(f); err != nil {
				return nil, fmt.Errorf("%s: %w", f.Name, err)
			}
			continue
		}
		rest, ok := strings.CutPrefix(f.Name, modelsPath)
		if !ok {
			continue
		}
		parts := strings.Split(rest, "/")
		if len(parts) != 3 {
			continue
		}
		switch svc := parts[0]; parts[2] {
		case "service-2.json":
			raw, err := readZipped(f)
			if err != nil {
				return nil, err
			}
			if b.models[svc] != nil {
				// The CLI would pick the newest; the index doesn't say
				// which it was made from.
				return nil, fmt.Errorf("%s: a second API version of %s", f.Name, svc)
			}
			m := &model{dir: svc, waiters: map[string]string{}}
			if err := json.Unmarshal(raw, m); err != nil {
				return nil, fmt.Errorf("%s: %w", f.Name, err)
			}
			b.models[svc] = m
		case "waiters-2.json":
			if waiters[svc], err = readZipped(f); err != nil {
				return nil, err
			}
		case "service-2.json.gz", "waiters-2.json.gz":
			return nil, fmt.Errorf("%s: compressed models aren't supported", f.Name)
		}
	}
	for svc, raw := range waiters {
		var w struct {
			Waiters map[string]struct {
				Operation string `json:"operation"`
			} `json:"waiters"`
		}
		if err := json.Unmarshal(raw, &w); err != nil {
			return nil, fmt.Errorf("waiters of %s: %w", svc, err)
		}
		if b.models[svc] == nil {
			return nil, fmt.Errorf("waiters of %s, which has no model", svc)
		}
		for n, x := range w.Waiters {
			b.models[svc].waiters[n] = x.Operation
		}
	}
	if len(b.commands) == 0 || len(b.models) == 0 {
		return nil, errors.New("no command index or no service models: not an AWS CLI build?")
	}
	return b, nil
}

func readZipped(f *zip.File) ([]byte, error) {
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(io.LimitReader(r, maxFile+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.Name, err)
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("%s: over %d bytes", f.Name, maxFile)
	}
	return b, nil
}

func readIndexFile(f *zip.File) ([]command, error) {
	raw, err := readZipped(f)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "awsindex")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	name := filepath.Join(dir, path.Base(f.Name))
	if err := os.WriteFile(name, raw, 0o600); err != nil {
		return nil, err
	}
	return readIndex(name)
}

// readIndex reads the CLI's own completion index: every command and every
// argument, as its parser has them, the CLI's customizations included.
func readIndex(name string) ([]command, error) {
	db, err := sql.Open("sqlite", "file:"+name+"?mode=ro&immutable=1")
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()

	type key struct{ parent, name string }
	at := map[key]int{}
	var out []command
	rows, err := db.Query(`SELECT parent, command FROM command_table WHERE parent LIKE 'aws.%' ORDER BY parent, command`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var parent, cmd string
		if err := rows.Scan(&parent, &cmd); err != nil {
			return nil, err
		}
		c := command{service: strings.TrimPrefix(parent, "aws."), name: cmd}
		if svc, ok := strings.CutSuffix(c.service, ".wait"); ok {
			c.service, c.waiter = svc, true
		}
		if strings.Contains(c.service, ".") {
			continue // below a command of the CLI's own
		}
		at[key{parent, cmd}] = len(out)
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	args, err := db.Query(`SELECT parent, command, argname, type_name, nargs, positional_arg, required
		FROM param_table WHERE parent LIKE 'aws.%' ORDER BY param_id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = args.Close() }()
	for args.Next() {
		var parent, cmd, pos string
		var a indexArg
		var nargs sql.NullString
		if err := args.Scan(&parent, &cmd, &a.name, &a.typ, &nargs, &pos, &a.required); err != nil {
			return nil, err
		}
		a.nargs, a.positional = nargs.String, pos == "1"
		if i, ok := at[key{parent, cmd}]; ok {
			out[i].args = append(out[i].args, a)
		}
	}
	return out, args.Err()
}
