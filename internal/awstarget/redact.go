package awstarget

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/Tuhis/Nyyrikki/internal/awstarget/table"
	"github.com/Tuhis/Nyyrikki/internal/textsafe"
)

// redactedArgv is the argv with every secret value replaced (docs/11 D8).
func (r *Request) redactedArgv() []string {
	out := make([]string, len(r.elements))
	for i, e := range r.elements {
		v := e.text
		if e.arg != nil {
			v = redactValue(e.arg, v)
		}
		out[i] = e.flag + v
	}
	return out
}

// redactValue is one value of arg as it may be shown.
func redactValue(arg *table.Arg, v string) string {
	switch {
	case v == stdinText || v == stdinBinary || arg.Path != "":
		return v // says only where the value comes from
	case arg.Secret:
		return textsafe.Redacted([]byte(v))
	case arg.Name != flagJSON && !structured(arg):
		return v
	case looksJSON(v):
		return redactJSON(v, arg.SecretKey)
	case shorthandSecret(arg, v):
		return textsafe.Redacted([]byte(v))
	}
	return v
}

// DisplayStdin is what the approver sees of stdin (docs/11 D8): "" when
// nothing reads it, a note when it is read but empty, its size and hash
// when the argument that reads it is secret or it isn't text, and otherwise
// the text, with the secret fields of JSON replaced.
func (r *Request) DisplayStdin() string {
	if len(r.stdin) == 0 {
		if r.stdinArg != nil {
			return "‹empty›"
		}
		return ""
	}
	arg := r.stdinArg
	if arg == nil || arg.Secret {
		return textsafe.Redacted(r.stdin)
	}
	if !textsafe.IsPlainText(r.stdin) {
		return textsafe.Binary(r.stdin)
	}
	if arg.Name == flagJSON || structured(arg) {
		return redactJSON(string(r.stdin), arg.SecretKey)
	}
	return string(r.stdin)
}

// shorthandKey finds what the CLI's shorthand syntax can read as a key,
// at any depth: its _key and _keyval, which allow whitespace around "@"
// and "=".
var shorthandKey = regexp.MustCompile(`([A-Za-z0-9\-_.#/:]+)[ \t\n\r\v\f]*@?[ \t\n\r\v\f]*=`)

// In a value that holds what will run, only what the CLI reads as a key
// counts, not "password=" inside a script (docs/11 OD9). Its quoted values
// start after one of "=[,", as in the CLI's _SINGLE_QUOTED and
// _DOUBLE_QUOTED, and its keys at the start or after one of ",{". After
// something else behind a quoted value, the CLI goes back to a comma that
// can be inside it, so such a value is hidden.
var (
	shorthandQuoted = regexp.MustCompile(`([=\[,][ \t\n\r\v\f]*)(?:'(?:\\'|[^'])*'|"(?:\\"|[^"])*")`)
	shorthandOwnKey = regexp.MustCompile(`(?:^|[,{])[ \t\n\r\v\f]*([A-Za-z0-9\-_.#/:]+)[ \t\n\r\v\f]*@?[ \t\n\r\v\f]*=`)
	shorthandReread = regexp.MustCompile(`["'][ \t\n\r\v\f]*[^ \t\n\r\v\f,\]}]`)
)

// shorthandSecret reports whether a shorthand value may hold a secret. It
// also finds keys inside quoted values, which only hides more.
func shorthandSecret(arg *table.Arg, v string) bool {
	keys := shorthandKey
	if arg.Code {
		keys, v = shorthandOwnKey, shorthandQuoted.ReplaceAllString(v, `$1"`)
		if shorthandReread.MatchString(v) {
			return true
		}
	}
	for _, m := range keys.FindAllStringSubmatch(v, -1) {
		if arg.SecretKey(m[1]) {
			return true
		}
	}
	// The CLI's own code takes anything before the first "=" as the key.
	if key, _, ok := strings.Cut(v, "="); ok && arg.Fields && arg.SecretKey(key) {
		return true
	}
	if len(arg.SecretKeys) == 0 {
		return false
	}
	// Without a key the value belongs to a member the CLI picks, which
	// may be the secret one. It does that for structures that only have a
	// Value; base64 for one can look like a key.
	return !strings.Contains(v, "=") || strings.Contains(v, "==") || slices.Contains(arg.SecretKeys, "Value")
}

// looksJSON reports whether the CLI takes v for JSON rather than
// shorthand: its first character after what Python calls whitespace.
func looksJSON(v string) bool {
	v = strings.TrimLeftFunc(v, func(c rune) bool { return unicode.IsSpace(c) || c >= 0x1c && c <= 0x1f })
	return strings.HasPrefix(v, "{") || strings.HasPrefix(v, "[")
}

// isJSON reports whether v is one JSON value that starts with one of the
// characters in first.
func isJSON(v, first string) bool {
	t := strings.TrimLeft(v, jsonSpace)
	return t != "" && strings.Contains(first, t[:1]) && json.Valid([]byte(v))
}

const jsonSpace = " \t\r\n"

// redactJSON replaces the values in src, at any depth, whose key secret
// reports, and leaves every other byte as sent: formatting, order and
// repeated keys included. What isn't valid JSON is replaced whole.
func redactJSON(src string, secret func(key string) bool) string {
	if !json.Valid([]byte(src)) {
		return textsafe.Redacted([]byte(src))
	}
	w := jsonWalk{src: src, secret: secret}
	w.value(false)
	w.out.WriteString(src[w.copied:])
	return w.out.String()
}

// jsonWalk walks JSON that is known to be valid.
type jsonWalk struct {
	src    string
	pos    int
	copied int // src up to here is in out
	out    strings.Builder
	secret func(string) bool
}

func (w *jsonWalk) space() {
	for w.pos < len(w.src) && strings.IndexByte(jsonSpace, w.src[w.pos]) >= 0 {
		w.pos++
	}
}

// str moves past the string at pos and returns it with its quotes.
func (w *jsonWalk) str() string {
	start := w.pos
	for w.pos++; w.src[w.pos] != '"'; w.pos++ {
		if w.src[w.pos] == '\\' {
			w.pos++
		}
	}
	w.pos++
	return w.src[start:w.pos]
}

// value moves past the value at pos. hidden is set inside a value that is
// being replaced, where nothing is replaced on its own.
func (w *jsonWalk) value(hidden bool) {
	w.space()
	switch w.src[w.pos] {
	case '"':
		w.str()
	case '{', '[':
		object := w.src[w.pos] == '{'
		w.pos++
		for {
			w.space()
			switch w.src[w.pos] {
			case '}', ']':
				w.pos++
				return
			case ',':
				w.pos++
				continue
			}
			if !object {
				w.value(hidden)
				continue
			}
			key := unquote(w.str())
			w.space()
			w.pos++ // the colon
			w.space()
			if hidden || !w.secret(key) {
				w.value(hidden)
				continue
			}
			start := w.pos
			w.value(true)
			w.out.WriteString(w.src[w.copied:start])
			v := w.src[start:w.pos]
			if v[0] == '"' {
				v = unquote(v)
			}
			w.out.WriteString(`"` + textsafe.Redacted([]byte(v)) + `"`)
			w.copied = w.pos
		}
	default: // a number, true, false or null
		for w.pos < len(w.src) && strings.IndexByte(jsonSpace+",]}", w.src[w.pos]) < 0 {
			w.pos++
		}
	}
}

// unquote is the text of a valid JSON string.
func unquote(s string) string {
	var out string
	if json.Unmarshal([]byte(s), &out) != nil {
		return s // can't happen: the document was valid
	}
	return out
}
