package awstarget

import (
	"regexp"
	"strings"
)

// shorthandKeys returns the keys, at any depth, that the CLI reads in a
// shorthand value, and whether it can read the value at all. It is the
// CLI's own parser (awscli/shorthand.py) without the values, going back
// over a comma included: what this doesn't see as a key is shown
// (docs/11 OD9).
func shorthandKeys(v string) (keys []string, ok bool) {
	p := shorthandParser{in: v}
	for {
		if !p.key() || !p.values() {
			return nil, false
		}
		if p.pos == len(p.in) {
			return p.keys, true
		}
		if !p.expect(',') {
			return nil, false
		}
	}
}

type shorthandParser struct {
	in   string
	pos  int
	keys []string
}

// The CLI's expressions. Python's \s has a few characters more than Go's,
// and its classes end at U+FFFF.
var (
	shorthandSingle = regexp.MustCompile(`^'(?:\\'|[^'])*'`)
	shorthandDouble = regexp.MustCompile(`^"(?:\\"|[^"])*"`)
	shorthandFirst  = regexp.MustCompile(`^(?:\\,|[!#-&(-+\--<>-Z\\-z\x{7c}-\x{ffff}])(?:\\,|[\s\x0b\x1c-\x1f!#-&(-+\--\\^-|~-\x{ffff}])*`)
	shorthandSecond = regexp.MustCompile(`^(?:\\,|[!#-&(-+\--<>-Z\\-z\x{7c}-\x{ffff}])(?:\\,|[\s\x0b\x1c-\x1f!#-&(-+\--<>-\x{ffff}])*`)
)

const (
	shorthandSpace    = " \t\n\r\v\f"
	shorthandKeyChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.#/:"
)

func (p *shorthandParser) at(c byte) bool { return p.pos < len(p.in) && p.in[p.pos] == c }

func (p *shorthandParser) skip(chars string) {
	for p.pos < len(p.in) && strings.IndexByte(chars, p.in[p.pos]) >= 0 {
		p.pos++
	}
}

// expect moves past c and the whitespace around it.
func (p *shorthandParser) expect(c byte) bool {
	p.skip(shorthandSpace)
	if !p.at(c) {
		return false
	}
	p.pos++
	p.skip(shorthandSpace)
	return true
}

func (p *shorthandParser) match(re *regexp.Regexp) bool {
	n := len(re.FindString(p.in[p.pos:]))
	p.pos += n
	return n > 0
}

// key moves past a key and its "=" or "@=".
func (p *shorthandParser) key() bool {
	start := p.pos
	p.skip(shorthandKeyChars)
	p.keys = append(p.keys, p.in[start:p.pos])
	p.expect('@')
	return p.expect('=')
}

// values moves past what follows a key at the top level.
func (p *shorthandParser) values() bool {
	switch {
	case p.pos == len(p.in):
		return true
	case p.at('['):
		return p.list()
	case p.at('{'):
		return p.hash()
	}
	if !p.first() {
		return false
	}
	p.skip(shorthandSpace)
	if !p.at(',') {
		return true
	}
	p.expect(',')
	for {
		ok := p.second()
		if ok {
			p.skip(shorthandSpace)
			if p.pos == len(p.in) {
				return true
			}
			ok = p.expect(',')
		}
		if !ok {
			if p.pos == len(p.in) {
				return false
			}
			// What followed the last comma was no value but the next key.
			// That comma can be inside a quoted value.
			p.pos = strings.LastIndexByte(p.in[:p.pos+1], ',')
			return true
		}
	}
}

// nested moves past a value inside a list or hash.
func (p *shorthandParser) nested() bool {
	switch {
	case p.at('['):
		return p.list()
	case p.at('{'):
		return p.hash()
	}
	return p.first()
}

func (p *shorthandParser) list() bool {
	p.expect('[')
	for !p.at(']') {
		if !p.nested() || !p.next(']') {
			return false
		}
	}
	p.pos++
	return true
}

func (p *shorthandParser) hash() bool {
	p.expect('{')
	for !p.at('}') {
		if !p.key() || !p.nested() || !p.next('}') {
			return false
		}
	}
	p.pos++
	return true
}

// next moves to the closing character, or past the comma before the next
// element.
func (p *shorthandParser) next(end byte) bool {
	p.skip(shorthandSpace)
	return p.at(end) || p.expect(',')
}

// first is a value that may be empty.
func (p *shorthandParser) first() bool {
	switch {
	case p.at('\''):
		return p.match(shorthandSingle)
	case p.at('"'):
		return p.match(shorthandDouble)
	}
	p.match(shorthandFirst)
	return true
}

func (p *shorthandParser) second() bool {
	switch {
	case p.at('\''):
		return p.match(shorthandSingle)
	case p.at('"'):
		return p.match(shorthandDouble)
	}
	return p.match(shorthandSecond)
}
