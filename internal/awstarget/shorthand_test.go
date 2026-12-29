package awstarget

import (
	"slices"
	"testing"
)

// TestShorthandKeys has what the parser of CLI 2.44.9 reads in each value;
// nil is a value it refuses. On 60,000 random values the two agreed too,
// except that this one doesn't refuse a repeated key.
func TestShorthandKeys(t *testing.T) {
	for in, want := range map[string][]string{
		`a=b`:                            {"a"},
		`a=b,c`:                          {"a"},
		`a=b,c=d`:                        {"a", "c"},
		`a = b , c @= d`:                 {"a", "c"},
		`a=b, c @= d`:                    {"a", "c"},
		`a=x --p=y`:                      {"a"},
		`a=x\,p=y`:                       {"a"},
		`a="x,p=y"`:                      {"a"},
		`a=["x,p=y",'p=z']`:              {"a"},
		`a={b=[c,{d=e}]},f=`:             {"a", "b", "d", "f"},
		`commands=a,"b,password="]x"`:    {"commands", "password"},
		`commands=a,"b,password="x,q="`:  {"commands", "password"},
		`commands=["a","b\"=,"], p @= x`: {"commands", "p"},
		`a`:                              nil,
		`a=[b`:                           nil,
		`a={b}`:                          nil,
		`a="b`:                           nil,
		`a="b" c=d`:                      nil,
		`a=b,`:                           nil,
		``:                               nil,
	} {
		got, ok := shorthandKeys(in)
		if ok != (want != nil) || ok && !slices.Equal(got, want) {
			t.Errorf("%s: %q, %v, want %q", in, got, ok, want)
		}
	}
}
