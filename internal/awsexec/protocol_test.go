package awsexec

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

var testSession = Session{AccessKeyID: "ASIAFAKE", SecretAccessKey: "fake-secret-key", Token: "fake-session-token"}

func frame(k kind, body string) string {
	return string(k) + string(binary.BigEndian.AppendUint32(nil, uint32(len(body)))) + body
}

const goodRequest = `{"argv":["sqs","list-queues"],"region":"r","session":{"access_key_id":"a","secret_access_key":"b","token":"c"},"timeout_ms":1000}`

// TestReadRequest covers docs/11 D14 (G14): anything malformed or oversized
// is refused.
func TestReadRequest(t *testing.T) {
	r, timeout, err := readRequest(strings.NewReader(frame(kindRequest, goodRequest) + frame(kindStdin, "in")))
	if err != nil || fmt.Sprint(r.Argv) != "[sqs list-queues]" || string(r.Stdin) != "in" || r.Region != "r" || r.Session.Token != "c" || timeout.Seconds() != 1 {
		t.Fatalf("%v %v %v", r.Argv, timeout, err)
	}
	change := func(old, now string) string {
		if !strings.Contains(goodRequest, old) {
			t.Fatalf("no %s", old)
		}
		return frame(kindRequest, strings.Replace(goodRequest, old, now, 1)) + frame(kindStdin, "")
	}
	for name, in := range map[string]string{
		"empty":            "",
		"half a header":    "\x02\x00",
		"cut short":        frame(kindRequest, goodRequest)[:40],
		"no stdin":         frame(kindRequest, goodRequest),
		"wrong kind":       frame(kindStdin, "") + frame(kindRequest, goodRequest),
		"unknown kind":     frame(99, goodRequest) + frame(kindStdin, ""),
		"oversized":        string(kindRequest) + "\xff\xff\xff\xff",
		"oversized stdin":  frame(kindRequest, goodRequest) + frame(kindStdin, strings.Repeat("x", MaxStdin+1)),
		"not JSON":         frame(kindRequest, "sqs") + frame(kindStdin, ""),
		"more than one":    frame(kindRequest, goodRequest+"{}") + frame(kindStdin, ""),
		"unknown field":    change(`"region"`, `"x":1,"region"`),
		"no arguments":     change(`["sqs","list-queues"]`, `[]`),
		"no region":        change(`"r"`, `""`),
		"no key":           change(`"a"`, `""`),
		"no secret":        change(`"b"`, `""`),
		"no token":         change(`"c"`, `""`),
		"no timeout":       change(`1000`, `0`),
		"negative timeout": change(`1000`, `-1`),
		"endless timeout":  change(`1000`, `9223372036854775807`),
		"NUL in argument":  change(`"list-queues"`, `"a\u0000b"`),
		"NUL in region":    change(`"r"`, `"r\u0000AWS_PROFILE=x"`),
	} {
		if _, _, err := readRequest(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWriteFrameLimit(t *testing.T) {
	var b bytes.Buffer
	if err := writeFrame(&b, kindStdin, make([]byte, MaxStdin+1)); err == nil || b.Len() != 0 {
		t.Errorf("wrote %d bytes, %v", b.Len(), err)
	}
}

// A session doesn't end up in a log by accident (INV-08).
func TestSessionIsNotPrinted(t *testing.T) {
	r := Request{Argv: []string{"secret-argument"}, Session: testSession}
	for _, s := range []string{fmt.Sprintf("%v %+v %#v %s", testSession, testSession, testSession, testSession), fmt.Sprintf("%v %+v %s", r, r, r)} {
		if strings.Contains(s, "fake-") || strings.Contains(s, "secret-argument") {
			t.Errorf("printed: %s", s)
		}
	}
}

func FuzzReadRequest(f *testing.F) {
	f.Add([]byte(frame(kindRequest, goodRequest) + frame(kindStdin, "in")))
	f.Add([]byte(frame(kindHello, `{"protocol":1}`)))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, timeout, err := readRequest(bytes.NewReader(b))
		if err == nil && (len(r.Argv) == 0 || timeout <= 0 || r.Session.Token == "" || len(r.Stdin) > MaxStdin) {
			t.Fatalf("accepted %q", b)
		}
		var h hello
		if err := readJSON(bytes.NewReader(b), kindHello, &h); err != nil && !errors.Is(err, errFrame) && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal(err)
		}
	})
}
