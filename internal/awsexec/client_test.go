package awsexec

import (
	"context"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// Only a well-formed result with a code is an exit code.
func TestClientResult(t *testing.T) {
	for _, tc := range []struct {
		result string
		code   int
		detail string
	}{
		{`{"code":0}`, 0, ""},
		{`{"code":3}`, 3, ""},
		{`{"error":"executor_deadline"}`, 0, DetailDeadline},
		{`{"error":"something else"}`, 0, DetailExecutor},
		{`{"code":0,"error":"sandbox_unavailable"}`, 0, DetailSandbox},
		{``, 0, DetailExecutor},
		{`{}`, 0, DetailExecutor},
		{`null`, 0, DetailExecutor},
		{`{"code":null}`, 0, DetailExecutor},
		{`{"unknown":1}`, 0, DetailExecutor},
		{`{"code":0,"unknown":1}`, 0, DetailExecutor},
		{`{"code":0}{}`, 0, DetailExecutor},
		{`{"code":"0"}`, 0, DetailExecutor},
	} {
		t.Run(tc.result, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "s")
			l, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			go func() {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				var peer hello
				if readJSON(conn, kindHello, &peer) != nil || writeJSON(conn, kindHello, hello{Protocol: Protocol, CLI: "1"}) != nil {
					return
				}
				if _, _, err := readRequest(conn); err == nil {
					io.WriteString(conn, frame(kindResult, tc.result))
				}
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			code, err := Client{Socket: socket, CLI: "1"}.Run(ctx, Request{Argv: []string{"x"}, Region: "r", Session: testSession}, io.Discard, io.Discard)
			want := "<nil>"
			if tc.detail != "" {
				want = (&Error{tc.detail}).Error()
			}
			if code != tc.code || fmt.Sprint(err) != want {
				t.Errorf("%d %v, want %d %s", code, err, tc.code, want)
			}
		})
	}
}
