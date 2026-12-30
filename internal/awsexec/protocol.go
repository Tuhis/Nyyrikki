// Package awsexec runs the AWS CLI in a container of its own, the executor
// (docs/11 D3), and is how nyyrikkid talks to it over a Unix socket (D14).
// The executor decides nothing: it runs what nyyrikkid sends.
//
// One connection is one run. Both sides send a hello; then the client sends
// the request and stdin, and nothing more. The executor sends output as it
// comes and ends with the result. When the client closes the connection, or
// sends anything, the run is killed.
package awsexec

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Protocol is the version of the messages. Both sides must have the same.
const Protocol = 1

// Details of a run that failed (docs/11 D11, D13). Fixed texts: none has
// anything from the request.
const (
	DetailExecutor = "executor_unavailable" // missing, or not speaking the protocol
	DetailVersion  = "executor_version"     // another protocol or CLI version
	DetailSandbox  = "sandbox_unavailable"  // no Landlock; the CLI wasn't started
	DetailStart    = "executor_start_failed"
	DetailDeadline = "executor_deadline"
)

// Error is a run that has no exit code.
type Error struct{ Detail string }

func (e *Error) Error() string { return "aws executor: " + e.Detail }

// Session is a temporary credential for one run. It doesn't print itself.
type Session struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	Token           string `json:"token"`
}

const hiddenSession = "‹aws session›"

func (Session) String() string   { return hiddenSession }
func (Session) GoString() string { return hiddenSession }

// Request is one run.
type Request struct {
	// Argv is what follows "aws".
	Argv    []string
	Stdin   []byte
	Region  string
	Session Session
}

type kind byte

const (
	kindHello   kind = 1 // both ways
	kindRequest kind = 2 // to the executor
	kindStdin   kind = 3
	kindStdout  kind = 4 // from the executor
	kindStderr  kind = 5
	kindResult  kind = 6
)

// Size limits, in bytes. A request is up to 256 arguments of 8 KiB
// (internal/mcpserver), each byte of which JSON may write as six.
const (
	maxHello   = 1 << 10
	maxRequest = 16 << 20
	MaxStdin   = 1 << 20
	maxChunk   = 32 << 10
	maxResult  = 1 << 10
)

func (k kind) limit() uint32 {
	switch k {
	case kindHello:
		return maxHello
	case kindRequest:
		return maxRequest
	case kindStdin:
		return MaxStdin
	case kindStdout, kindStderr:
		return maxChunk
	case kindResult:
		return maxResult
	}
	return 0
}

type hello struct {
	Protocol int `json:"protocol"`
	// CLI is the CLI's version, from the executor only.
	CLI string `json:"cli,omitempty"`
	// Error is a Detail, from the executor only.
	Error string `json:"error,omitempty"`
}

type request struct {
	Argv    []string `json:"argv"`
	Region  string   `json:"region"`
	Session Session  `json:"session"`
	// TimeoutMS is what is left until the run must have ended.
	TimeoutMS int64 `json:"timeout_ms"`
}

type result struct {
	Code  *int   `json:"code,omitempty"`
	Error string `json:"error,omitempty"` // a Detail; then there is no code
}

func exited(code int) result { return result{Code: &code} }

var (
	errFrame   = errors.New("malformed message")
	errContent = errors.New("invalid request")
)

// writeFrame writes a message: its kind, its length and its body, in one
// write.
func writeFrame(w io.Writer, k kind, body []byte) error {
	if uint64(len(body)) > uint64(k.limit()) {
		return errFrame
	}
	b := make([]byte, 0, 5+len(body))
	b = append(b, byte(k))
	b = binary.BigEndian.AppendUint32(b, uint32(len(body))) //nolint:gosec // within the limit
	_, err := w.Write(append(b, body...))
	return err
}

func writeJSON(w io.Writer, k kind, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return errFrame
	}
	return writeFrame(w, k, b)
}

// readFrame reads one message of one of the given kinds.
func readFrame(r io.Reader, want ...kind) (kind, []byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	k, n := kind(head[0]), binary.BigEndian.Uint32(head[1:])
	ok := false
	for _, w := range want {
		ok = ok || w == k
	}
	if !ok || n > k.limit() {
		return 0, nil, errFrame
	}
	// Grows with what arrives, not with what the header promises.
	var b bytes.Buffer
	if _, err := io.CopyN(&b, r, int64(n)); err != nil {
		return 0, nil, errFrame
	}
	return k, b.Bytes(), nil
}

func readJSON(r io.Reader, k kind, v any) error {
	_, b, err := readFrame(r, k)
	if err != nil {
		return err
	}
	return decode(b, v)
}

func decode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil || dec.InputOffset() != int64(len(b)) {
		return errFrame
	}
	return nil
}

// readRequest reads a run and checks what would otherwise change the
// child's environment or argument list.
func readRequest(r io.Reader) (Request, time.Duration, error) {
	var in request
	if err := readJSON(r, kindRequest, &in); err != nil {
		return Request{}, 0, err
	}
	_, stdin, err := readFrame(r, kindStdin)
	if err != nil {
		return Request{}, 0, err
	}
	const maxTimeout = int64(24 * time.Hour / time.Millisecond)
	s := in.Session
	if len(in.Argv) == 0 || in.TimeoutMS <= 0 || in.TimeoutMS > maxTimeout ||
		in.Region == "" || s.AccessKeyID == "" || s.SecretAccessKey == "" || s.Token == "" {
		return Request{}, 0, errContent
	}
	for _, v := range append([]string{in.Region, s.AccessKeyID, s.SecretAccessKey, s.Token}, in.Argv...) {
		if strings.ContainsRune(v, 0) {
			return Request{}, 0, errContent
		}
	}
	return Request{Argv: in.Argv, Stdin: stdin, Region: in.Region, Session: s}, time.Duration(in.TimeoutMS) * time.Millisecond, nil
}

func (r Request) String() string { return fmt.Sprintf("aws run of %d arguments", len(r.Argv)) }
