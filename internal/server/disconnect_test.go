package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/Tuhis/Nyyrikki/internal/api"
	"github.com/Tuhis/Nyyrikki/internal/authn/authntest"
	"github.com/Tuhis/Nyyrikki/internal/codes"
	"github.com/Tuhis/Nyyrikki/internal/server/servertest"
)

// leaver calls a tool as an MCP client of the given protocol version. The
// function it returns drops the connection, as the end of the client's
// process does. Not the SDK's client: cancelling a call of its own sends a
// notification and keeps the request open.
func leaver(t *testing.T, e *servertest.Env, version, sid, tool string, args any) context.CancelFunc {
	t.Helper()
	params := map[string]any{"name": tool, "arguments": args}
	if version >= "2026" { // every request says who sends it
		params["_meta"] = map[string]any{
			"io.modelcontextprotocol/protocolVersion":    version,
			"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "leaver", "version": "1"},
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
	if err != nil {
		t.Fatal(err)
	}
	ctx, drop := context.WithCancel(context.Background())
	t.Cleanup(drop)
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, e.URL()+"/mcp", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"Authorization": "Bearer " + e.AS.Token(t, authntest.Claims{AZP: "claude-code", SID: sid, Expiry: time.Now().Add(time.Hour)}),
		"Content-Type":  "application/json", "Accept": "application/json, text/event-stream",
		"Mcp-Protocol-Version": version, "Mcp-Method": "tools/call", "Mcp-Name": tool,
	} {
		r.Header.Set(k, v)
	}
	go func() {
		resp, err := e.Client.Do(r)
		if err != nil {
			return // dropped
		}
		defer resp.Body.Close()
		if b, err := io.ReadAll(resp.Body); err == nil {
			t.Logf("%s answered: %s", tool, b)
		}
	}()
	return drop
}

// TestDisconnectWithdraws covers docs/02 D7 from the connection on: a
// client that goes away while its call waits for an approval withdraws it,
// whatever protocol version it speaks.
func TestDisconnectWithdraws(t *testing.T) {
	for _, version := range []string{"2025-06-18", "2025-11-25", "2026-07-28"} {
		for tool, args := range map[string]any{
			api.ToolRun:     api.RunIn{Target: "prod", Args: []string{"get", "pods"}, Reason: "x"},
			api.ToolElevate: api.ElevateIn{Targets: []string{"prod"}, Reason: "x"},
		} {
			t.Run(version+" "+tool, func(t *testing.T) {
				t.Parallel()
				e := servertest.Start(t)
				drop := leaver(t, e, version, "s1", tool, args)
				e.WaitPrompt(t, 1)
				drop()
				e.Telegram.Wait(t, "the withdrawal", func() bool {
					for _, r := range e.Audit.Records() {
						if r["kind"] == codes.KindApprovalSettled {
							return r["code"] == string(codes.Withdrawn)
						}
					}
					return false
				})
			})
		}
	}
}

// TestDisconnectWhileAsking is the same for a client that goes away while
// its prompt is being sent: the prompt may be in the chat already, so it
// must not keep its buttons.
func TestDisconnectWhileAsking(t *testing.T) {
	for tool, args := range map[string]any{
		api.ToolRun:     api.RunIn{Target: "prod", Args: []string{"get", "pods"}, Reason: "x"},
		api.ToolElevate: api.ElevateIn{Targets: []string{"prod"}, Reason: "x"},
	} {
		t.Run(tool, func(t *testing.T) {
			t.Parallel()
			e := servertest.Start(t)
			release := e.Telegram.HoldSent(t)
			drop := leaver(t, e, "2025-11-25", "s1", tool, args)
			m := e.Telegram.WaitSent(t, 1)[0]
			drop()
			time.Sleep(300 * time.Millisecond) // the server notices
			release()
			e.Telegram.Wait(t, "a message without buttons", func() bool {
				cur, _ := e.Telegram.Message(m.ChatID, m.MessageID)
				return len(cur.ButtonTexts()) == 0
			})
			var settled []any
			for _, r := range e.Audit.Records() {
				if r["kind"] == codes.KindApprovalSettled {
					settled = append(settled, r["code"])
				}
			}
			if len(settled) != 1 || settled[0] != string(codes.Withdrawn) {
				t.Errorf("settled as %v", settled)
			}
		})
	}
}

// TestDisconnectBeforeAsking: a client that goes away while its prompt
// waits for its turn in the chat's queue (docs/05 D11) leaves no message.
func TestDisconnectBeforeAsking(t *testing.T) {
	e := servertest.Start(t)
	release := e.Telegram.HoldSent(t)
	args := api.RunIn{Target: "prod", Args: []string{"get", "pods"}, Reason: "x"}
	leaver(t, e, "2025-11-25", "s1", api.ToolRun, args)
	e.Telegram.WaitSent(t, 1)
	drop := leaver(t, e, "2025-11-25", "s1", api.ToolRun, args)
	count := func(kind string) (n int, code any) {
		for _, r := range e.Audit.Records() {
			if r["kind"] == kind {
				n, code = n+1, r["code"]
			}
		}
		return n, code
	}
	e.Telegram.Wait(t, "the second request", func() bool { n, _ := count(codes.KindApprovalSent); return n == 2 })
	drop()
	e.Telegram.Wait(t, "the second to settle", func() bool { n, _ := count(codes.KindApprovalSettled); return n == 1 })
	if _, code := count(codes.KindApprovalSettled); code != string(codes.Withdrawn) {
		t.Errorf("settled as %v", code)
	}
	release()
	e.WaitPrompt(t, 1)
	if n := e.Telegram.Calls("sendMessage"); n != 1 {
		t.Errorf("%d messages were sent", n)
	}
}
