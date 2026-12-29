// Package approval is the interface between the decision point and the
// channel that asks a human (docs/05 §5.1). The decision point owns all
// approval and elevation state; the channel only shows prompts and reports
// taps back through Resolver.
package approval

import (
	"context"
	"time"
)

// Identity is who a request runs as on the target.
type Identity struct {
	User   string
	Groups []string
}

// Agent is what the approver is shown about an agent (docs/01 §5.4).
// ClientName is the client's own claim and must be shown as such.
type Agent struct {
	ClientName string
	KeyShort   string
	SignedInAt time.Time
}

// SSHHost is what the approver is shown about an SSH target (docs/07
// D12): the account a run uses there, the host's address, what its
// config states about root, and what the host check read about cuts
// (docs/08 D10). CheckFailed, set only in an elevation prompt, is the
// detail of a failed host check; SessionKill is then false.
type SSHHost struct {
	Target      string
	Account     string
	Address     string
	Sudo        bool
	SessionKill bool
	CheckFailed string
}

// SOPSRequest is what the approver is shown of a request on a SOPS
// target besides its command (docs/10 D8). Asks is one line of
// Nyyrikki's own wording saying what is asked, with any path it names
// already quoted. FileName is the agent's claim. Says are the file's
// own cleartext values, one per line, already quoted; when there are
// none to show, SaysNote says why. ShowSays is false for an encrypt,
// whose file is plaintext and is never shown. KMSKeys are the keys the
// run may call. None of it is HTML-escaped.
type SOPSRequest struct {
	Asks     string
	FileName string
	ShowSays bool
	Says     []string
	SaysNote string
	KMSKeys  []string
}

// SOPSTarget is what an elevation prompt says of a SOPS target (docs/10
// D8): the keys a window on it opens.
type SOPSTarget struct {
	Target string
	Keys   []string
}

// AWSRequest is what the approver is shown of a request on an AWS target
// besides its command (docs/11 D8). Command is the service and operation,
// or waiter, as the parser read them. Account, Role and Human come from
// config. None of it is HTML-escaped.
type AWSRequest struct {
	Command string
	Region  string
	Account string
	Role    string // path and name
	Human   string
}

// AWSTarget is what an elevation prompt says of an AWS target (docs/11
// §5.3): a window on it is one on every allowed command, as this role.
type AWSTarget struct {
	Target  string
	Account string
	Role    string // path and name
}

// RunPrompt asks for a one-off approval of one request (docs/05 D5).
// Argv and Stdin are the display forms from docs/04 §5.2 and docs/07 D2,
// already redacted where the type redacts (docs/04 D14) but not
// HTML-escaped. Stdin is empty when there is none. For an SSH target
// (Type codes.TypeSSH), Argv is the command string, possibly multi-line,
// Stdin is only its size and hash, and SSH is set.
type RunPrompt struct {
	ID         string
	ApproverID int64
	Target     string
	Type       string
	SSH        *SSHHost
	// SOPS is set for a SOPS target (Type codes.TypeSOPS, docs/10 D8);
	// Argv is then the sops command line and Stdin the file's size and
	// hash.
	SOPS *SOPSRequest
	// AWS is set for an AWS target (Type codes.TypeAWS, docs/11 D8).
	AWS         *AWSRequest
	RunAs       Identity
	Agent       Agent
	Argv        string
	Stdin       string
	Interactive bool
	Reason      string
	ExpiresAt   time.Time
}

// TargetGroup is a group the agent named in elevate, with the members it
// was expanded into (docs/08 D11).
type TargetGroup struct {
	Name    string
	Targets []string
}

// ElevationPrompt asks for an elevation (docs/05 D7).
// RunAs is the Kubernetes identity, for the targets that SSH, SOPS and
// AWS don't list;
// SSH lists the SSH targets among Targets (docs/07 D12). Targets is
// every target the elevation covers, groups already expanded; Groups
// says which of them came from which group the agent named.
type ElevationPrompt struct {
	ID         string
	ApproverID int64
	Targets    []string
	Groups     []TargetGroup
	Duration   time.Duration
	RunAs      Identity
	SSH        []SSHHost
	// SOPS lists the SOPS targets among Targets (docs/10 D8).
	SOPS []SOPSTarget
	// AWS lists the AWS targets among Targets (docs/11 §5.3).
	AWS       []AWSTarget
	Agent     Agent
	Reason    string
	ExpiresAt time.Time
}

// EnrollPrompt asks one human of an SSH target to approve enrolling a
// host (docs/08 D7, §5.2). An enrollment sends one to every human of the
// target, each with its own ID; the first valid tap settles them all.
// Target, Address and Sudo come from config. HostKey is the
// fingerprint, with its type, of the key the host sent, computed by
// Nyyrikki; SessionKill is what the host reported. ClientAddr is the
// address the request came from. None of it is HTML-escaped yet.
type EnrollPrompt struct {
	ID          string
	ApproverID  int64
	Target      string
	Address     string
	HostKey     string
	Sudo        bool
	SessionKill bool
	ClientAddr  string
	TokenIssued time.Time
	ExpiresAt   time.Time
}

// OutcomeKind is what a prompt is edited to show (docs/05 D6, D7).
type OutcomeKind int

const (
	Approved OutcomeKind = iota + 1
	Denied
	Expired   // nobody answered: denied
	Withdrawn // the waiting call went away
	Failed    // Nyyrikki could not complete it
	ElevationLive
	ElevationEnded
	ElevationExpired
	// SessionApproved is Approved for an interactive run: no buttons,
	// but the message stays editable for SessionLive (docs/07 D17).
	SessionApproved
	// SessionLive shows "Session live since At" with End now.
	SessionLive
	// SessionEnded shows "Session ended at At", without buttons.
	SessionEnded
	// SessionUnused closes an approved session that never attached.
	SessionUnused
)

// Outcome is the final or current state of a prompt. Until is set for
// ElevationLive. By, if set, is the human whose tap settled it, shown on
// every copy of an enrollment prompt (docs/08 §5.2).
type Outcome struct {
	Kind  OutcomeKind
	At    time.Time
	Until time.Time
	By    string
}

// Action is what a tap asks for.
type Action int

const (
	ActionApprove Action = iota + 1
	ActionDeny
	ActionEnd // "End now" on a live elevation or interactive run
)

// Asker sends prompts to the approver.
type Asker interface {
	// AskRun sends a one-off prompt. It returns once the prompt was
	// sent; an error means it was not, and the request must be denied.
	// A prompt that can't be shown in full returns an error with
	// codes.InvalidRequest (docs/05 D9).
	AskRun(ctx context.Context, p RunPrompt) error
	// AskElevation sends an elevation prompt, with the same contract.
	AskElevation(ctx context.Context, p ElevationPrompt) error
	// AskEnroll sends a host enrollment prompt, with the same contract.
	AskEnroll(ctx context.Context, p EnrollPrompt) error
	// Settle edits the prompt with the given ID to show the outcome.
	Settle(ctx context.Context, id string, o Outcome) error
	// Healthy reports whether prompts can be sent and answers received.
	Healthy() bool
}

// Resolver is implemented by the decision point. The channel calls it for
// a tap that passed its own checks (docs/05 D4); Resolve does the
// compare-and-set and checks approverID against the prompt's approver. It
// returns false when the tap changed nothing (already settled, expired,
// wrong approver).
type Resolver interface {
	Resolve(ctx context.Context, id string, action Action, approverID int64) (bool, error)
}
