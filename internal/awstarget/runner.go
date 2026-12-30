package awstarget

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/Tuhis/Nyyrikki/internal/audit"
	"github.com/Tuhis/Nyyrikki/internal/awsexec"
	"github.com/Tuhis/Nyyrikki/internal/awstarget/table"
	"github.com/Tuhis/Nyyrikki/internal/codes"
	"github.com/Tuhis/Nyyrikki/internal/decision"
	"github.com/Tuhis/Nyyrikki/internal/target"
)

// Detail values on the errors the runner returns, besides the executor's
// own (internal/awsexec).
const (
	DetailDigestMismatch      = "digest_mismatch"
	DetailInteractiveMismatch = "interactive_mismatch"
	DetailRoleMismatch        = "role_mismatch"
	DetailUnknownTarget       = "unknown_target"
	DetailBusy                = "executor_busy"
	DetailCredentialFile      = "credentials_unavailable"
	DetailSTSDenied           = "sts_denied"
	DetailSTSUnavailable      = "sts_unavailable"
	DetailSTSMismatch         = "sts_mismatch"
	DetailCredentialInOutput  = "credential_in_output"
	DetailGrantEnded          = "grant_ended"
	DetailGrantExpired        = "grant_expired"
	DetailTimeout             = "run_timeout"
	DetailClientGone          = "client_gone"
)

// maxWait is how long a run waits for others to end (docs/11 D15).
const maxWait = 60 * time.Second

// maxRun is the longest run, whatever run.max_timeout says: a session
// made from the base role's lasts an hour at most, and has to outlive its
// run.
const maxRun = maxSession - sessionSlack

// deadlineSkew is how much earlier than the runner the executor may find
// that a run's time is up. It counts from when it gets the request.
const deadlineSkew = time.Second

// Target is one AWS account (docs/11 §5.4).
type Target struct {
	Name string
	// Regions are those a request may name; STS is called in the first.
	Regions []string
	// HumanRoles maps a human's ID to the ARN of their role.
	HumanRoles  map[string]string
	Credentials Credentials
}

// Limits bound runs (docs/04 D7).
type Limits struct {
	DefaultTimeout time.Duration
	MaxTimeout     time.Duration
	MaxOutput      int64
}

// RunnerConfig configures a Runner.
type RunnerConfig struct {
	Targets map[string]Target
	Limits  Limits
	// Socket is the executor's (docs/11 D14).
	Socket string
	// MaxConcurrent is how many commands run at once (docs/11 D15).
	MaxConcurrent int
	Audit         audit.Appender
	Logger        *slog.Logger
	// HTTPClient replaces the client of STS calls (tests).
	HTTPClient *http.Client
	// MaxWait replaces maxWait (tests).
	MaxWait time.Duration
}

// Runner runs AWS CLI requests covered by a Grant (docs/11 §5.1).
type Runner struct {
	targets map[string]Target
	limits  Limits
	exec    awsexec.Client
	// slots holds a value per run. A full channel serves its senders in
	// the order they came.
	slots chan struct{}
	wait  time.Duration
	audit audit.Appender
	log   *slog.Logger
	http  *http.Client
}

// NewRunner validates cfg and returns a Runner.
func NewRunner(cfg RunnerConfig) (*Runner, error) {
	l := cfg.Limits
	switch {
	case cfg.Audit == nil:
		return nil, errors.New("awstarget: no audit appender")
	case l.DefaultTimeout <= 0 || l.MaxTimeout < l.DefaultTimeout || l.MaxOutput <= 0:
		return nil, errors.New("awstarget: invalid run limits")
	case cfg.Socket == "" || cfg.MaxConcurrent < 1:
		return nil, errors.New("awstarget: no executor socket or no slots")
	}
	for name, t := range cfg.Targets {
		c := t.Credentials
		if t.Name != name || len(t.Regions) == 0 || len(t.HumanRoles) == 0 ||
			(c.AccessKeyFile != "") == (c.RoleARN != "" && c.TokenFile != "") {
			return nil, fmt.Errorf("awstarget: target %q is incomplete", name)
		}
	}
	t, err := table.Load()
	if err != nil {
		return nil, err
	}
	r := &Runner{
		targets: cfg.Targets, limits: l, exec: awsexec.Client{Socket: cfg.Socket, CLI: t.Version},
		slots: make(chan struct{}, cfg.MaxConcurrent), wait: cfg.MaxWait,
		audit: cfg.Audit, log: cfg.Logger, http: cfg.HTTPClient,
	}
	if r.wait <= 0 {
		r.wait = maxWait
	}
	if r.log == nil {
		r.log = slog.Default()
	}
	if r.http == nil {
		r.http = newHTTPClient()
	}
	return r, nil
}

// CheckCredentials reads and checks every target's credential file,
// without any call to AWS, and returns what is wrong, by target. Runs
// read the files again on each use.
func (r *Runner) CheckCredentials() map[string]error {
	out := map[string]error{}
	for name, t := range r.targets {
		if err := t.Credentials.check(); err != nil {
			out[name] = err
		}
	}
	return out
}

// checkGrant is the runner's own check that the Grant covers exactly this
// request. The decision point already did it; a mismatch is a bug, and
// nothing is called.
func checkGrant(g *decision.Grant, req *Request) error {
	want := g.Digest()
	got := req.Digest(g.Target(), g.RunAs().User)
	if subtle.ConstantTimeCompare(want[:], got[:]) != 1 {
		return codes.WithDetail(codes.Internal, DetailDigestMismatch, "the request doesn't match what was approved")
	}
	if g.Interactive() {
		return codes.WithDetail(codes.Internal, DetailInteractiveMismatch, "an aws target has no interactive runs")
	}
	return nil
}

func record(kind string, g *decision.Grant, req *Request) audit.Record {
	a := req.Audit()
	return audit.Record{
		Kind: kind, Human: g.Human(), Agent: g.AgentKey(), ClientID: g.ClientID(),
		Targets: []string{g.Target()}, RunID: g.RunID(),
		ApprovalID: g.ApprovalID(), ElevationID: g.ElevationID(), CoveredBy: g.CoveredBy(),
		Request: &a, RunAs: &audit.RunAs{User: g.RunAs().User},
	}
}

// appendAudit writes rec with a context that outlives the Grant's, so a
// cut run's record is still written.
func (r *Runner) appendAudit(g *decision.Grant, rec audit.Record) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(g.Context()), 10*time.Second)
	defer cancel()
	return r.audit.Append(ctx, rec)
}

// refuse audits a run whose command didn't run; a failed write changes
// nothing, it is refused either way.
func (r *Runner) refuse(g *decision.Grant, req *Request, kind string, err error) error {
	rec := record(kind, g, req)
	rec.Decision = codes.Deny
	rec.Code = string(codes.Of(err))
	rec.Detail = codes.DetailOf(err)
	if aerr := r.appendAudit(g, rec); aerr != nil {
		r.log.Error("audit write failed for a refused run", "run_id", g.RunID(), "kind", kind, "err", aerr)
	}
	return err
}

// cover is why a run ends: its Grant's context, the elevation's expiry
// or its own time limit (docs/04 D7, D8).
type cover struct {
	g *decision.Grant
	// deadline is the run's end, and byNotAfter whether that is the
	// elevation's.
	deadline   time.Time
	byNotAfter bool
}

func coverFor(g *decision.Grant, limit time.Duration) cover {
	c := cover{g: g, deadline: time.Now().Add(limit)}
	if na := g.NotAfter(); !na.IsZero() && na.Before(c.deadline) {
		c.deadline, c.byNotAfter = na, true
	}
	return c
}

func (c cover) detail() string {
	switch {
	case errors.Is(context.Cause(c.g.Context()), decision.ErrEndedByApprover):
		return decision.DetailEndedByApprover
	case c.byNotAfter && !time.Now().Before(c.deadline):
		return DetailGrantExpired
	case c.g.Context().Err() != nil:
		return DetailGrantEnded
	case c.byNotAfter:
		return DetailGrantExpired
	default:
		return DetailTimeout
	}
}

func cutMessage(detail string) string {
	switch detail {
	case decision.DetailEndedByApprover:
		return "the approver ended it"
	case DetailGrantEnded:
		return "what covered it ended"
	case DetailGrantExpired:
		return "the elevation expired"
	default:
		return "its time limit was reached"
	}
}

func (c cover) notStarted() error {
	d := c.detail()
	return codes.WithDetail(codes.Expired, d, "the run was not started: %s", cutMessage(d))
}

func unavailable(detail, message string) error {
	return codes.WithDetail(codes.Unavailable, detail, "%s: %s", detail, message)
}

func clientGone() error {
	return codes.WithDetail(codes.Withdrawn, DetailClientGone, "the call ended before the command was started; nothing was run")
}

// slot waits for a free slot (docs/11 D15): at most r.wait, not past what
// covers the run, and not when the call has ended: like an approval, a
// free slot then goes to nobody. The caller gives it back.
func (r *Runner) slot(caller context.Context, g *decision.Grant) error {
	c := coverFor(g, r.wait)
	ctx, cancel := context.WithDeadline(g.Context(), c.deadline)
	defer cancel()
	if ctx.Err() == nil {
		select {
		case r.slots <- struct{}{}:
			ended := g.Ended()
			if !ended && caller.Err() == nil {
				return nil
			}
			<-r.slots
			if ended {
				// The slot may be that of a run the same end cut first.
				return c.notStarted()
			}
		case <-ctx.Done():
		case <-caller.Done():
		}
	}
	if ctx.Err() == nil {
		return clientGone()
	}
	if g.Context().Err() == nil && !c.byNotAfter {
		return unavailable(DetailBusy, "other AWS commands were still running after "+r.wait.String()+"; nothing was run")
	}
	return c.notStarted()
}

// Run runs req, which g must cover, and returns what the CLI wrote
// (docs/11 §5.1). A run that is cut returns what it wrote until then with
// the error (docs/04 D7). caller is the call's context: a run that waits
// for a slot or its session ends with it, one that has started doesn't,
// as on the other target types. g is released on every path.
func (r *Runner) Run(caller context.Context, g *decision.Grant, req *Request, timeout time.Duration) (*target.Result, error) {
	if g == nil || req == nil {
		return nil, codes.New(codes.Internal, "no grant or request")
	}
	defer g.Release()
	if err := checkGrant(g, req); err != nil {
		return nil, r.refuse(g, req, codes.KindDecision, err)
	}
	t, ok := r.targets[g.Target()]
	if !ok {
		return nil, r.refuse(g, req, codes.KindDependencyFailed, unavailable(DetailUnknownTarget, "the target is not configured"))
	}
	// The role is this runner's own reading of the config, and what was
	// approved must be the same.
	role := t.HumanRoles[g.Human()]
	if role == "" || role != g.RunAs().User {
		return nil, r.refuse(g, req, codes.KindDecision, codes.WithDetail(codes.Internal, DetailRoleMismatch, "the role isn't the one that was approved"))
	}
	if err := r.slot(caller, g); err != nil {
		kind := codes.KindDecision
		if codes.Of(err) == codes.Unavailable {
			kind = codes.KindDependencyFailed
		}
		return nil, r.refuse(g, req, kind, err)
	}
	defer func() { <-r.slots }()

	if timeout <= 0 {
		timeout = r.limits.DefaultTimeout
	}
	c := coverFor(g, min(timeout, r.limits.MaxTimeout, maxRun))
	ctx, cancel := context.WithDeadline(g.Context(), c.deadline)
	defer cancel()
	if ctx.Err() != nil {
		return nil, r.refuse(g, req, codes.KindDecision, c.notStarted())
	}
	session, err := sessionFor(ctx, r.http, t, role, g.Human(), g.RunID(), time.Until(c.deadline))
	if ctx.Err() != nil {
		return nil, r.refuse(g, req, codes.KindDecision, c.notStarted())
	}
	if err != nil {
		return nil, r.refuse(g, req, codes.KindDependencyFailed, r.stsFailure(g, err))
	}
	if g.Ended() {
		return nil, r.refuse(g, req, codes.KindDecision, c.notStarted())
	}
	if caller.Err() != nil {
		return nil, r.refuse(g, req, codes.KindDecision, clientGone())
	}

	// docs/03 D4: the start is recorded before the CLI starts.
	if err := r.appendAudit(g, record(codes.KindRunStarted, g, req)); err != nil {
		r.log.Error("audit write failed; run not started", "run_id", g.RunID(), "err", err)
		return nil, codes.Wrap(codes.Unavailable, err, "the audit log is unavailable")
	}
	stdout, stderr := newOutput(r.limits.MaxOutput, session), newOutput(r.limits.MaxOutput, session)
	exit, err := r.exec.Run(ctx, awsexec.Request{Argv: req.Argv(), Stdin: req.Stdin(), Region: req.Region(), Session: session}, stdout, stderr)
	return r.finish(ctx, c, req, stdout, stderr, exit, err)
}

// stsFailure is what the agent is told of a failure to get a session. The
// reason goes to Nyyrikki's log.
func (r *Runner) stsFailure(g *decision.Grant, err error) error {
	r.log.Error("no AWS session for a run", "target", g.Target(), "run_id", g.RunID(), "reason", err.Error())
	var se *stsError
	if !errors.As(err, &se) {
		return codes.WithDetail(codes.Internal, DetailSTSUnavailable, "no AWS session could be made")
	}
	message := "AWS STS could not be used; nothing was run"
	switch se.detail {
	case DetailCredentialFile:
		message = "the target's AWS credential could not be loaded; nothing was run"
	case DetailSTSDenied:
		message = "AWS refused Nyyrikki a session of the human's role; nothing was run"
	case DetailSTSMismatch:
		message = "AWS answered with another session than the one asked for; nothing was run"
	}
	return unavailable(se.detail, message)
}

// finish records how a run ended after its start was recorded, and makes
// its result. The command may have run, so a failed write is logged and
// the result still returned (docs/03 D4).
func (r *Runner) finish(ctx context.Context, c cover, req *Request, stdout, stderr *output, exit int, err error) (*target.Result, error) {
	rec := record(codes.KindRunFinished, c.g, req)
	var ret error
	var ee *awsexec.Error
	switch {
	case err == nil:
	case ctx.Err() != nil, errors.As(err, &ee) && ee.Detail == awsexec.DetailDeadline && time.Until(c.deadline) < deadlineSkew:
		d := c.detail()
		exit = -1
		rec.Kind = codes.KindRunCut
		ret = codes.WithDetail(codes.Expired, d, "the run was cut: %s; AWS finishes what it had accepted", cutMessage(d))
	case ee != nil && ee.Detail != awsexec.DetailExecutor && ee.Detail != awsexec.DetailDeadline:
		// The CLI wasn't started.
		message := map[string]string{
			awsexec.DetailVersion: "the container that runs the AWS CLI has another version than this Nyyrikki",
			awsexec.DetailSandbox: "the AWS CLI could not be confined",
		}[ee.Detail]
		if message == "" {
			message = "the AWS CLI could not be started"
		}
		return nil, r.refuse(c.g, req, codes.KindDependencyFailed, unavailable(ee.Detail, message+"; nothing was run"))
	default:
		// Also an executor that was stopped during the run: it ends its
		// runs as if their time were up.
		exit = -1
		ret = unavailable(awsexec.DetailExecutor, "the container that runs the AWS CLI can't be reached or stopped answering; the command may have run")
	}
	res := &target.Result{
		ExitCode: exit, Stdout: stdout.Bytes(), Stderr: stderr.Bytes(),
		StdoutTruncated: stdout.Truncated(), StderrTruncated: stderr.Truncated(),
	}
	if stdout.found || stderr.found {
		// docs/11 D9. More important than how the run ended.
		r.log.Error("a run's output held its own AWS session and is withheld", "run_id", c.g.RunID())
		res = nil
		ret = codes.WithDetail(codes.Internal, DetailCredentialInOutput, "the output held Nyyrikki's own credential and is withheld; the command ran")
	}
	rec.ExitCode = &exit
	rec.StdoutBytes, rec.StderrBytes = stdout.N(), stderr.N()
	if ret != nil {
		rec.Code, rec.Detail = string(codes.Of(ret)), codes.DetailOf(ret)
	}
	if aerr := r.appendAudit(c.g, rec); aerr != nil {
		r.log.Error("audit write failed for a finished run", "run_id", c.g.RunID(), "kind", rec.Kind, "err", aerr)
	}
	return res, ret
}

// output keeps a stream's first bytes, and searches all of it for the
// run's secret key and session token (docs/11 D9), also what isn't kept: a
// token the limit cut in two would otherwise be returned in part.
type output struct {
	*target.CapWriter
	secrets [][]byte
	tail    []byte // the end of what was searched, shorter than a secret
	found   bool
}

func newOutput(limit int64, s awsexec.Session) *output {
	return &output{CapWriter: target.NewCapWriter(limit), secrets: [][]byte{[]byte(s.SecretAccessKey), []byte(s.Token)}}
}

func (o *output) Write(p []byte) (int, error) {
	if !o.found {
		b := append(o.tail, p...)
		longest := 0
		for _, s := range o.secrets {
			o.found = o.found || bytes.Contains(b, s)
			longest = max(longest, len(s))
		}
		o.tail = bytes.Clone(b[max(0, len(b)-longest+1):])
	}
	return o.CapWriter.Write(p)
}
