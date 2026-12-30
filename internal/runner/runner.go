// Package runner hands a Grant and its request to the runner of the
// request's target type (docs/07 §5.2). It decides nothing: the request
// is the one the decision point bound the Grant to, and each runner
// checks the Grant's digest again before it reaches its target.
package runner

import (
	"context"
	"time"

	"github.com/Tuhis/Nyyrikki/internal/awstarget"
	"github.com/Tuhis/Nyyrikki/internal/codes"
	"github.com/Tuhis/Nyyrikki/internal/decision"
	"github.com/Tuhis/Nyyrikki/internal/kubectl"
	"github.com/Tuhis/Nyyrikki/internal/kubectl/request"
	"github.com/Tuhis/Nyyrikki/internal/sopstarget"
	"github.com/Tuhis/Nyyrikki/internal/sshtarget"
	"github.com/Tuhis/Nyyrikki/internal/target"
)

// Runners holds one runner per target type. SSH is nil when no target is
// an SSH target, and so are SOPS and AWS without targets of theirs.
type Runners struct {
	Kubernetes *kubectl.Runner
	SSH        *sshtarget.Runner
	SOPS       *sopstarget.Runner
	AWS        *awstarget.Runner
}

// Run runs a non-interactive request. ctx is the call's: a run that still
// waits for its turn ends with it (docs/11 D15), one that has started
// doesn't. g is released on every path.
func (r Runners) Run(ctx context.Context, g *decision.Grant, req target.Request, timeout time.Duration) (*target.Result, error) {
	switch c := req.(type) {
	case *request.Canonical:
		if r.Kubernetes != nil {
			return r.Kubernetes.Run(g, c, timeout)
		}
	case *sshtarget.Request:
		if r.SSH != nil {
			return r.SSH.Run(g, c, timeout)
		}
	case *sopstarget.Request:
		if r.SOPS != nil {
			return r.SOPS.Run(g, c, timeout)
		}
	case *awstarget.Request:
		if r.AWS != nil {
			return r.AWS.Run(ctx, g, c, timeout)
		}
	}
	return nil, noRunner(g)
}

// RunInteractive runs an interactive request. g is released on every
// path.
func (r Runners) RunInteractive(g *decision.Grant, req target.Request, term target.Terminal) (int, error) {
	switch c := req.(type) {
	case *request.Canonical:
		if r.Kubernetes != nil {
			return r.Kubernetes.RunInteractive(g, c, term)
		}
	case *sshtarget.Request:
		if r.SSH != nil {
			return r.SSH.RunInteractive(g, c, term)
		}
	}
	return -1, noRunner(g)
}

func noRunner(g *decision.Grant) error {
	if g != nil {
		g.Release()
	}
	return codes.New(codes.Internal, "no runner for this request's target type")
}
