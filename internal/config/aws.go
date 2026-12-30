package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
)

// AWS holds what all AWS targets share (docs/11 §5.4).
type AWS struct {
	// ExecutorSocket is the Unix socket of the container that runs the
	// AWS CLI (docs/11 D3).
	ExecutorSocket string `yaml:"executor_socket"`
	// MaxConcurrent is how many commands may run at once (docs/11 D15).
	MaxConcurrent int `yaml:"max_concurrent"`
}

// Defaults and limit of the aws block (docs/11 §5.4).
const (
	DefaultAWSExecutorSocket = "/run/nyyrikki-aws/executor.sock"
	DefaultAWSMaxConcurrent  = 4
	MaxAWSMaxConcurrent      = 32
)

// AWSTarget is one AWS account and who runs what in it (docs/11 D1).
type AWSTarget struct {
	// AccountID is the account's 12 digits, a string: it can start with 0.
	AccountID string `yaml:"account_id"`
	// Regions are the regions a request may name; the first is used when
	// it names none (docs/11 D5).
	Regions []string `yaml:"regions"`
	// HumanRoles maps a human's ID to the ARN of the role their requests
	// run as (docs/11 D2).
	HumanRoles map[string]string `yaml:"human_roles"`
	// Credentials is what Nyyrikki starts from to assume those roles.
	Credentials AWSCredentials `yaml:"credentials"`
}

// AWSCredentials is exactly one of the two (docs/11 OD6), both read on
// each use.
type AWSCredentials struct {
	WebIdentity *AWSWebIdentity `yaml:"web_identity"`
	// AccessKeyFile is an IAM user's access key, a mounted Secret.
	AccessKeyFile string `yaml:"access_key_file"`
}

// AWSWebIdentity is a role assumed with a token of the cluster's issuer.
type AWSWebIdentity struct {
	RoleARN   string `yaml:"role_arn"`
	TokenFile string `yaml:"token_file"`
}

var (
	awsAccountID = regexp.MustCompile(`^[0-9]{12}$`)
	awsRegion    = regexp.MustCompile(`^[a-z]{2,}(-[a-z]+)+-[0-9]{1,2}$`)
	// The path and name are IAM's character sets.
	awsRoleARN = regexp.MustCompile(`^arn:aws[a-z-]*:iam::([0-9]{12}):role/((?:[!-.0-~]+/)*[A-Za-z0-9_+=,.@-]{1,64})$`)
)

// AWSRoleName is a role's path and name, from its ARN; "" if arn isn't a
// role's.
func AWSRoleName(arn string) string {
	if m := awsRoleARN.FindStringSubmatch(arn); m != nil {
		return m[2]
	}
	return ""
}

// validateAWS checks the shared aws block.
func validateAWS(a *AWS) []error {
	var errs []error
	if !filepath.IsAbs(a.ExecutorSocket) {
		errs = append(errs, errors.New("executor_socket must be an absolute path"))
	}
	if a.MaxConcurrent < 1 || a.MaxConcurrent > MaxAWSMaxConcurrent {
		errs = append(errs, fmt.Errorf("max_concurrent must be between 1 and %d", MaxAWSMaxConcurrent))
	}
	return errs
}

// validateAWSTarget reports what is wrong with a target's aws block.
// humans are the target's: each must have a role in the account, and
// nobody else may (docs/11 §5.4).
func validateAWSTarget(a *AWSTarget, humans []string) []error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if !awsAccountID.MatchString(a.AccountID) {
		bad("account_id must be 12 digits, in quotes")
	}
	if len(a.Regions) == 0 {
		bad("regions is required")
	}
	for i, r := range a.Regions {
		if !awsRegion.MatchString(r) {
			bad("regions: %q is not an AWS region", r)
		}
		if slices.Contains(a.Regions[:i], r) {
			bad("regions names %q twice", r)
		}
	}
	for _, h := range humans {
		// The ID is the session's source identity, of 2 to 64 characters.
		if len(h) < 2 {
			bad("human %q: an ID on an aws target needs at least 2 characters", h)
		}
		if _, ok := a.HumanRoles[h]; !ok {
			bad("human_roles has no role for %q", h)
		}
	}
	seen := map[string]bool{}
	for h, arn := range a.HumanRoles {
		if !slices.Contains(humans, h) {
			bad("human_roles names %q, who is not in the target's humans", h)
		}
		if m := awsRoleARN.FindStringSubmatch(arn); m == nil || m[1] != a.AccountID {
			bad("human_roles[%s] must be the ARN of a role in account %s", h, a.AccountID)
		}
		if seen[arn] {
			bad("human_roles gives two humans the same role")
		}
		seen[arn] = true
	}
	c := a.Credentials
	switch {
	case (c.WebIdentity != nil) == (c.AccessKeyFile != ""):
		bad("credentials must have exactly one of web_identity and access_key_file")
	case c.WebIdentity == nil:
		if !filepath.IsAbs(c.AccessKeyFile) {
			bad("credentials.access_key_file must be an absolute path")
		}
	default:
		if AWSRoleName(c.WebIdentity.RoleARN) == "" {
			bad("credentials.web_identity.role_arn must be the ARN of a role")
		}
		if !filepath.IsAbs(c.WebIdentity.TokenFile) {
			bad("credentials.web_identity.token_file is required and must be an absolute path")
		}
	}
	return errs
}

func (c *Config) hasAWS() bool {
	return slices.ContainsFunc(c.Targets, func(t Target) bool { return t.AWS != nil })
}
