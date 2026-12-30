package awstarget

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/Tuhis/Nyyrikki/internal/awsexec"
)

const (
	// stsTimeout bounds all calls that get one run its session.
	stsTimeout = 20 * time.Second
	// minSession is the shortest session STS makes (docs/11 M16), and
	// maxSession the longest it makes from another role's session.
	minSession = 15 * time.Minute
	maxSession = time.Hour
	// sessionSlack is how much longer than its run a session lasts.
	sessionSlack = time.Minute
	// maxCredentialFile is the largest access key or token file read.
	maxCredentialFile = 64 << 10
)

// Credentials is what a target starts from, exactly one of the two
// (docs/11 OD6). Both files are read on each use.
type Credentials struct {
	// RoleARN is the base role, assumed with the token in TokenFile.
	RoleARN, TokenFile string
	// AccessKeyFile is an IAM user's access key, as "aws iam
	// create-access-key" prints it.
	AccessKeyFile string
}

// stsError is a failure to get a session. detail is one of the runner's;
// err is for Nyyrikki's own log and holds no credential.
type stsError struct {
	detail string
	err    error
}

func (e *stsError) Error() string { return e.detail + ": " + e.err.Error() }

var (
	accessKeyID     = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	secretAccessKey = regexp.MustCompile(`^[A-Za-z0-9/+=]{16,128}$`)
	webToken        = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	roleARN         = regexp.MustCompile(`^arn:(aws[a-z-]*):iam::([0-9]{12}):role/(?:[^ ]*/)?([^/ ]+)$`)
)

// readFile reads a small file. Its error has the reason, not the content.
func readFile(name string) ([]byte, error) {
	f, err := os.Open(name) //nolint:gosec // the operator's config names it
	if err != nil {
		return nil, errors.New("the file can't be opened")
	}
	defer f.Close() //nolint:errcheck // only read
	b, err := io.ReadAll(io.LimitReader(f, maxCredentialFile+1))
	switch {
	case err != nil:
		return nil, errors.New("the file can't be read")
	case len(b) > maxCredentialFile:
		return nil, errors.New("the file is too large")
	}
	return b, nil
}

// accessKey reads AccessKeyFile. Its errors hold nothing from the file.
func (c Credentials) accessKey() (aws.Credentials, error) {
	b, err := readFile(c.AccessKeyFile)
	if err != nil {
		return aws.Credentials{}, fmt.Errorf("the access key: %w", err)
	}
	var f struct {
		AccessKey struct {
			AccessKeyID     string `json:"AccessKeyId"`
			SecretAccessKey string
		}
	}
	k := &f.AccessKey
	if json.Unmarshal(b, &f) != nil || !accessKeyID.MatchString(k.AccessKeyID) || !secretAccessKey.MatchString(k.SecretAccessKey) {
		return aws.Credentials{}, errors.New("the access key file isn't what aws iam create-access-key prints")
	}
	return aws.Credentials{AccessKeyID: k.AccessKeyID, SecretAccessKey: k.SecretAccessKey}, nil
}

// token reads TokenFile. Its errors hold nothing from the file.
func (c Credentials) token() (string, error) {
	b, err := readFile(c.TokenFile)
	if err != nil {
		return "", fmt.Errorf("the web identity token: %w", err)
	}
	t := string(bytes.TrimSpace(b))
	if !webToken.MatchString(t) {
		return "", errors.New("the web identity token file doesn't hold a JWT")
	}
	return t, nil
}

func (c Credentials) check() error {
	var err error
	if c.AccessKeyFile != "" {
		_, err = c.accessKey()
	} else {
		_, err = c.token()
	}
	return err
}

// newHTTPClient is the client of STS calls. Like the CLI (docs/11 D4), it
// takes no proxy from the environment. It follows no redirect: a request
// carries a token or a signature.
func newHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 10 * time.Second,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        4,
			IdleConnTimeout:     30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// stsClient calls STS in region with creds, or unsigned without. Nothing
// is taken from the environment or a file: the config is built here.
func stsClient(hc *http.Client, region string, creds *aws.Credentials) *sts.Client {
	cfg := aws.Config{Region: region, HTTPClient: hc, Credentials: aws.AnonymousCredentials{}}
	if creds != nil {
		cfg.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return *creds, nil })
	}
	return sts.NewFromConfig(cfg)
}

// sessionFor gets a session of role for one run (docs/11 D2): the
// starting credential, then AssumeRole with the human as the source
// identity. limit is how long the run may last.
func sessionFor(ctx context.Context, hc *http.Client, t Target, role, human, runID string, limit time.Duration) (awsexec.Session, error) {
	none := awsexec.Session{}
	ctx, cancel := context.WithTimeout(ctx, stsTimeout)
	defer cancel()
	name := sessionName(runID)
	region := t.Regions[0] // not the request's: nothing in it influences this

	var base aws.Credentials
	var secrets []string // what must not be in an error's text
	if c := t.Credentials; c.AccessKeyFile != "" {
		k, err := c.accessKey()
		if err != nil {
			return none, &stsError{DetailCredentialFile, err}
		}
		base, secrets = k, []string{k.SecretAccessKey}
	} else {
		token, err := c.token()
		if err != nil {
			return none, &stsError{DetailCredentialFile, err}
		}
		secrets = []string{token}
		out, err := stsClient(hc, region, nil).AssumeRoleWithWebIdentity(ctx, &sts.AssumeRoleWithWebIdentityInput{
			RoleArn: aws.String(c.RoleARN), RoleSessionName: aws.String(name), WebIdentityToken: aws.String(token),
			DurationSeconds: aws.Int32(int32(minSession / time.Second)),
		})
		if err != nil {
			return none, callError("the base role", err, secrets)
		}
		s, err := answer(c.RoleARN, name, out.AssumedRoleUser, out.Credentials)
		if err != nil {
			return none, &stsError{DetailSTSMismatch, fmt.Errorf("the base role: %w", err)}
		}
		base = aws.Credentials{AccessKeyID: s.AccessKeyID, SecretAccessKey: s.SecretAccessKey, SessionToken: s.Token}
		secrets = append(secrets, s.SecretAccessKey, s.Token)
	}

	out, err := stsClient(hc, region, &base).AssumeRole(ctx, &sts.AssumeRoleInput{
		RoleArn: aws.String(role), RoleSessionName: aws.String(name), SourceIdentity: aws.String(human),
		DurationSeconds: aws.Int32(sessionSeconds(limit)),
	})
	if err != nil {
		return none, callError("the human's role", err, secrets)
	}
	s, err := answer(role, name, out.AssumedRoleUser, out.Credentials)
	if err == nil && aws.ToString(out.SourceIdentity) != human {
		err = errors.New("the answer has another source identity")
	}
	if err != nil {
		return none, &stsError{DetailSTSMismatch, fmt.Errorf("the human's role: %w", err)}
	}
	return s, nil
}

func sessionName(runID string) string { return "nyyrikki-" + runID }

// sessionSeconds is the shortest session that covers a run of limit
// (docs/11 OD3).
func sessionSeconds(limit time.Duration) int32 {
	d := min(max(limit+sessionSlack, minSession), maxSession)
	return int32((d + time.Second - 1) / time.Second) //nolint:gosec // at most an hour
}

// answer checks that STS answered with a session of the role that was
// asked for, and returns it.
func answer(role, name string, user *types.AssumedRoleUser, c *types.Credentials) (awsexec.Session, error) {
	m := roleARN.FindStringSubmatch(role)
	if m == nil {
		return awsexec.Session{}, errors.New("the configured role isn't a role's ARN")
	}
	// The session's ARN has the role's name without its path.
	want := "arn:" + m[1] + ":sts::" + m[2] + ":assumed-role/" + m[3] + "/" + name
	if user == nil || aws.ToString(user.Arn) != want {
		return awsexec.Session{}, errors.New("the answer is for another role, account or session")
	}
	if c == nil {
		return awsexec.Session{}, errors.New("the answer has no credentials")
	}
	s := awsexec.Session{AccessKeyID: aws.ToString(c.AccessKeyId), SecretAccessKey: aws.ToString(c.SecretAccessKey), Token: aws.ToString(c.SessionToken)}
	if s.AccessKeyID == "" || s.SecretAccessKey == "" || s.Token == "" {
		return awsexec.Session{}, errors.New("the answer has incomplete credentials")
	}
	return s, nil
}

// callError tells a refusal of STS's from an outage. AWS's text goes to
// the log only, without the credentials that were sent.
func callError(what string, err error, secrets []string) error {
	detail := DetailSTSUnavailable
	var re *smithyhttp.ResponseError
	var ae smithy.APIError
	if errors.As(err, &re) && errors.As(err, &ae) {
		if s := re.HTTPStatusCode(); s >= 400 && s < 500 && s != http.StatusTooManyRequests && !strings.HasPrefix(ae.ErrorCode(), "Throttl") {
			detail = DetailSTSDenied
		}
	}
	text := err.Error()
	for _, s := range secrets {
		text = strings.ReplaceAll(text, s, "‹credential›")
	}
	if len(text) > 1000 {
		text = text[:1000]
	}
	return &stsError{detail, errors.New(what + ": " + strings.ToValidUTF8(text, ""))}
}
