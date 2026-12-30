package mcpserver

import (
	"testing"

	"github.com/Tuhis/Nyyrikki/internal/authn"
	"github.com/Tuhis/Nyyrikki/internal/codes"
	"github.com/Tuhis/Nyyrikki/internal/config"
)

// TestAWSTarget covers docs/11 D1: list_targets gives the type, and an
// AWS target's args are read as an AWS CLI command.
func TestAWSTarget(t *testing.T) {
	target := config.Target{Name: "aws-prod", Humans: []string{"owner"}, AWS: &config.AWSTarget{Regions: []string{"eu-north-1"}}}
	cfg := &config.Config{Targets: []config.Target{target}}
	if ti := targetInfo(cfg, &authn.Principal{}, &target); ti.Type != "aws" || ti.Name != "aws-prod" || ti.Sudo != nil {
		t.Fatalf("%+v", ti)
	}
	r, err := buildRequest(target.Type(), &target, []string{"sqs", "list-queues"}, nil, false)
	if err != nil || r.Type() != codes.TypeAWS || r.DisplayCommand() != "aws sqs list-queues" {
		t.Fatalf("%v, %v", r, err)
	}
	if _, err := buildRequest(target.Type(), &target, []string{"sqs", "list-queues", "--region", "us-east-1"}, nil, false); codes.DetailOf(err) != "region" {
		t.Fatalf("another region: %v", err)
	}
	if _, err := buildRequest(target.Type(), &target, []string{"get", "pods"}, nil, false); codes.Of(err) != codes.InvalidRequest {
		t.Fatalf("a kubectl command: %v", err)
	}
	if _, err := buildRequest(target.Type(), &target, []string{"sqs", "list-queues"}, nil, true); codes.Of(err) != codes.InvalidRequest {
		t.Fatalf("interactive: %v", err)
	}
}
