# What the module gives whom (docs/11 G16). The provider is a mock: no AWS
# account and no credentials are used.
#   terraform init -backend=false && terraform test

mock_provider "aws" {
  override_resource {
    target = aws_iam_role.base
    values = { arn = "arn:aws:iam::123456789012:role/nyyrikki-base" }
  }
  override_resource {
    target = aws_iam_role.human["owner"]
    values = { arn = "arn:aws:iam::123456789012:role/nyyrikki-owner" }
  }
  override_resource {
    target = aws_iam_role.human["other"]
    values = { arn = "arn:aws:iam::123456789012:role/nyyrikki-other" }
  }
  mock_resource "aws_iam_user" {
    defaults = { arn = "arn:aws:iam::123456789012:user/nyyrikki-base" }
  }
  mock_resource "aws_iam_policy" {
    defaults = { arn = "arn:aws:iam::123456789012:policy/nyyrikki-boundary" }
  }
  mock_resource "aws_iam_openid_connect_provider" {
    defaults = { arn = "arn:aws:iam::123456789012:oidc-provider/oidc.example.com/cluster" }
  }
}

variables {
  web_identity = {
    issuer          = "https://oidc.example.com/cluster"
    namespace       = "nyyrikki"
    service_account = "nyyrikki-nyyrikki"
  }
  humans = {
    owner = { policy_arns = ["arn:aws:iam::aws:policy/ReadOnlyAccess", "arn:aws:iam::123456789012:policy/deploy"] }
    other = {}
  }
}

run "federation" {
  assert {
    condition = jsondecode(aws_iam_role.base[0].assume_role_policy).Statement == [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/oidc.example.com/cluster" }
      Condition = { StringEquals = {
        "oidc.example.com/cluster:aud" = "sts.amazonaws.com"
        "oidc.example.com/cluster:sub" = "system:serviceaccount:nyyrikki:nyyrikki-nyyrikki"
      } }
    }]
    error_message = "The base role must trust Nyyrikki's ServiceAccount and nothing else."
  }
  assert {
    condition     = aws_iam_openid_connect_provider.cluster[0].client_id_list == toset(["sts.amazonaws.com"])
    error_message = "The OIDC provider must accept only STS's audience."
  }
  assert {
    condition = jsondecode(aws_iam_role_policy.base[0].policy).Statement == [{
      Effect   = "Allow"
      Action   = ["sts:AssumeRole", "sts:SetSourceIdentity"]
      Resource = ["arn:aws:iam::123456789012:role/nyyrikki-other", "arn:aws:iam::123456789012:role/nyyrikki-owner"]
    }]
    error_message = "The base role may only assume the humans' roles."
  }
  assert {
    condition = alltrue([for id, r in aws_iam_role.human : jsondecode(r.assume_role_policy).Statement == [{
      Effect    = "Allow"
      Action    = ["sts:AssumeRole", "sts:SetSourceIdentity"]
      Principal = { AWS = "arn:aws:iam::123456789012:role/nyyrikki-base" }
      Condition = { StringEquals = { "sts:SourceIdentity" = id } }
    }]])
    error_message = "A human's role must trust the base role, only with that human's source identity."
  }
  assert {
    condition     = alltrue([for r in aws_iam_role.human : r.permissions_boundary == aws_iam_policy.boundary.arn])
    error_message = "Every human's role must have the boundary."
  }
  assert {
    condition     = { for id, r in aws_iam_role.human : id => r.name } == { owner = "nyyrikki-owner", other = "nyyrikki-other" }
    error_message = "One role per human."
  }
  assert {
    condition = { for k, a in aws_iam_role_policy_attachment.human : k => "${a.role} ${a.policy_arn}" } == {
      "owner/0" = "nyyrikki-owner arn:aws:iam::aws:policy/ReadOnlyAccess"
      "owner/1" = "nyyrikki-owner arn:aws:iam::123456789012:policy/deploy"
    }
    error_message = "Each human's role gets that human's policies."
  }
  assert {
    condition     = length(aws_iam_user.base) == 0 && length(aws_iam_user_policy.base) == 0
    error_message = "No IAM user with federation."
  }
  assert {
    condition     = output.base_role_arn == "arn:aws:iam::123456789012:role/nyyrikki-base" && output.base_user_name == null
    error_message = "The outputs must name the base role."
  }
}

run "existing_provider" {
  variables {
    web_identity = {
      issuer                = "https://oidc.example.com/cluster"
      namespace             = "nyyrikki"
      service_account       = "nyyrikki-nyyrikki"
      existing_provider_arn = "arn:aws:iam::210987654321:oidc-provider/oidc.example.com/cluster"
    }
  }
  assert {
    condition     = length(aws_iam_openid_connect_provider.cluster) == 0
    error_message = "An account can have one provider for an issuer."
  }
  assert {
    condition     = jsondecode(aws_iam_role.base[0].assume_role_policy).Statement[0].Principal == { Federated = "arn:aws:iam::210987654321:oidc-provider/oidc.example.com/cluster" }
    error_message = "The base role must trust the provider that exists."
  }
}

run "access_key" {
  variables {
    web_identity = null
  }
  assert {
    condition = (length(aws_iam_openid_connect_provider.cluster) == 0 && length(aws_iam_role.base) == 0 &&
    length(aws_iam_role_policy.base) == 0)
    error_message = "No federation with an IAM user."
  }
  assert {
    condition = jsondecode(aws_iam_user_policy.base[0].policy).Statement == [{
      Effect   = "Allow"
      Action   = ["sts:AssumeRole", "sts:SetSourceIdentity"]
      Resource = ["arn:aws:iam::123456789012:role/nyyrikki-other", "arn:aws:iam::123456789012:role/nyyrikki-owner"]
      }, {
      Effect    = "Deny"
      Action    = "sts:AssumeRole"
      Resource  = "*"
      Condition = { Null = { "aws:TokenIssueTime" = "false" } }
    }]
    error_message = "The IAM user may only assume the humans' roles, and only with its key itself."
  }
  assert {
    condition = alltrue([for id, r in aws_iam_role.human : jsondecode(r.assume_role_policy).Statement == [{
      Effect    = "Allow"
      Action    = ["sts:AssumeRole", "sts:SetSourceIdentity"]
      Principal = { AWS = "arn:aws:iam::123456789012:user/nyyrikki-base" }
      Condition = { StringEquals = { "sts:SourceIdentity" = id } }
    }]])
    error_message = "A human's role must trust the IAM user, only with that human's source identity."
  }
  assert {
    condition     = output.base_role_arn == null && output.base_user_name == "nyyrikki-base"
    error_message = "The outputs must name the IAM user."
  }
}

run "boundary" {
  assert {
    condition = [for s in jsondecode(aws_iam_policy.boundary.policy).Statement : s.Sid] == [
    "EverythingButAccess", "ReadAccess", "NoOtherSessions"]
    error_message = "The boundary has other statements than these: review them."
  }
  assert {
    condition = (
      toset(jsondecode(aws_iam_policy.boundary.policy).Statement[0].NotAction) == toset([
        "account:*", "account-access:*", "cloudformation:*", "coda:*", "coda-access:*", "iam:*", "identity-sync:*", "identitystore:*",
      "organizations:*", "rolesanywhere:*", "signin:*", "sso:*", "sso-directory:*", "sso-oauth:*", "sts:*"]) &&
      jsondecode(aws_iam_policy.boundary.policy).Statement[0].Effect == "Allow"
    )
    error_message = "The boundary must leave out the services that give out access."
  }
  # Only reads of those services: nothing that writes, and no iam:PassRole.
  assert {
    condition = alltrue([for a in jsondecode(aws_iam_policy.boundary.policy).Statement[1].Action : can(regex(
      "^(iam:(Generate|Get|List|Simulate)|cloudformation:Detect|coda:(Get|List)|(account|cloudformation|identitystore|organizations|rolesanywhere|sso):(Describe|Get|List))\\*$|^cloudformation:ValidateTemplate$|^sts:(DecodeAuthorizationMessage|GetAccessKeyInfo|GetCallerIdentity)$", a
    ))])
    error_message = "The boundary allows more than reading of a service that gives out access."
  }
  assert {
    condition = jsondecode(aws_iam_policy.boundary.policy).Statement[2] == {
      Sid    = "NoOtherSessions"
      Effect = "Deny"
      Action = [
        "signin:AuthorizeOAuth2Access", "signin:Create*Token", "sso-oauth:CreateToken*", "sts:AssumeRole*", "sts:AssumeRoot", "sts:Get*Token", "sts:GetScopedCredentials",
        "bedrock-agentcore:GetResource*Token", "bedrock-agentcore:GetResourceApiKey", "bedrock-agentcore:GetWorkloadAccessToken*",
        "cloudwatch:AssumeAccessProfile", "cloudwatch:GetSpaceCredentials*",
        "codepipeline:GetJobDetails", "codepipeline:GetThirdPartyJobDetails", "codepipeline:PollForJobs",
        "cognito-identity:GetCredentialsForIdentity", "cognito-identity:GetOpenIdToken*",
        "credentialbroker:GetApiKey", "credentialbroker:GetOAuthToken", "credentialbroker:StartOAuthSession",
        "datazone:GetDomainExecutionRoleCredentials", "datazone:GetEnvironmentCredentials", "datazone:GetIamPortalLoginUrl",
        "deadline:Assume*", "eks-auth:AssumeRoleForPodIdentity", "finspace-api:GetProgrammaticAccessCredentials",
        "gamelift:GetComputeAccess", "gamelift:RequestUploadCredentials", "lakeformation:GetTemporary*", "s3:GetDataAccess", "ssm:GetAccessToken",
      ]
      Resource = "*"
    }
    error_message = "The boundary must deny making other sessions."
  }
}

# docs/11 OD11: only when the operator asks for it, and nothing else with it.
run "cloudformation_changes" {
  variables {
    allow_cloudformation_changes = true
  }
  assert {
    condition = toset(jsondecode(aws_iam_policy.boundary.policy).Statement[0].NotAction) == toset([
      "account:*", "account-access:*", "coda:*", "coda-access:*", "iam:*", "identity-sync:*", "identitystore:*",
    "organizations:*", "rolesanywhere:*", "signin:*", "sso:*", "sso-directory:*", "sso-oauth:*", "sts:*"])
    error_message = "Only CloudFormation may be added to what the boundary allows."
  }
}

run "passable_roles" {
  variables {
    passable_role_arns = ["arn:aws:iam::123456789012:role/app-*"]
  }
  assert {
    condition = (length(jsondecode(aws_iam_policy.boundary.policy).Statement) == 4 &&
      jsondecode(aws_iam_policy.boundary.policy).Statement[3] == {
        Sid = "PassListedRoles", Effect = "Allow", Action = "iam:PassRole", Resource = ["arn:aws:iam::123456789012:role/app-*"]
    })
    error_message = "Only the listed roles can be passed."
  }
}
