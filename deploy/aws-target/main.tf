# The AWS side of a Nyyrikki AWS target (docs/11 §5.5): what Nyyrikki
# starts from, a role for each human, and the limit on those roles.
# docs/setup/aws.md says how to use it.

locals {
  federated = var.web_identity != null
  issuer    = local.federated ? trimprefix(var.web_identity.issuer, "https://") : null
  provider_arn = local.federated ? (
    var.web_identity.existing_provider_arn != null ? var.web_identity.existing_provider_arn : aws_iam_openid_connect_provider.cluster[0].arn
  ) : null
  base_arn = local.federated ? aws_iam_role.base[0].arn : aws_iam_user.base[0].arn

  # The only thing the base identity can do. The source identity is the
  # human's, and each human's role checks it.
  assume_humans = {
    Effect   = "Allow"
    Action   = ["sts:AssumeRole", "sts:SetSourceIdentity"]
    Resource = sort([for r in aws_iam_role.human : r.arn])
  }

  # Services that make or give out access: identities, their permissions,
  # sessions, and the account itself, whose root user's address can be
  # changed.
  access_services = [
    "account:*", "account-access:*", "coda:*", "coda-access:*", "iam:*", "identity-sync:*", "identitystore:*", "organizations:*",
    "rolesanywhere:*", "signin:*", "sso:*", "sso-directory:*", "sso-oauth:*", "sts:*",
  ]

  # What returns a session of another identity, or a token to get one or to
  # sign in elsewhere. The services below the first line are allowed
  # otherwise. Nyyrikki refuses the commands (docs/11 D7), and more than
  # these: this is the second layer, and can't be complete.
  session_actions = [
    "signin:AuthorizeOAuth2Access", "signin:Create*Token", "sso-oauth:CreateToken*", "sts:AssumeRole*", "sts:AssumeRoot", "sts:Get*Token", "sts:GetScopedCredentials",
    "bedrock-agentcore:GetResource*Token", "bedrock-agentcore:GetResourceApiKey", "bedrock-agentcore:GetWorkloadAccessToken*",
    "cloudwatch:AssumeAccessProfile", "cloudwatch:GetSpaceCredentials*",
    "codepipeline:GetJobDetails", "codepipeline:GetThirdPartyJobDetails", "codepipeline:PollForJobs",
    "cognito-identity:GetCredentialsForIdentity", "cognito-identity:GetOpenIdToken*",
    "credentialbroker:GetApiKey", "credentialbroker:GetOAuthToken", "credentialbroker:StartOAuthSession",
    "datazone:GetDomainExecutionRoleCredentials", "datazone:GetEnvironmentCredentials", "datazone:GetIamPortalLoginUrl",
    "deadline:Assume*",
    "eks-auth:AssumeRoleForPodIdentity",
    "finspace-api:GetProgrammaticAccessCredentials",
    "gamelift:GetComputeAccess", "gamelift:RequestUploadCredentials",
    "lakeformation:GetTemporary*",
    "s3:GetDataAccess",
    "ssm:GetAccessToken",
  ]

  # By position: a policy made in the same plan has no ARN yet.
  attachments = merge([for id, h in var.humans : {
    for i, arn in h.policy_arns : "${id}/${i}" => { human = id, arn = arn }
  }]...)
}

# Federation: a role for the cluster's Nyyrikki ServiceAccount, and nobody
# else.

resource "aws_iam_openid_connect_provider" "cluster" {
  count = local.federated && try(var.web_identity.existing_provider_arn, null) == null ? 1 : 0

  url            = var.web_identity.issuer
  client_id_list = ["sts.amazonaws.com"]
  tags           = var.tags
}

resource "aws_iam_role" "base" {
  count = local.federated ? 1 : 0

  name                 = "${var.name}-base"
  description          = "Nyyrikki starts from this role. It can only assume the humans' roles."
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = local.provider_arn }
      Condition = {
        StringEquals = {
          "${local.issuer}:aud" = "sts.amazonaws.com"
          "${local.issuer}:sub" = "system:serviceaccount:${var.web_identity.namespace}:${var.web_identity.service_account}"
        }
      }
    }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy" "base" {
  count = local.federated ? 1 : 0

  name   = "assume-humans"
  role   = aws_iam_role.base[0].name
  policy = jsonencode({ Version = "2012-10-17", Statement = [local.assume_humans] })
}

# Without federation: an IAM user. Its access key isn't made here, because
# Terraform would keep the secret in its state.

resource "aws_iam_user" "base" {
  count = local.federated ? 0 : 1

  name = "${var.name}-base"
  tags = var.tags
}

resource "aws_iam_user_policy" "base" {
  count = local.federated ? 0 : 1

  name = "assume-humans"
  user = aws_iam_user.base[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      local.assume_humans,
      {
        # Only with the key itself. Whoever has the key can call
        # GetSessionToken, which no policy can deny, for a session of up
        # to 36 hours: it must not be of use once the key is deleted.
        Effect    = "Deny"
        Action    = "sts:AssumeRole"
        Resource  = "*"
        Condition = { Null = { "aws:TokenIssueTime" = "false" } }
      },
    ]
  })
}

# The humans' roles.

resource "aws_iam_role" "human" {
  for_each = var.humans

  name                 = "${var.name}-${each.key}"
  description          = "Requests that Nyyrikki runs for ${each.key}."
  max_session_duration = 3600
  permissions_boundary = aws_iam_policy.boundary.arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = ["sts:AssumeRole", "sts:SetSourceIdentity"]
      Principal = { AWS = local.base_arn }
      Condition = { StringEquals = { "sts:SourceIdentity" = each.key } }
    }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy_attachment" "human" {
  for_each = local.attachments

  role       = aws_iam_role.human[each.value.human].name
  policy_arn = each.value.arn
}

# The most a human's role can do, whatever its policies say. One approved
# command must not turn into access that outlives it, outside Nyyrikki.
resource "aws_iam_policy" "boundary" {
  name        = "${var.name}-boundary"
  description = "The most a role that Nyyrikki uses can do."
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        # Services that make or give out access. What they may do is
        # listed below, so an action AWS adds to them isn't allowed.
        Sid       = "EverythingButAccess"
        Effect    = "Allow"
        NotAction = concat(local.access_services, var.allow_cloudformation_changes ? [] : ["cloudformation:*"])
        Resource  = "*"
      },
      {
        Sid    = "ReadAccess"
        Effect = "Allow"
        Action = [
          "account:Get*", "account:List*",
          "cloudformation:Describe*", "cloudformation:Detect*", "cloudformation:Get*", "cloudformation:List*", "cloudformation:ValidateTemplate",
          "coda:Get*", "coda:List*",
          "iam:Generate*", "iam:Get*", "iam:List*", "iam:Simulate*",
          "identitystore:Describe*", "identitystore:Get*", "identitystore:List*",
          "organizations:Describe*", "organizations:List*",
          "rolesanywhere:Get*", "rolesanywhere:List*",
          "sso:Describe*", "sso:Get*", "sso:List*",
          "sts:DecodeAuthorizationMessage", "sts:GetAccessKeyInfo", "sts:GetCallerIdentity",
        ]
        Resource = "*"
      },
      {
        # Denied, not only left out: a resource's own policy, such as
        # another role's trust policy, gets past a boundary that leaves it
        # out if it names a session of this role, or everyone with a
        # condition on this role.
        Sid      = "NoOtherSessions"
        Effect   = "Deny"
        Action   = local.session_actions
        Resource = "*"
      },
      ], length(var.passable_role_arns) == 0 ? [] : [
      {
        Sid      = "PassListedRoles"
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = var.passable_role_arns
      },
    ])
  })
  tags = var.tags
}
