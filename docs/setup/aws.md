# AWS targets

An AWS target lets an agent ask for one `aws` command in one AWS account
([docs/11](../11-aws-target.md)). Nyyrikki runs the official AWS CLI
itself, with a short session of a role that belongs to the human the
agent acts for. The agent gets the command's output, never a credential.

> **Partly checked against AWS.** On 2026-12-30 the chain that step 1b
> sets up was tried on a real account with
> [`dev/aws-identity-check.sh`](../../dev/aws-identity-check.sh): an IAM
> user, a role that demands the human's source identity, and CloudTrail
> showing both. The Terraform module, federation (1a) and a whole run
> through Nyyrikki have only been tested against fakes. Tell the
> maintainer where a step is wrong.

Do all of this on a machine no agent runs on: it takes a login that can
write IAM.

## What you decide first

- **What the human's role may do.** This matters most. An approved
  command can do whatever the role allows, and under an elevation every
  allowed command runs for up to 30 minutes with no message each. A role
  can be narrower than your own access, and you can make two targets for
  one account, such as a read-only one and one that writes.
- **Federation or an access key.** With federation, AWS trusts your
  cluster's ServiceAccount tokens and no AWS secret exists anywhere. AWS
  must be able to fetch the issuer's keys from the internet, which works
  for most managed clusters. An IAM user's access key works on any
  cluster, and is a long-lived secret in a Kubernetes Secret.
- **The nodes need Landlock**, Linux 5.13 or newer with it turned on:
  `cat /sys/kernel/security/lsm` on a node names `landlock`. Without it,
  every run on the target fails with `sandbox_unavailable`.

## 1. The roles

The Terraform module in [`deploy/aws-target`](../../deploy/aws-target)
makes everything AWS needs. It takes Terraform 1.7 or newer:

- what Nyyrikki starts from, called the base: a role or an IAM user that
  can only assume the humans' roles;
- a role for each human, which only the base can assume, and only in
  that human's name;
- a boundary, the most a human's role can do whatever its policies say.

### 1a. With federation

```hcl
provider "aws" {
  region              = "eu-north-1"
  allowed_account_ids = ["123456789012"]
}

module "nyyrikki" {
  # A release tag or a commit that has the module.
  source = "github.com/Tuhis/Nyyrikki//deploy/aws-target?ref=REF"

  web_identity = {
    issuer          = "https://ISSUER"
    namespace       = "NAMESPACE"
    service_account = "RELEASE-nyyrikki"
  }
  humans = {
    owner = { policy_arns = ["arn:aws:iam::aws:policy/ReadOnlyAccess"] }
  }
}

output "nyyrikki" {
  value = module.nyyrikki
}
```

- `issuer` is what `kubectl get --raw /.well-known/openid-configuration`
  shows as `issuer`. AWS has to reach
  `https://ISSUER/.well-known/openid-configuration` from the internet. If
  it can't, as with the default `https://kubernetes.default.svc.cluster.local`,
  use an access key.
- An account can have one OIDC provider for an issuer. If yours has one
  already, as many EKS clusters' accounts do, add its ARN as
  `existing_provider_arn` to `web_identity`. Its audiences must include
  `sts.amazonaws.com`.
- `humans` has the human's ID in Nyyrikki, `human.id` in the chart's
  values.

### 1b. Or with an access key

The same, with `web_identity = null`. The module then makes an IAM user,
but not its key: Terraform would keep the secret in its state. Once the
module is applied, make the key and put it straight into the Secret:

```sh
aws iam create-access-key --user-name nyyrikki-base --output json |
  kubectl -n NAMESPACE create secret generic nyyrikki-aws-prod \
    --from-file=credentials.json=/dev/stdin
```

### What the human's role may do

`policy_arns` takes any IAM policies. To write one in the same Terraform
configuration, give its ARN here or attach it to
`module.nyyrikki.human_role_names["owner"]`.

The boundary holds even if a policy says more, `AdministratorAccess`
included. A human's role itself can't:

- **assume another role or make another session through STS**, or get a
  token from AWS Sign-In or IAM Identity Center. Some other services hand
  out sessions too, such as S3 Access Grants and Cognito identity pools.
  The boundary denies many of them, and Nyyrikki refuses the commands we
  know of, but neither list can be complete;
- **write to IAM, Organizations, IAM Identity Center, IAM Roles Anywhere,
  IAM's delegations to other parties (CODA) or the account's own
  settings**. Reading most of them works. This also
  stops a service's first use in an account when it needs a
  service-linked role. Make that role with your own login;
- **pass a role to a service**, as `lambda create-function --role` does,
  except the ones you list in `passable_role_arns`. Whatever a listed
  role may do, a command can do through the service, so list only roles
  that may do less than you would approve;
- **change CloudFormation stacks**, or resources through the Cloud Control
  API (`aws cloudcontrol`). Set `allow_cloudformation_changes = true` to
  allow both. First check your stacks: one that has a service role runs
  with that role for whoever updates it, whatever `passable_role_arns`
  says. CDK's stacks have one with `AdministratorAccess` by default, so
  one `update-stack` can then create an IAM user and its key.

**A service that already has a powerful role is a way past all of this.**
`lambda update-function-code` on a function whose role can write IAM lets
the new code do so, and CodeBuild, `ssm send-command` and Service Catalog
have the same problem. The boundary can't stop it without blocking those
services. Leave them out of the human's policies where such roles exist,
or limit the policies to resources that have weak ones.

It doesn't stop other lasting changes either, such as a bucket policy
that lets another account in ([docs/11](../11-aws-target.md) §6). If you
grant those services, the approver has to look for that.

Nyyrikki doesn't check the boundary. `terraform plan` shows whether
someone has changed what the module made; it doesn't show policies that
were added to a role by hand.

## 2. CloudTrail

AWS keeps the last 90 days of management events by itself, in
**CloudTrail → Event history**. For a longer record, or for reads and
writes of the data itself, such as S3 objects, create a trail with data
events for what matters; AWS charges for those. Nyyrikki's own audit log
has every run either way.

Each event of a run has the human's role, the session
`nyyrikki-<run id>`, and the human in
`userIdentity.sessionContext.sourceIdentity`.

## 3. The values

```yaml
targets:
  - name: aws-prod
    description: Production AWS account
    aws:
      accountID: "123456789012"          # in quotes
      regions: [eu-north-1, us-east-1]   # the first is the default
      roleARN: arn:aws:iam::123456789012:role/nyyrikki-owner
      baseRoleARN: arn:aws:iam::123456789012:role/nyyrikki-base
      # With an access key, instead of baseRoleARN:
      # secretName: nyyrikki-aws-prod
```

`terraform output nyyrikki` shows both ARNs. The pod gets a second
container, `aws-executor`, which runs the CLI and holds no credential but
the sessions of current runs. Pin its image with
`aws.executor.image.digest` ([Install](install.md)).

`regions` limits what `--region` can say. It isn't a security boundary:
some commands name another region in other ways. If that matters, limit
it in the role's policy.

If the chart's NetworkPolicy restricts egress, the pod also has to reach
AWS: `sts.REGION.amazonaws.com` for the first region, and the endpoints
of the services the agents use, on port 443. Their addresses are many
and change.

## 4. Check it

The executor's log says when it is ready:

```sh
kubectl -n NAMESPACE logs deploy/RELEASE-nyyrikki -c aws-executor
```

It should show `aws executor ready` with the CLI's version. Then, as an
agent:

```sh
nyyrikki targets            # aws-prod is listed with type aws
nyyrikki run --reason "check the setup" aws-prod -- sts get-caller-identity
```

The approver sees the command, the account, the region and the role.
After the tap, the answer's `Arn` is the human's role with the session
`nyyrikki-<run id>`. Some minutes later, the same call is in
CloudTrail's event history.

If it fails, the detail says where. Nyyrikki's log has what AWS answered.

| Detail | Look at |
|---|---|
| `credentials_unavailable` | the Secret, or the token of the pod |
| `sts_denied` | the trust policies: the issuer, the namespace and ServiceAccount, the human's ID. New roles and keys take a while to work |
| `sts_unavailable` | whether the pod can reach STS |
| `sts_mismatch` | `accountID` and `roleARN` against what the module made |
| `sandbox_unavailable` | Landlock on the node |
| `executor_unavailable`, `executor_start_failed`, `executor_version` | the log of `aws-executor`; both images must be of the same release |

## What an agent can ask for

One API operation or waiter for each request, written as for `aws` but
without that word: `ec2 describe-instances --region us-east-1`, or
`ec2 wait instance-running --instance-ids ID`. Flags are given by their
full names, each once.

- **Files go through stdin and stdout.** The input is
  `file:///dev/stdin`, or `/dev/stdin` where the CLI takes a plain path,
  and the output `/dev/stdout`. No other path is accepted.
- **`s3 ls`, `cp`, `mv` and `rm`** work between `s3://` addresses. With
  `cp`, one side can be `-`: the input or output of the command. One of
  these can read, copy or delete everything below a prefix with
  `--recursive`, and the approver sees the command, not the list of
  objects.
- **Not offered**: the other `aws s3` commands, `aws configure`, anything that
  asks questions, and operations whose result is a credential, such as
  `iam create-access-key` or `sts assume-role`.
- **Hidden from the approver**: values that AWS marks as sensitive or
  that have a telling name, such as `--secret-string`. The approver and
  the audit log get a placeholder. Code and commands to run are shown.
- **A run lasts at most 59 minutes**, since its session lasts at most an
  hour. "End now" stops the command, not what AWS has already accepted.

## Taking access away

- **At once, for everyone**: delete the base role, or the IAM user's
  access key. No new run can start then. A session that exists stays
  valid until it ends, at most an hour later. To stop those too, attach
  AWS's policy `AWSDenyAll` to every human's role. It blocks new runs as
  well, so detach it once those sessions have ended, an hour after you
  deleted the role or the key.
- **If the access key leaked**: do both of the above, the key first, and
  only then make a new one. Whoever had the key may have started sessions
  of any human's role. They can't start more once it is deleted: the
  module lets the IAM user assume the roles only with the key itself.
- **Replacing a key that hasn't leaked**: make a second key, replace the Secret,
  check a run, then delete the old key. Nyyrikki reads the file on each
  use, so no restart is needed.
