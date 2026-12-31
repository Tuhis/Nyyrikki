# R15 — AWS target: `aws` commands, run by Nyyrikki (docs/11)

**Status**: approved 2026-12-29 (#92), owner decisions OD1–OD9 taken the
same day, OD10 and OD11 on 2026-12-30. AW1–AW4 and AW6 are implemented (§10), and
of AW5 everything but its manual check, which is open. Open too: M15's federation route and M17, which need a real AWS account. Status lives in [`ROADMAP.md`](../ROADMAP.md).

Chunks **AW1–AW6** (`AW` = AWS; unused).

**Relationship to earlier work**: a fourth target type next to
Kubernetes, SSH and SOPS. It reuses the operations, the decision point
and elevations of [docs/02](02-gateway-core.md), the audit log of
[docs/03](03-audit-log.md), the argv, limit and cut rules of
[docs/04](04-kubectl-passthrough.md) D1, D3, D7 and D8, and the messages
of [docs/05](05-telegram-escalation.md). It is the first target whose
client isn't Go, so it is the first that needs a **second container**.
When this doc is approved, these get dated notes: docs/02 D5, docs/03
D1, docs/05 D5 and D7, docs/06 D1 and D2, `SECURITY.md` INV-05, its
deployment requirements and its accepted risks, and, for OD3, the
"revoked on every path" rule in `CLAUDE.md`.

---

## 1. Purpose

An agent that has to change something in AWS needs an AWS credential.
That credential works for everything its permissions cover, for as long
as it lives, with nothing approved.

With this, an agent sends the `aws` command it would have run:

```
nyyrikki run aws-prod -- lambda update-function-configuration \
  --function-name checkout --timeout 30
```

The approver sees that command, the account, the region and the role.
Once approved, or under an elevation, Nyyrikki runs the official AWS CLI
with a short-lived session of the human's own role and returns its
output. The agent never holds the credential.

### Non-goals

- **Terraform, CDK, SDKs** and anything else that needs a credential on
  the agent's machine. The owner's use is individual commands (OD1).
- **Local files**: `s3 sync`, copying to or from a local path, uploads
  over the 1 MiB stdin limit (docs/02 D13).
- **Interactive commands**: `ssm start-session`, `ecs execute-command`,
  wizards.
- **Commands that aren't one API operation** (`cloudformation deploy`,
  `logs tail`, `eks update-kubeconfig`, …), apart from OD5's `s3` ones.
- **Narrowing an elevation to some permissions** (§9).
- Partitions other than `aws` (China, GovCloud).
- Cloudflare or any other cloud.

## 2. Measured and verified before writing

M1–M14 were checked on 2026-12-29 with the official Linux x86_64 build of
AWS CLI **2.44.9** (zip sha256 `a3284927…bad08b7`), with fake credentials
against a local HTTP server that logged what it received. Sources are AWS's
documentation, read the same day.

| # | Claim | How | Result |
|---|---|---|---|
| M1 | The CLI ships its own Python and needs glibc | unpacked it; ran it in `gcr.io/distroless/base-debian12:nonroot` with no network, a read-only root, no capabilities and a non-root user | Confirmed. 293 MB unpacked. It fails there with `libz.so.1` missing and starts with `LD_LIBRARY_PATH` set to its own directory, which has the library. D3 |
| M2 | A run costs about 1.5 s and 100 MB | three commands against the local server | 1.4–1.7 s, peak 74–95 MB. D11 |
| M3 | The build has a machine-readable list of its commands | read `awscli/data/ac.index` (SQLite) and the service models in `awscli/botocore/data` | Confirmed: 468 services, and every argument with its type and arity. 20,681 commands match a modelled API operation; 87 others under those services, and 12 whole top-level commands, are the CLI's own code. All arguments as JSON: 3.6 MB, 320 KB gzipped. D5 |
| M4 | The CLI accepts abbreviated flags | `--regio us-east-1`, `--queue-u`, `s3 cp … --endpoint-u URL` | Confirmed, all three worked. A deny list of flag names could be bypassed. D5 |
| M5 | `file://` reads any file the process can, its environment included | `--message-body file:///proc/self/environ` | Confirmed: the request carried the secret key and the session token. D6 |
| M6 | Shorthand values can read files too | `a={…,StringValue@=file:///proc/self/environ}` | Confirmed, same leak. `file://` *inside* a JSON value is sent as text and not read. **The same shorthand is parsed when it arrives through `file:///dev/stdin`**: `--message-attributes file:///dev/stdin` with `a={DataType=String,StringValue@=file://<marker>}` on stdin sent the marker file's content. In JSON on stdin, a key ending in `@` is refused by the CLI (added in review of #92). D6 |
| M7 | Some arguments take a bare path, with no `file://` | `s3api put-object --body <path>` | Confirmed: the path was opened. 14 operations have a streaming input and 28 a streaming output; more have a path argument the CLI added (`outfile`, `private-key-outfile`). In `--cli-input-json` the same field is base64 data, not a path. D6 |
| M8 | `--endpoint-url` sends the session token to any address | pointed it at the local server | Confirmed: the `X-Amz-Security-Token` header arrived. D5 |
| M9 | The CLI can print its own credentials | `configure export-credentials`; `s3 presign`; `--debug` | Confirmed: the first prints all three values; a presigned URL contains the session token and is made without an API call; `--debug` output contains the token. D5, D9 |
| M10 | Standard input and output work through `/dev/stdin` and `/dev/stdout` | `--cli-input-json file:///dev/stdin`, `--body /dev/stdin`, `get-object … /dev/stdout`, with stdin as a pipe and as a regular file | The first two **fail on a pipe** and work when stdin is a regular file. `/dev/stdout` works, followed by the JSON metadata unless `--output off`. D6 |
| M11 | A flag given twice is accepted | `--message-body one --message-body two` | Confirmed: the last one wins, silently. D5 |
| M12 | A bad `--region` can't change the host | `--region evil.com/x` | Refused by the CLI. D5 checks it anyway |
| M13 | The models mark secret parameters | walked every operation's input for `sensitive` | 1,681 of 20,835 operations have one, among them `ssm put-parameter --value`, `secretsmanager` secrets, RDS master passwords and Lambda environments. **Not all**: ElastiCache's `AuthToken` and CloudFormation's `Parameters` aren't marked. In 1,000 top-level parameters the mark is only on something below them. Matching names on `password`, `secret`, `token` or `credential` instead finds 215 more unmarked top-level names, and most aren't secrets: `NextToken`, `ClientToken`, `SecretId`, `SecretArn`. D8 |
| M14 | Known operations return credentials | searched every operation's output for credential field names | 57 found, `sts assume-role` and `iam create-access-key` among them. The search is by name, so it isn't complete. D7. *Added 2026-12-29 (AW1)*: comparing the names exactly missed operations such as `mwaa create-cli-token`, `sts get-web-identity-token` and `ec2 create-key-pair`. The generator's search is wider for that reason. *Revised 2026-12-29 (review of #93)*: that one still knew too few names and missed `gamelift get-instance-access`, `emr get-cluster-session-credentials`, the `mediapackage` ingest passwords and `ivs create-stream-key`. It now takes any name with a word such as `password`, `secret`, `token` or `activationCode` in it, the `value` or `key` of a structure with such a name, and links that let in whoever opens them, and finds 789 operations. Most hold no credential to refuse (D7). Some that do can't be found by name (`appsync create-api-key` returns the key as `id`), so the models' descriptions were read once for the rest; 28 refused operations are on the list only because of that |
| M15 | Web identity → base role → human role works with a source identity, and CloudTrail shows it | AWS documentation: `AssumeRole` takes `SourceIdentity`, which can't be changed later in the session and is in CloudTrail; `AssumeRoleWithWebIdentity` has no such parameter and takes it only from the token. IAM fetches the issuer's keys from its public URL | **Confirmed for the access-key route (OD6)** on a real account, 2026-12-30, by the owner with `dev/aws-identity-check.sh`: a session of 15 minutes with the source identity; refused without one and with another; a call made with it runs as the role; CloudTrail shows the role, the human and the run. Federation is still only read: it needs a cluster's token and is checked by hand (AW5). D2 |
| M16 | A session lasts at least 15 minutes, and at most an hour when it is made from another role's | AWS documentation, `DurationSeconds`: 900 seconds minimum; role chaining: one hour maximum | Read; a session of 900 seconds was made in M15's check. OD3. *Added 2026-12-30 (AW4)*: the maximum |
| M17 | Ending a session early with a time condition breaks CloudFormation | AWS documentation: without a service role, CloudFormation uses "a temporary session that it generates from your user credentials" for the stack's operations. That the condition carries over to that session is **an inference, not measured** | Open. OD3 |
| M18 | Landlock isolates runs of the same user, and the CLI works under it | a launcher that allows the CLI's files read-only and the run's own directory, then executes the program; tried on the host (kernel 6.18, Landlock ABI 7) and in M1's container with Docker's default seccomp profile | Confirmed in both. Without it, a process read another's environment and files; with it, both reads and signals are refused. On the host the CLI worked with `/dev/stdin` and `/dev/stdout`, and M5's `file:///proc/self/environ` **failed**. In the container, `aws --version` ran, and a request to a real hostname failed until `/etc/resolv.conf` was readable and worked with it (added in review of #92). With only ABI 1's restrictions (Linux 5.13), emulated on the same kernel, the reads are still refused and the CLI still works, but a run can signal another. Signals need ABI 6 (Linux 6.12). ABI 7 doesn't restrict connecting to a Unix socket by path; ABI 9 does (kernel documentation). D13, D14 |
| M19 | The CLI's command list (M3) says what its parser really accepts | built the argument parser of every command from the CLI's source at the same tag, in Python, and compared option names, value counts and positionals with the generated table (added 2026-12-29, AW1) | **Not quite.** The list is wrong in three ways: `outfile`, a required positional, is listed as an optional flag (66 commands); EC2's `--x`/`--no-x` pairs made from `{"Value": …}` parameters are listed as taking exactly one value; `ec2 run-instances --secondary-private-ip-addresses` takes any number. With those corrected, all 20,978 commands in the table that aren't refused agree with the parser. The same check found six operations whose name the CLI has given to code of its own: `ssm start-session` and `ecs execute-command` (they start another program), `emr add-instance-groups`, `emr describe-cluster`, `logs start-live-tail`, `sso logout`. D5 |
| M20 | `codebuild batch-get-projects` and `eks describe-cluster`, `delete-cluster` and `deregister-cluster` don't show the credential their models have a field for | read, not run (added 2026-12-29, review of #93). CodeBuild: another project [measured it](https://github.com/go-to-k/cdkd/pull/8523) in `us-east-1` on 2026-12-17 with a webhook made by hand: only `CreateWebhook` returned the secret. EKS: [AWS's guide](https://docs.aws.amazon.com/eks/latest/userguide/troubleshooting-connector.html) says the activation code is what `RegisterCluster` returned, and its `describe-cluster` output has the activation's ID and expiry but no code. The CLI's own example of `deregister-cluster` has none either | Accepted for the table. *Revised 2026-12-30 (OD10)*: allowed without confirming it on a real account. What isn't known: EKS's example is a `FAILED` cluster, and a `PENDING` one, whose code still works, isn't shown. `codebuild update-project` isn't covered by either, so it is refused. D7 |
| M21 | A streaming parameter opens the path it reads from stdin | `s3api put-object --body file:///dev/stdin` against a local server, with a marker file's path on stdin (added 2026-12-29, AW2) | Confirmed with 2.44.9: the CLI reads stdin, takes the text for a path and sends that file's content. D6 |

## 3. Owner decisions

| # | Question | Decision |
|---|---|---|
| OD1 | How does an agent act on AWS? Nyyrikki hands out short-lived, narrowly scoped credentials, or Nyyrikki runs the AWS CLI itself. | **Nyyrikki runs the CLI; the agent never gets the credential** (owner, 2026-12-29). The agents run individual `aws` commands. Handing credentials out would support Terraform and SDKs, but gives up custody, the exact-request approval and the per-request audit. It can be added later on the same roles. |
| OD2 | Where does the CLI run? In Nyyrikki's own container, or in a second one in the same pod. | **A second container with its own image** (owner, 2026-12-29). The CLI is 293 MB of Python (M1) that can be made to read files (M5–M7). In its own container there is nothing for it to read except one run's session. Cost: a second image to build, sign and update, deployed only when an AWS target exists. |
| OD3 | An STS session can't be made shorter than 15 minutes (M16), nor cancelled on its own. After a run ends, may it stay valid until it expires, given that it never left Nyyrikki? | **Yes**, as a dated exception to "revoked on every path" (owner, 2026-12-29). Nyyrikki asks for the shortest session that covers the run, and deletes its copies when the run ends. A session policy that stops at the run's deadline would close the gap, but would probably also stop work AWS continues afterwards, such as creating a stack (M17). |
| OD4 | Commands that return credentials (M14): refuse them, or accept the risk as docs/04 OD3 does for kubectl? | **Refuse the known ones**, one-off and under an elevation (owner, 2026-12-29). Unlike cluster administration, nothing in the owner's use needs them, and their result outlives the approval. The list can't be complete, so the role's boundary has to block role assumption and IAM writes too (§5.5). |
| OD5 | The high-level `aws s3` commands aren't API operations, but agents use them all the time. Include any? | **`ls`, `cp`, `mv` and `rm`, where every path is `s3://…` or, for `cp`, `-`** (stdin or stdout) (owner, 2026-12-29). As the last chunk (AW6), so it doesn't hold up the rest. Not `sync`, `presign`, `website`, `mb` or `rb`. |
| OD6 | What credential does Nyyrikki start from? | **Web identity federation, or an IAM user's access key in a Secret**, as docs/10 D6 does for Google (owner, 2026-12-29). Federation keeps no AWS secret, but AWS must be able to reach the cluster's issuer on the internet (M15). The key is for clusters where it can't. |
| OD7 | Runs that happen at the same time share the executor's container and user. Isolate each with Landlock, or never run different targets or humans at once? | **Landlock** (owner, 2026-12-29; D13). The alternative lets one long `wait` on one account block every other. |
| OD8 | What form does the AWS-side setup ship in: Terraform, CloudFormation or a script? | **Terraform** (owner, 2026-12-29). The roles and their boundary are part of the security design, so a change to them should be shown before it is applied, and drift should be visible. |
| OD9 | AWS marks some parameters as sensitive that hold the code or commands to run, such as `ssm send-command --parameters` and `stepfunctions --definition`. Hide them like the others, or show them? | **Show them** (owner, 2026-12-29, review of #94). An approver who sees only a size and a hash approves blind. A reviewed list names these parameters, and anything else that is marked stays hidden, among it the arguments and input of what runs. Accepted: a password written inside such a script reaches Telegram and the audit log, as it does in an SSH command. |
| OD10 | M20's four commands (`codebuild batch-get-projects`, `eks describe-cluster`, `delete-cluster` and `deregister-cluster`) aren't confirmed on a real account not to show a credential. Test them, refuse them, or allow them as they are? | **Allow them without the test** (owner, 2026-12-30). What was read (M20) points the same way for all four, and `describe-cluster` is a common command. If one does show the credential, it goes to the agent after an approval or under an elevation, as with any command D7's list misses (§6); it is then added to that list. |
| OD11 | A CloudFormation stack that has a service role runs with it for whoever updates the stack, without `iam:PassRole` (AWS documentation, "CloudFormation service role"). CDK's has `AdministratorAccess` by default. So a human's role that may change stacks can create an IAM user and its key through one, past the boundary. AWS has no condition that tells such stacks apart. Block CloudFormation changes, or allow and document them? | **Block them in the boundary, unless the operator opts in** with the module's `allow_cloudformation_changes` (owner, 2026-12-30, review of #113). Reading stacks works. This blocks changes through the Cloud Control API too, which has the same permissions. |

## 4. Decisions

| # | Decision | Why |
|---|---|---|
| D1 | **An `aws` target** is one AWS account: its ID, the regions it may be used in, one role per human and the credential to start from (§5.4). `list_targets` returns `type: "aws"`. `run` and `elevate` are the same operations as for the other types; `interactive: true` is `invalid_request`. | One operation set (docs/02 D1). An account is what an approver can reason about and what a role belongs to. |
| D2 | **Every run gets its own session of the human's role.** `nyyrikkid` calls STS with the Go SDK, already in the build through SOPS: the starting credential (OD6), then `AssumeRole` on the role configured for the `Grant`'s human, with `SourceIdentity` = the human's ID and `RoleSessionName` = `nyyrikki-<run id>`. With federation the starting credential is itself a role whose only permission is to assume the human roles. The role ARN and account in STS's answer must match the config. Nothing in the request influences any of it. *Revised 2026-12-30 (AW4)*: the source identity in the answer must match too, and STS is called in the target's first region, whatever region the request names. | INV-05: AWS has no impersonation, but a role per human caps the request at that human's permissions, and CloudTrail names the human and the run. Two steps, because the web identity call can't set the source identity (M15). |
| D3 | **The AWS CLI runs in a second container, the executor** (OD2), from its own image: distroless, non-root, read-only root, no capabilities, no ServiceAccount token, no Secret, no config. It holds the pinned official CLI build and `nyyrikkid`, started as `nyyrikkid aws-executor`. It listens only on a Unix socket in an in-memory volume shared with Nyyrikki's container. One connection is one run: argv, stdin, session, deadline in; stdout, stderr, exit code out. It decides nothing. | The CLI can be steered by its arguments, so it must not share a filesystem with the bot token or the target credentials. A Unix socket is not reachable from the network. |
| D4 | **The child's environment is built from nothing**: the three session values, the region, `HOME` and `TMPDIR` in the run's own in-memory directory, `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` = `/dev/null`, `AWS_EC2_METADATA_DISABLED=true`, `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true`, `AWS_CLI_AUTO_PROMPT=off`, an empty `AWS_PAGER`, `LD_LIBRARY_PATH` for the CLI's own libraries (M1), an empty `PATH`. | docs/04 D6. No profile, alias, plugin, proxy or node credential applies. *Revised 2026-12-30 (AW3)*: also `LANG=C.UTF-8`, so that the CLI reads its arguments as UTF-8. |
| D5 | **A strict parser of Nyyrikki's own checks the arguments against a table generated from the same CLI build** (M3). `args` is `<service> <operation>` (or `<service> wait <waiter>`), then flags. Refused as `invalid_request`: a command that isn't a modelled API operation or waiter; a flag that isn't in the command's table by its **exact full name** (M4); a flag given twice (M11); a value count that doesn't fit the flag; a value starting with `-`, unless written `--flag=-value`; any stray positional. Of the CLI's global flags only `--region`, `--output`, `--query`, `--no-paginate`, `--no-cli-pager` and `--cli-binary-format` are allowed, after the operation. `--cli-input-yaml` and `--generate-cli-skeleton` are refused too: JSON does the same as the first, and D8 can redact it. So `--endpoint-url`, `--profile`, `--debug`, `--no-verify-ssl`, `--ca-bundle` and `--no-sign-request` never pass (M8, M9). `--region` must be one of the target's `regions`; without it, the first is used and shown. *Revised 2026-12-29 (AW1)*: an operation whose command is the CLI's own code under the same name is refused too (M19); it is on the reviewed list of operations. The generator fails when it sees a sign of one, a missing `--cli-input-json` or a parameter with no argument, but a replacement that keeps all arguments shows neither, so taking a version in includes a look at the CLI's source. *Revised 2026-12-29 (AW2)*: a missing required argument is refused too, since the CLI would only fail after the approval. *Revised 2026-12-31 (AW6)*: OD5's `s3` commands are in the table as well. They aren't API operations, so every argument of theirs is reviewed (§10). Three of them, `--include`, `--exclude` and `--tags`, may be given more than once: the CLI keeps each one. | The CLI's parser is Python and can't be linked in, as kubectl's is (docs/04 D2). An allowlist that refuses everything ambiguous leaves no input the two parsers could read differently in a way that matters: a mistake refuses a good command, rather than letting a bad one through. |
| D6 | **No path reaches the CLI except `/dev/stdin` and `/dev/stdout`.** Any argument containing `file://` or `fileb://` is refused, unless its whole value is `file:///dev/stdin` or `fileb:///dev/stdin`. For an argument whose type is a structure, list or map, **stdin must then be one JSON object or array**, because the CLI would parse anything else as shorthand, which can name files itself (M6). Arguments that take a bare path (M7), marked in the table from the models and a reviewed list, accept only `/dev/stdin` for input and `/dev/stdout` for output. The generator **fails on an argument the CLI added that isn't on the reviewed list**. The executor gives the child its stdin as a regular file in the run's directory (M10). | M5–M7: a readable path is a way to send the session out. *Revised 2026-12-29 (review of #92)*: the check covered only the arguments, not shorthand on stdin. *Revised 2026-12-29 (AW2)*: a bare-path argument accepts `/dev/stdin` in that form only, because `file:///dev/stdin` makes the CLI open the path it finds on stdin (M21). Only one argument may read stdin, as its flag's only value, and stdin that no argument reads is refused. Inline values that start like JSON must be valid JSON. The `/dev` forms are the CLI's own syntax, so a command that works here also works in a shell with a redirected file. |
| D7 | **Operations that return credentials are refused** (OD4), from a reviewed list that starts with M14's 57 and is kept next to the table. Each CLI update reruns M14's search, and a new match fails the generator until someone classifies it. *Revised 2026-12-29 (AW1)*: the search covers every depth and more names (M14), and the list has operations it can't find when we know of one. *Revised 2026-12-29 (review of #93)*: the search is broad, so a second reviewed list settles the names that aren't a reason to refuse. An operation is refused if making or showing a credential is what it is for, or if AWS made the credential and the result shows it, as `cognito-idp describe-user-pool-client` and `ec2 describe-vpn-connections` do. Not refused: the account's own secrets in a resource's settings, what Secrets Manager and KMS return, and links to a single file, all of which are data (§6); and values that are masked, encrypted, or need AWS credentials to use. A link where someone approves access by signing in is refused as well, unless AWS says it works only for the caller: whoever opens it first can link an account of their own. When in doubt, refuse. An entry that lets a name through holds for one structure in the results of one set of operations, so a CLI update that adds the name to another structure or operation fails the generator too. The same structure in a second place of the same result passes. 355 are refused. | Their result outlives the approval, and nothing after it passes through Nyyrikki. |
| D8 | **What the approver sees, what the approval binds to and what runs are the argv as sent**, in order, shell-quoted as docs/04 §5.2, with stdin. The digest is docs/04 §5.3's with the prefix `nyyrikki-aws-request-v1`, over the target, the role ARN, the effective region, the argv and stdin, every field with its length (*AW2*: there are more fields than docs/04 has, so a separator wouldn't do). Above the command, Nyyrikki adds the account, region, service and operation, and "Runs as" with the role. **Redaction**, in the message and the audit record, as docs/04 D14 does it: a value is secret if the models mark it, or if its name contains `password`, `secret`, `token` or `credential`, at any depth. A reviewed list next to the table settles the names that match without a mark, and marked parameters that only identify what is acted on: `--secret-id`, `--secret-arn` and `--next-token` are shown. The generator **fails on a matching name nobody has classified**. In a JSON value, inline or from stdin, only the secret fields are replaced; a shorthand value with a secret anywhere in it is replaced whole. **When a secret parameter takes its value from `/dev/stdin`, stdin is shown only by size and hash**, and so is stdin that should be JSON and isn't. *Known gap*: a secret in a parameter with neither a mark nor a telling name, such as a CloudFormation parameter's value, is shown. *Revised 2026-12-29 (AW1)*: a name is judged once for all services, and is secret if it is in any of them, unless a service has its own entry, as `apigateway --credentials` does (a role's ARN, which the approver needs to see). A key the model doesn't have, such as one in a map, is judged by its name alone. Without a mark, idempotency tokens, numbers, booleans, timestamps and parameters with a fixed set of values need no entry and are shown, whatever their name: `--client-token` and `MaxPasswordAge` hold no secret. *Revised 2026-12-29 (review of #94)*: a few string parameters, such as `datapipeline --pipeline-definition`, are JSON or `key=value` text that the CLI's own code reads. The reviewed list marks them (`fields`), the models mark others (`jsonvalue`), and both kinds are redacted, and checked on stdin, as structures are. The audit record also has the region. *Known gap*: JSON written as a string inside JSON isn't looked into. *Revised 2026-12-29 (OD9)*: the reviewed list also names the marked parameters that hold what will run (`code`), each for the operations and fields it was reviewed for, and these are shown; the generator fails when a CLI update adds one. A field of its own with a secret or secret-sounding name beside the code is still hidden, and in shorthand it hides the whole value. What is a key there is decided by a copy of the CLI's own parser, and shorthand it can't read is hidden. *Revised 2026-12-29 (review of #92)*: stdin was redacted only for `--cli-input-json`, only top-level fields were covered, and the name rule hid which secret a command acts on. | INV-02 with nothing to canonicalise: D5 checks the argv, it never rewrites it. Secrets stay out of Telegram. M13 says the models' marks aren't complete, hence the names. *Known gap*: a secret in an unmarked parameter, such as a CloudFormation parameter's value, is shown. |
| D9 | **Output is returned as the CLI wrote it**, within docs/04 D7's limit. Before that, Nyyrikki searches it for the run's own secret key and session token; if either is there, the output is withheld (`internal`, `credential_in_output`) and the run is audited with that detail. | INV-08. D5 and D6 should make this impossible, so a hit is a bug worth failing on. It finds the plain values only, not encoded ones. |
| D10 | **Cutting a run**: its limits are docs/04 D7's. When the `Grant`'s context ends, `nyyrikkid` closes the connection, and the executor sends `SIGKILL` to the child's process group and removes the run's directory. The executor also enforces the deadline itself. | INV-03. It stops the CLI, not work AWS has already accepted (§6). |
| D11 | **Failures end in deny**: STS unreachable or refusing, a role that doesn't match, the executor missing, no free slot in time (D15), no sandbox (D13), or the executor reporting a CLI version other than the table's, are `unavailable` with a fixed detail, audited. STS's error text goes to Nyyrikki's log without tokens, never to the agent. `run_started` is written before the CLI starts (docs/03 D4). | INV-07. A table for another version would check the wrong thing. |
| D12 | **Updates**: the CLI's version and the SHA-256 of both builds (x86_64, aarch64) are pinned in one file. The image build verifies them. The generator verifies AWS's PGP signature when a version is taken in, and CI regenerates the table and fails if it differs. | AWS releases often, so an update has to be one reviewed change. The diff of the table shows which commands became reachable. *Revised 2026-12-29 (AW1)*: it doesn't, because the table is compressed (0.5 MB). The generator prints the commands and arguments that changed instead, and the pull request that takes a version in includes that list. |
| D13 | **Each run is confined with Landlock** (OD7). Before it executes the CLI, the child restricts itself: read and execute on the CLI and the system libraries, everything on its own run directory, `/dev/null` and `/dev/urandom`, read on `/etc/resolv.conf`, `/etc/hosts` and `/etc/nsswitch.conf`, without which no AWS hostname resolves (M18), and nothing else. It uses every restriction the kernel's Landlock version has, including signals from ABI 6 (Linux 6.12). ABI 1 (Linux 5.13) is the minimum: if Landlock is missing or any step fails, the CLI isn't started and the run is `unavailable`, `sandbox_unavailable`. There is no switch to run without it. | One run can't read another's session or files (M18). Below ABI 6 it could still stop another run, if D5 and D6 had failed first: that costs availability, not a credential. Requiring ABI 6 would rule out nodes still on 5.15, Ubuntu 22.04's standard kernel. It is also a second barrier behind D6. |
| D14 | **The socket** is in a directory only the two containers mount. They run as different users, and the executor accepts a connection only from Nyyrikki's user ID (`SO_PEERCRED`), so the CLI can't call the executor (M18). Messages are length-prefixed, with a type and a size limit each; anything malformed or oversized ends the connection and the run. The first exchange is the protocol and CLI versions (D11). | The executor runs what it is sent, so who can send matters. |
| D15 | **At most `aws.max_concurrent` runs (4) at a time; others wait**, first come first served, for at most 60 seconds and never past the elevation's expiry. The session is requested and the run's timeout starts when a slot is free. A run that gets none is `unavailable`, `executor_busy`, audited, with nothing run. | Refusing at once would waste an approval the human just gave. Four runs peak at about 400 MB (M2). *Revised 2026-12-30 (AW4)*: a run on an AWS target lasts at most 59 minutes, even if `run.max_timeout` is longer, because its session may not last more than an hour (M16). *Revised 2026-12-30 (review of #106)*: a run also stops waiting when the call that asked for it ends (`withdrawn`, `client_gone`), as an approval then goes to nobody (docs/02 D7). The same holds while its session is requested, until its start is recorded. A run that has started goes on, as on the other target types. *Revised 2026-12-31 (AW4)*: the end of an elevation reaches its runs one after another, so a waiting run could take the slot of one that was cut first, start, and be cut a moment later. A run now asks the elevation itself, which ends first, when it gets its slot and before it starts. |

### Rejected alternatives

| Alternative | Why not |
|---|---|
| Handing the agent scoped, short-lived credentials | OD1. |
| Installing the CLI in Nyyrikki's own image | OD2: it would run next to every other credential, and the image would lose its static, shell-less base. |
| The executor as its own Deployment | It would need network authentication and TLS between the two, for a component that must accept requests from exactly one client. |
| A localhost port instead of a Unix socket | Containers of a pod share a network, so the CLI could connect to it, and there is no caller's user ID to check. |
| A deny list of dangerous flags | M4: the CLI accepts abbreviations, so a list of names is bypassed by leaving out a letter. |
| Building the requests in Go instead of running the CLI | The Go SDK has a module per service and no generic client. Writing one from the models is a second implementation of the CLI, which docs/04 rejected for kubectl. |
| A signing proxy that the agent's own `aws` talks to | The protocol-proxy plan set aside in `CLAUDE.md`. |
| Creating an IAM role per request | Needs IAM write access, clean-up on every path and waiting for changes to spread. A session of an existing role needs none of it. |
| Running it through an SSH target with the CLI installed | Works today, but any approved command there can read the host's AWS credential. |

## 5. Design

### 5.1 Flow

```
args, stdin ──check against the table (D5–D7)──► request ──► approver / elevation
                                                                    │ Grant
nyyrikkid ──STS: starting credential ► human's role (D2)◄───────────┘
    │ session, argv, stdin, deadline
    ▼ Unix socket
executor container ──► aws <argv> ──► AWS API
    │ stdout, stderr, exit code
    ▼
nyyrikkid ──own credentials in the output? (D9)──► agent
```

### 5.2 Packages

- `internal/awstarget`: the parser and table lookup, the digest and
  display, the STS client, the runner. It implements `target.Request`
  and is dispatched from `internal/runner` and `internal/mcpserver`, as
  the other types are.
- `internal/awstarget/table`: the generated table (gzipped, embedded),
  the reviewed lists of D6, D7 and D8, the version pin, the generator.
- `internal/awsexec`: the socket protocol, and the executor behind
  `nyyrikkid aws-executor`. It imports nothing that reads config or
  credentials.

### 5.3 What a run looks like

```
Run request: aws-prod
AWS: lambda update-function-configuration
Account: 123456789012   Region: eu-north-1
Runs as: role nyyrikki-owner, for owner
Agent: … (claimed name), key 3f9a…, signed in 12:01
┌──────────────────────────────────────────────────────────────┐
│ aws lambda update-function-configuration                      │
│   --function-name checkout --timeout 30                       │
└──────────────────────────────────────────────────────────────┘
Agent's claim (unverified): checkout times out on cold starts
Expires 13:01:04          [Approve] [Deny]
```

An elevation's message has one line per AWS target: "any allowed AWS
command, in any service, as role nyyrikki-owner in account
123456789012".

### 5.4 Configuration

```yaml
aws:
  executor_socket: /run/nyyrikki-aws/executor.sock
  max_concurrent: 4
targets:
  - name: aws-prod
    description: Production AWS account
    humans: [owner]
    aws:
      account_id: "123456789012"
      regions: [eu-north-1, us-east-1]     # the first is the default
      human_roles:
        owner: arn:aws:iam::123456789012:role/nyyrikki-owner
      credentials:                         # exactly one of the two (OD6)
        web_identity:
          role_arn: arn:aws:iam::123456789012:role/nyyrikki-base
          token_file: /var/run/secrets/nyyrikki/aws/token
        # access_key_file: /etc/nyyrikki/aws/aws-prod/credentials.json
```

| Knob | Consumer |
|---|---|
| `aws.executor_socket` | the runner's connection to the executor (D3) |
| `aws.max_concurrent` | the runner's queue (D15); the chart's memory limit for the executor has to fit it |
| `account_id` | the check of role ARNs at load, the check of STS's answer (D2), the message (D8) |
| `regions` | the parser (D5), the child's region (D4) |
| `human_roles` | the runner's `AssumeRole` (D2), the message (D8). Every human in `humans` must have one, in `account_id`; anything else is a config error. *Revised 2026-12-30 (AW4)*: a human's ID must also have at least 2 characters, as STS asks of a source identity |
| `credentials` | the STS client (D2), read on each use. `access_key_file` is what `aws iam create-access-key --output json` prints |

The chart adds the executor container, the shared in-memory volume, and,
for federation, a projected ServiceAccount token for the audience
`sts.amazonaws.com`, mounted only in Nyyrikki's container.

**The chart must also stop using `automountServiceAccountToken`.** It is
a pod-wide setting: with an in-cluster Kubernetes target, the executor
would be given the token that can impersonate the human. The token
becomes an explicit volume, at the same path, mounted only in Nyyrikki's
container. *Revised 2026-12-30 (AW5)*: it is valid for 3600 seconds, not
the 3607 that Kubernetes uses for its own mount: the API server takes
those as a sign of an old client and accepts the token for up to a year.

### 5.5 Setting AWS up

`docs/setup/aws.md` and a Terraform module in `deploy/aws-target/`
(AW5, OD8), which the operator reviews and applies, set up (*AW5*: the
boundary covers more, see §10):

- the **OIDC provider** and the **base role**, trusting only Nyyrikki's
  ServiceAccount and allowed only `sts:AssumeRole` and
  `sts:SetSourceIdentity` on the human roles; or an IAM user with the
  same single permission;
- a **role per human**, trusting only the base role and only with that
  human's `sts:SourceIdentity`, with whatever permissions the operator
  grants;
- a **permissions boundary** on each human role that denies
  `sts:AssumeRole*`, IAM and Organizations writes, and `iam:PassRole`
  except for roles the operator lists;
- CloudTrail, with data events where object-level reads matter.

The module never creates the IAM user's access key: Terraform would keep
the secret in its state. The setup doc has the command that creates one.
Nyyrikki never configures AWS and doesn't check the boundary.

## 6. Security considerations

- **New inputs.** The arguments are agent-controlled and checked before
  any approval, by D5's parser, without running the CLI. CLI output is
  untrusted bytes, returned as they are.
- **The CLI is steered by its arguments**, which makes D5 and D6 the
  heart of this design. Behind them, the executor holds nothing but the
  sessions of current runs, Landlock keeps each run to its own files and
  session (D13), and D9 checks the output. Each layer covers one mistake
  in the one before. Landlock doesn't limit the network here, and a
  kernel bug could get past it.
- **What an approval gives.** One command can do a lot: delete a stack,
  change a bucket policy, or invoke a function that runs with its own
  role. The approver sees the command, not its consequences.
- **One `s3` command can be many API calls** (OD5): `s3 rm --recursive`
  can empty a bucket. The approver sees the command with its prefix and
  filters, not which objects they match, and the audit log has the one
  command. A run that is cut has done part of its work.
- **What the boundary is for.** Without it, a role that can write IAM or
  assume other roles turns one approval into lasting access, outside
  Nyyrikki. It doesn't cover services acting with their own roles
  (`lambda invoke`, `ssm send-command`); the role's permissions must.
  *Revised 2026-12-30 (review of #113)*: that includes changing what such
  a service runs, with `lambda update-function-code`, a CodeBuild
  project's build commands or a Service Catalog product. If its role can
  write IAM, one command there is lasting access, and `iam:PassRole` isn't
  asked for. CloudFormation, the most common case, is blocked unless the
  operator allows it (OD11).
- **Credentials that commands can still return** (OD4): D7's list is by
  known operation, and secrets are ordinary data in Secrets Manager, SSM,
  S3, a function's environment or a resource's settings. A service that
  copies other services' settings, such as AWS Config or Security Hub,
  can also repeat a secret from an operation D7 refuses. Such a response
  is the accepted risk of docs/04 OD3.
- **Data can leave through an approved command**: `s3api put-object` can
  name a bucket in someone else's account. The message shows the bucket;
  under an elevation there is no message.
- **Under an elevation**, every allowed command in every service runs for
  up to 30 minutes with no message each. The human role's permissions
  are the only bound. Each run is audited (INV-10).
- **Cuts don't undo.** "End now" stops the CLI and later commands. AWS
  finishes what it has accepted: a stack being created, an instance
  being terminated.
- **Identity.** AWS sees the human's own role, with the human as source
  identity and the run in the session name. Those two are Nyyrikki's
  claim, bound by the role's trust policy. INV-05 gets a dated note.
- **Lifetimes.** A session is valid for at least 15 minutes and can
  outlive its run (OD3). It exists in Nyyrikki's memory, the socket and
  the child's environment, never on disk, in a log or in a result. With
  federation there is no AWS secret at rest. An access key (OD6) is
  long-lived: whoever controls the pod can use it until it is removed.
- **Regions aren't a security boundary.** Some parameters name another
  region or a resource in one. A limit has to be in the role's policy.
- **Network.** The executor shares the pod's network, so an egress
  restriction must allow AWS's endpoints, whose addresses are many and
  change. The pod's health port serves no data (INV-11).
- **Supply chain.** 293 MB of AWS's build, pinned by hash and signature
  (D12), run apart from every other credential. The Go vulnerability and
  licence gates don't see inside it. The image carries its licence and
  third-party notices.
- **Dependency failures** end in deny (D11).

## 7. Acceptance criteria

| Goal | Verified by |
|---|---|
| G1 Only a modelled operation or waiter with exact, known flags is accepted. Abbreviated, repeated, unknown and refused global flags, stray positionals, other regions and `interactive` are refused before an approval | unit tests of the parser, one per rule of D5; a fuzz test (AW2) |
| G2 The parser and the real CLI agree on every accepted command's operation and flags | a CI test that runs a corpus of accepted commands through the pinned CLI against a fake endpoint and compares the request with the table's reading (AW3) |
| G3 Neither an argument nor stdin makes the CLI read or write a path other than `/dev/stdin` and `/dev/stdout` | unit tests with M5–M7's inputs, shorthand on stdin included, all run **without Landlock** as well, so D6 is checked on its own; the generator's failure on an unreviewed argument, with a canary; a test with a marker file in the executor, whose content must never reach the fake endpoint (AW1–AW3) |
| G4 The session, the starting credential and the token appear in no result, error, log, audit record or message; D9 withholds an output that has them | integration tests that search all five for the fake values, and one with a stub CLI that prints them (AW3, AW4) |
| G5 The approver sees the exact argv, account, region and role; sensitive values are redacted there and in the audit record; a different argv, stdin, region or role doesn't match the approval | golden tests of both messages; digest tests; a test per redaction rule, among them `--secret-string file:///dev/stdin`, a secret below an unmarked field, and `delete-secret --secret-id X`, which must show `X` in both places (AW2) |
| G6 Each run uses the role of the `Grant`'s human, with the source identity and session name of D2; an answer with another role or account is refused | integration tests with a fake STS (AW4) |
| G7 A cut, an expiry and a closed connection each kill the CLI and what it started, and remove the run's directory; the executor enforces the deadline alone | tests against the executor with a stub CLI that forks and ignores signals (AW3) |
| G8 Every failure of D11 ends in deny, audited, and other targets keep working | integration tests failing each dependency in turn (AW4) |
| G9 The executor container has no ServiceAccount token, Secret or config, with every combination of targets | chart tests on the rendered manifests; an e2e check on kind that lists its mounts (AW5) |
| G10 The table matches the pinned build, and a CLI update that adds an unreviewed path argument, credential operation or secret-sounding name fails CI | the CI regeneration check and its canaries (AW1) |
| G11 Against a real account: an approved command works on a real phone, a denied one makes no call, "End now" stops a waiter, and CloudTrail shows the role, the human and the run | manual, by the owner (AW5) |
| G12 `s3 ls`, `cp`, `mv` and `rm` work between `s3://` paths and through `-`; any local path is refused | unit tests and tests against a fake S3 (AW6) |
| G13 A run can't read another run's environment or files, or have the executor accept its connection, and from ABI 6 can't signal it; without Landlock nothing starts; a hostname still resolves inside the sandbox | tests with two runs at once, in the executor image, with all restrictions and with ABI 1's only; a test with Landlock reported missing (AW3); the first test repeated on the owner's nodes (AW5) |
| G14 The executor refuses another user ID, a malformed or oversized message and another protocol version | tests against the socket; a fuzz test of the decoder (AW3) |
| G15 A run over the limit waits, starts when a slot frees with its full timeout, and is refused after 60 seconds or at the elevation's expiry with no STS call made; parallel runs under one elevation are all cut by "End now" | integration tests with a stub CLI and a fake STS (AW4) |
| G16 The Terraform module gives the base identity nothing but assuming the human roles, each human role a trust policy with that human's source identity and the boundary, and puts no secret in its state | `terraform validate` and `terraform test` with a mocked provider, in CI (AW5) |

## 8. Chunks

| Chunk | Scope | Done when |
|---|---|---|
| **AW1** | The version pin, the generator, the table, the reviewed lists of D6, D7 and D8, the CI check and canaries | G10 |
| **AW2** | `internal/awstarget`: the parser, digest, display and redaction; the `aws` block in config; `type: "aws"` in `list_targets`; both messages | G1, G3 (unit), G5 |
| **AW3** | `internal/awsexec` and the executor image: protocol and caller check, environment, Landlock, stdin as a file, cuts | G2, G3, G4 (executor), G7, G13, G14 |
| **AW4** | The STS client, the runner, the queue, the output check, audit; wiring into the decision point, MCP and CLI | G4, G6, G8, G15 |
| **AW5** | The chart, the explicit ServiceAccount token volume, releasing and signing the second image, `deploy/aws-target/`, `docs/setup/aws.md`, the dated notes in other docs, the manual check | G9, G11, G13 (the owner's nodes), G16 |
| **AW6** | The `s3` commands of OD5 | G12 |

Ordering notes: M15 is run on a real account before AW4, and before the
doc is approved if possible, since D2 rests on it. *Revised 2026-12-30*:
M20 isn't waited for (OD10). AW1 comes first: the parser is only as good
as its table. AW2 and AW3 can go in parallel.
Nothing reaches AWS before AW4.

## 9. Risks and open questions

- **Two parsers** (D5) is the main weakness against docs/04, where there
  is one. Strictness and G2 are the answer. What would reopen it: an
  accepted command that the CLI reads differently.
- **The CLI's own changes.** An update could give an existing argument a
  new way to read a file, as `@=` did for shorthand (M6). The generator
  sees new arguments, not new behaviour; G3's marker file is the check
  for that.
- **A crashing executor takes the pod out of service**, since a pod is
  ready only when all its containers are. That fails closed, but it
  stops every target. A deployment without AWS targets has no executor.
- **Elevations are as wide as the role.** Limiting one to a few actions
  with an STS session policy would fit D2, but the agent would have to
  ask for the permissions and the approver would have to read them. Left
  for later, together with handing out credentials (OD1).
- **Agents will hit refusals**, mostly for abbreviations, `file://` and
  the CLI's own commands. Each refusal has to say what to write instead,
  and the MCP tool's description has to say it up front.
- **Landlock has to be enabled on the node**, not only new enough, and
  the seccomp profile has to allow it. Docker's default does (M18). The
  owner's nodes have it (read on each, 2026-12-30). A node without it
  can't run AWS targets.
- **Commands run at the same time have no order.** An agent whose command
  depends on another has to wait for its result; the tool description
  says so.
- **Not measured**: the aarch64 build (it is published for this version,
  but wasn't run), and what needs a real account and is left:
  M15's federation route, M17, and M20, which the owner settled with OD10.

## 10. How it was implemented (YYYY-MM-DD)

### AW1 (2026-12-29)

- `internal/awstarget/table`: `Load` returns the embedded table: every
  modelled command and waiter, with each argument's type, value count,
  path class and secrets. Its `README.md` says how a CLI version is
  taken in. Nothing imports the package yet.
- `internal/awstarget/table/gen` generates it from the official zip: the
  CLI's command list and the service models. Four reviewed lists settle
  what those don't: 172 entries for arguments, 388 for operations, 265
  for names in results and 332 for names in requests. An entry that no
  longer matches anything is an error too.
- **The version was taken in with `gen -pin`**, which checked AWS's
  signature on both builds and that both have the same commands and
  models. The table is generated from the x86_64 build.
- **The gate** is `scripts/gates.sh aws-table`. It downloads the pinned
  build (80 MB; *2026-12-30*: in CI it is kept on the runners' shared
  volume, for this gate and the executor image, docs/01 D18), checks its
  hash and compares the content of the table,
  not the compressed file. Its four canaries each take one entry out of
  a reviewed list, which looks to the generator like a CLI update that
  brought something new (G10).
- The compressed table's diff shows nothing, so the generator prints the
  commands and arguments that changed. It goes in the pull request.
- **Refused arguments**: `ec2 get-password-data --priv-launch-key` (reads
  a private key from a file; the password still comes back encrypted
  without it), `iot create-certificate-from-csr --certificate-pem-outfile`
  (changes the mode of the file it writes; the certificate is in the
  output anyway) and the `--monitor-*` flags of three `ecs` commands
  (they redraw a terminal).
- M19's comparison with the real parser was run once, by hand. AW3's
  corpus test (G2) is the repeatable check.

### AW2 (2026-12-29)

- `internal/awstarget`: `Parse` checks the arguments and stdin (D5–D7) and
  returns the request with its digest, display and redaction (D8).
- **Nyyrikki doesn't start with an AWS target yet.** Nothing could run its
  requests, and an approver would be asked for nothing. AW4 removes that
  check (`refuseAWS` in `internal/server`) when it adds the runner. Until
  then no knob of §5.4 has a consumer in a running Nyyrikki.
- **Brought forward from AW4**: the decision point fills in the account and
  role of both messages, and `internal/mcpserver` reads an AWS target's
  arguments with `Parse`. AW4 still has the tool descriptions and the
  CLI's usage text: agents shouldn't read about a target type that can't
  run.
- **`Identity.User` is the role's ARN**, so the digest, the `Grant` and the
  audit record all name the exact role. The message shows its name.
- **Redaction hides more than D8 asks** where the CLI picks the member a
  value belongs to: a value without a key is replaced if the argument has
  any secret member. JSON is redacted in place, so the approver sees the
  agent's own formatting, order and repeated keys.
- **What will run is shown (OD9)** for the names of class `code` in
  `table/reviewed/secrets.txt`, from `ssm:Parameters` to EC2 user data,
  which runs at boot. Still hidden: `lambda --zip-file`, which is binary;
  a Spark or Hive job's arguments and settings; the scripts of
  `backup-external`, whose parameters aren't marked on their own; and
  `ec2 modify-instance-attribute --user-data`, where the marked field is
  only called `Value`.
- **`shorthand.go` is the CLI's shorthand parser**, keys only. On 60,000
  random values it read the same keys as CLI 2.44.9's. Matching patterns
  instead missed keys twice in review, because the CLI can go back to a
  comma inside a quoted value.
- Two tests hold for the whole table, so a CLI update can break them: no
  command's flag is a prefix of a global option, which the CLI would read
  first, and no argument that takes bare values for a member (elb,
  workspaces, firehose) has a secret in it.
- 18 command lines, accepted and refused, were run through the real CLI by
  hand and read the same way. One value it refused passes the parser: its
  syntax was wrong, which D5 doesn't check. G2 is still AW3's.

### AW3 (2026-12-30)

- `internal/awsexec` has both ends: `Client` for AW4's runner, and the
  executor, `nyyrikkid aws-executor`. Its image is the target
  `aws-executor` of the `Dockerfile`: the pinned CLI in `/opt/aws-cli`, on
  distroless `base`, as user 65533. The generator's `-unpack` fetches the
  build and checks its hash. Releasing and signing the image is AW5's.
- **The executor finds out by itself whether it can run anything**: it asks
  the CLI for its version, in the sandbox, at the start and again until it
  succeeds, and tells the client in its hello. Without Landlock it keeps
  answering `sandbox_unavailable` instead of exiting, which would take the
  pod, and every other target, out of service (§9).
- **The child confines itself**: `nyyrikkid` starts itself as
  `aws-sandbox`, restricts its thread and then becomes the CLI. Over a pipe
  that closes when the CLI starts, it says that it is confined, or why it
  couldn't be. A child that ends without a word, killed for memory for
  example, is `sandbox_unavailable` too and not a finished command. Only a
  kill in the instant between that message and the CLI's start would be
  taken for the CLI's own end, with exit code 137.
- **An exit code means the output is complete.** The executor copies the
  output until its end, however slow the client is. If the run's deadline
  comes first, the result is `executor_deadline`, even if the CLI had
  ended. A client that takes nothing can't hold up the end of a run.
- **More than D13 asks**: no core dumps, which would hold the session; no
  listening on TCP ports (ABI 4); no abstract Unix sockets (ABI 6).
  Landlock's TCP rule doesn't cover MPTCP, so the second isn't relied on.
  The core limit is 1 and not 0, because Linux ignores 0 when the node
  pipes dumps to a program, as `systemd-coredump` does. Two cases are left:
  a node that sends dumps to a socket (possible from Linux 6.16) ignores
  both, and a container that starts with a hard limit of 0 keeps it, since
  the executor's user can't raise it. The dump then goes to what the node's
  root chose, and root can read the session anyway.
- **D4's environment has `LANG=C.UTF-8` too**, so that the CLI reads its
  arguments as UTF-8.
- **A cut kills the process group** (D10). A program that left it, with
  `setsid`, would survive until the container restarts, still confined.
  None of the allowed commands starts a program (M19).
- **The arguments are limited by the kernel too**: together with the
  environment, to a quarter of the stack limit, usually 2 MiB. That is
  slightly less than 256 arguments of 8 KiB. A longer list ends in
  `executor_start_failed`.
- **The executor's limit on runs is Nyyrikki's** (D15): it has none itself.
- `scripts/aws-executor-test.sh` runs the tests in the image, with the real
  CLI and a fake AWS, and CI's `aws-executor` job runs the script. G2: 20
  commands, each compared by the command the CLI names in its
  `User-Agent`, the operation and the values it sends. G3: 15 ways of
  naming a file, each tried without Landlock and without the parser; 7 of
  them do send the file when neither is there. **The job needs Landlock on
  the runner**, and fails without it.

### AW4 (2026-12-30)

- `internal/awstarget` has the STS client (`sts.go`) and the runner
  (`runner.go`), dispatched and wired as the other types are.
- **The STS client takes nothing from the environment**: region,
  credential and HTTP client are set in the code, so `AWS_ENDPOINT_URL_STS`
  or a proxy setting can't send a token elsewhere. It follows no redirect.
  Sessions aren't reused, the base role's included: with federation a run
  makes two STS calls.
- **The order of a run**: the grant and role are checked, a slot is taken,
  the time limit starts, the session is made, `run_started` is written, the
  CLI starts. A failure up to there, or one where the executor says that it
  didn't start the CLI, is audited as `dependency_failed` (`decision` when
  what covered the run ended) and the agent is told that nothing was run.
- **An executor that can't be reached or stops answering** gives
  `executor_unavailable` and "may have run", audited as `run_finished` with
  exit code -1: from the outside, the two look the same. So does an
  executor that is stopped during a run; it answers `executor_deadline`,
  which counts as the run's time limit only within a second of it.
- **D9 searches all of the output**, also what the limit drops, so a token
  that the limit cuts in two is found. The end of a cut run isn't covered:
  its output can end in the first part of a token.
- STS's failures are `credentials_unavailable`, `sts_denied`,
  `sts_unavailable` and `sts_mismatch`. AWS's text is in Nyyrikki's log,
  without the credentials that were sent.
- The tests use a fake STS and a fake executor that has its own copy of the
  protocol. The real executor is tested in AW3's tests; the two together
  first run in AW5's.

### AW5, the chart and the release (2026-12-30)

- AW5 comes in two pull requests. This one has the chart, the release and
  the notes in other docs; the Terraform module, `docs/setup/aws.md` and
  the manual check follow.
- **A target in the chart's values** has `accountID`, `regions`, `roleARN`
  and either `baseRoleARN` or `secretName`. The paths, the socket and the
  token's audience are the chart's. An account ID without quotes doesn't
  render: YAML would make a number of it.
- **G9**: the chart test renders all 63 combinations of the six kinds of
  target. The e2e has an AWS target of each kind next to the others, and
  reads the executor's mounts from the node's kernel.
- **The executor has no probe.** It answers why it can't run a command
  (AW3), and a failing probe would take the other targets down with it.
- **Its memory limit** is 1 GiB for four runs at once, whose files count
  towards it. Raise it together with `aws.maxConcurrent`.
- **The runner and the real executor** first ran together in
  `TestRunnerDeployed`, part of `scripts/aws-executor-test.sh`: a run
  through a fake STS, and a cut.
- **A run may have 1024 files open.** The first e2e run found an executor
  that was never ready: the pod's limit was about a billion, and a program
  the CLI starts closes every possible file first, which took longer than
  the version check's 60 seconds. The sandbox now lowers the limit, the
  container test starts the executor with that high one, and a version
  check that times out is in the log, which it wasn't.

### AW5, setting AWS up (2026-12-30)

- **The module's shape**: one instance for each account and base, with a
  map of humans. Federation can use an OIDC provider that exists, since an
  account can have one for an issuer. CloudTrail isn't in the module but
  in `docs/setup/aws.md`: most accounts have a trail, and data events cost
  money.
- **The boundary is an allowlist** for the services that give out access,
  where §5.5 says "denies": it allows everything but them, and then their
  reads. An action AWS adds to one of them isn't allowed until someone
  adds it. Making other sessions is denied outright as well: AWS doesn't
  apply a boundary's missing permission when another role's trust policy
  names a session of this one, or allows everyone with an
  `aws:PrincipalArn` condition on this role (AWS documentation,
  "Permissions boundaries for IAM entities" and "Principal").
- **It covers more than §5.5 says**: also writes to IAM Identity Center,
  IAM Roles Anywhere, IAM's delegations to other parties (CODA) and the
  account's own settings, among them the root user's address; every STS
  action that returns credentials or a token; and the tokens of AWS
  Sign-In and Identity Center's OAuth service (review of #113). They give
  out access as IAM does. From services that do something else as well, it
  denies many of the actions that return another identity's session, such
  as `s3:GetDataAccess`. Those are chosen from D7's list and AWS's service
  reference, as of 2026-12-30, and new ones have to be added by hand.
- **CloudFormation changes are blocked by default** (OD11).
- **The IAM user can assume the roles only with its key itself** (review
  of #113). Whoever copied the key can call `sts:GetSessionToken`, which
  no policy can deny, for a session of up to 36 hours. Without this, that
  session could still assume the roles after the key was deleted.
- **Consequence**: a service that needs a service-linked role fails until
  someone makes the role with their own login, and so does a stack that
  creates a role, if CloudFormation is allowed at all.
- **G16**: `scripts/aws-target-test.sh` in its own workflow, on changes to
  the module, with planted mistakes that the tests have to find. The
  mock shows what the policies say, not that AWS reads them that way: that
  is the manual check's part.
- **Still open**: the manual check on a real account (G11, G13 on the
  owner's nodes, M15's federation route, M17). With an access key, also
  that a `GetSessionToken` session of the IAM user can't assume the roles.

### AW6 (2026-12-31)

- **`s3 ls`, `cp`, `mv` and `rm`** are in the table, from the CLI's index
  like everything else. The models say nothing about them, so each of
  their arguments is in `reviewed/arguments.txt`, and one that isn't fails
  the generator.
- **A path** must start with `s3://`, in lower case: the CLI takes anything
  else for a local one. `ls` would also take `BUCKET/KEY`, which is refused
  for the same reason. `-` is only for `cp`, on one side, and not with
  `--recursive`.
- **Both paths must stand next to each other**, as the CLI's own parser
  wants, and not after a flag that could take them as its values.
- **Stdin is what `cp -` uploads.** No flag of these commands can read it.
- **Refused arguments**: the four `--sse-c*` ones, because a customer key
  would be on the command line, where `s3api` hides it or takes it from
  stdin; and `--follow-symlinks`, `--no-follow-symlinks` and
  `--case-conflict`, which are only for local files. `--source-region` must
  be one of the target's regions, as `--region` must.
- **Redaction**: `--tags KEY VALUE` hides the value if the key sounds
  secret, as a map does.
- **G12**: a test per rule, and 12 commands run by the pinned CLI in its
  sandbox against a fake S3, which compares the requests it gets. The
  marker file test of G3 has two ways for `aws s3`: a local path, and
  shorthand in `--metadata`. Both do send the file when nothing guards it.

## 11. Post-implementation review (YYYY-MM-DD)
