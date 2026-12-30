#!/usr/bin/env bash
# Checks, on a real AWS account, what docs/11 D2 rests on (M15, M16, the
# access-key route): a base identity that may only assume one role gets a
# 15-minute session of it, the source identity is enforced by the role's
# trust policy, and CloudTrail shows the human and the run.
#
#   dev/aws-identity-check.sh ACCOUNT_ID [REGION]
#
# Use an account that isn't production. It runs with your own aws login,
# which needs to manage IAM users and roles and call
# cloudtrail:LookupEvents. It creates one IAM user with an access key and
# one role with no permissions, named nyyrikki-check-<random>, and deletes
# them before it waits for CloudTrail, or when it stops for any reason.
# The keys are kept in memory and never printed. Needs aws (v2) and jq.
#
# Exit status: 0 everything held, 1 something didn't or couldn't be
# checked, 2 usage. CloudTrail can take 15 minutes; CLOUDTRAIL_WAIT
# (seconds, default 1200) limits the wait.
set -euo pipefail

usage() { echo "usage: $0 ACCOUNT_ID [REGION]" >&2; exit 2; }
[ $# -ge 1 ] && [ $# -le 2 ] || usage
account=$1 region=${2:-us-east-1}
[[ $account =~ ^[0-9]{12}$ ]] || usage
[[ $region =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ]] || usage
wait_s=${CLOUDTRAIL_WAIT:-1200}
poll_s=${CHECK_POLL:-20}
[[ $wait_s =~ ^[0-9]+$ && $poll_s =~ ^[0-9]+$ ]] || usage
for tool in aws jq od; do
  command -v "$tool" >/dev/null || { echo "$tool is not installed" >&2; exit 1; }
done
export AWS_PAGER="" AWS_REGION=$region AWS_DEFAULT_REGION=$region AWS_STS_REGIONAL_ENDPOINTS=regional

ok() { echo "ok    $*"; }
fail() { echo "FAIL  $*" >&2; exit 1; }

got=$(aws sts get-caller-identity --query Account --output text)
[ "$got" = "$account" ] || fail "your aws login is for account $got, not $account; nothing was created"

rand=$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
name=nyyrikki-check-$rand
human=check-human-$rand
session=nyyrikki-run-$rand
user_arn=arn:aws:iam::$account:user/$name
role_arn=arn:aws:iam::$account:role/$name
key_id="" user_made=false role_made=false cleaned=false

# del CMD...: a delete that is fine if the thing is already gone.
del() {
  local err
  err=$("$@" 2>&1 >/dev/null) || [[ $err == *NoSuchEntity* ]] || { echo "      $err" >&2; return 1; }
}
cleanup() {
  $cleaned && return 0
  local bad=false k keys
  if $user_made; then
    # From IAM, not only from key_id: the script may have stopped between
    # the key's creation and reading the answer.
    keys=$(aws iam list-access-keys --user-name "$name" --query 'AccessKeyMetadata[].AccessKeyId' --output text 2>/dev/null) || keys=$key_id
    for k in $keys; do
      [ "$k" = None ] || del aws iam delete-access-key --user-name "$name" --access-key-id "$k" || bad=true
    done
    del aws iam delete-user-policy --user-name "$name" --policy-name assume || bad=true
    del aws iam delete-user --user-name "$name" || bad=true
  fi
  if $role_made; then del aws iam delete-role --role-name "$name" || bad=true; fi
  if $bad; then
    echo "FAIL  clean-up is incomplete: delete the IAM user and role named $name by hand" >&2
    return 1
  fi
  cleaned=true
  if $user_made || $role_made; then ok "deleted the IAM user and role $name"; fi
}
on_exit() {
  local status=$?
  trap - EXIT
  trap '' INT TERM HUP
  cleanup || status=1
  exit "$status"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

echo "Creating the IAM user and role $name in account $account"
# Set before each create: an interrupted create may still have happened.
user_made=true
aws iam create-user --user-name "$name" >/dev/null
trust=$(jq -nc --arg u "$user_arn" --arg h "$human" '{Version:"2012-10-17",Statement:[{
  Effect:"Allow",Principal:{AWS:$u},Action:["sts:AssumeRole","sts:SetSourceIdentity"],
  Condition:{StringEquals:{"sts:SourceIdentity":$h}}}]}')
role_made=true
# IAM refuses a trust policy that names a user it can't see yet.
for try in 1 2 3 4 5 6 7 8 9 10; do
  if err=$(aws iam create-role --role-name "$name" --assume-role-policy-document "$trust" 2>&1 >/dev/null); then break; fi
  [[ $err == *MalformedPolicyDocument* && $try -lt 10 ]] || fail "creating the role: $err"
  sleep 3
done
aws iam put-user-policy --user-name "$name" --policy-name assume --policy-document "$(jq -nc --arg r "$role_arn" \
  '{Version:"2012-10-17",Statement:[{Effect:"Allow",Action:["sts:AssumeRole","sts:SetSourceIdentity"],Resource:$r}]}')"
key=$(aws iam create-access-key --user-name "$name" --output json)
key_id=$(jq -r .AccessKey.AccessKeyId <<<"$key")
key_secret=$(jq -r .AccessKey.SecretAccessKey <<<"$key")
unset key

# as ID SECRET TOKEN CMD...: runs CMD with these credentials and no others.
# They go through a subshell's environment, so no process's arguments
# hold a secret.
as() (
  unset AWS_PROFILE AWS_DEFAULT_PROFILE AWS_SESSION_TOKEN
  export AWS_ACCESS_KEY_ID=$1 AWS_SECRET_ACCESS_KEY=$2
  [ -z "$3" ] || export AWS_SESSION_TOKEN=$3
  shift 3
  "$@"
)
assume() {
  as "$key_id" "$key_secret" "" aws sts assume-role --role-arn "$role_arn" \
    --role-session-name "$session" --duration-seconds 900 --output json "$@"
}

# New keys and policies take a while to reach STS.
answer=""
for try in $(seq 1 30); do
  if answer=$(assume --source-identity "$human" 2>/dev/null); then break; fi
  answer=""
  sleep 3
done
[ -n "$answer" ] || fail "the base identity couldn't assume the role within 90 seconds: $(assume --source-identity "$human" 2>&1 >/dev/null | tail -1)"
want=arn:aws:sts::$account:assumed-role/$name/$session
[ "$(jq -r .AssumedRoleUser.Arn <<<"$answer")" = "$want" ] || fail "STS answered with another role than $want"
[ "$(jq -r .SourceIdentity <<<"$answer")" = "$human" ] || fail "STS didn't return the source identity"
ok "a 15-minute session of the role, with the source identity"

# must_refuse WHAT ARGS...: only meaningful now that the same call is
# known to work.
must_refuse() {
  local what=$1 err
  shift
  if err=$(assume "$@" 2>&1 >/dev/null); then fail "the role could be assumed with $what"; fi
  [[ $err == *AccessDenied* ]] || fail "assuming the role with $what failed for another reason: $err"
  ok "refused with $what"
}
must_refuse "no source identity"
must_refuse "another source identity" --source-identity "someone-else-$rand"

seen=$(as "$(jq -r .Credentials.AccessKeyId <<<"$answer")" "$(jq -r .Credentials.SecretAccessKey <<<"$answer")" \
  "$(jq -r .Credentials.SessionToken <<<"$answer")" aws sts get-caller-identity --query Arn --output text)
unset answer key_secret
[ "$seen" = "$want" ] || fail "a call with the session ran as $seen"
ok "a call with the session runs as $want"

cleanup || exit 1

echo "Waiting up to $((wait_s / 60)) minutes for CloudTrail (stopping now is safe: nothing is left)"
deadline=$((SECONDS + wait_s))
while :; do
  events=$(aws cloudtrail lookup-events --max-results 50 --output json \
    --lookup-attributes "AttributeKey=Username,AttributeValue=$session")
  found=$(jq -c --arg s "$want" '[.Events[]?.CloudTrailEvent | fromjson
    | select(.eventName == "GetCallerIdentity" and .userIdentity.arn == $s)][0] // empty' <<<"$events")
  if [ -n "$found" ]; then
    [ "$(jq -r '.userIdentity.sessionContext.sourceIdentity // ""' <<<"$found")" = "$human" ] ||
      fail "CloudTrail has the call, but not the source identity"
    ok "CloudTrail shows the role, the human ($human) and the run ($session)"
    break
  fi
  [ "$SECONDS" -lt "$deadline" ] || fail "the call isn't in CloudTrail after $wait_s seconds; not checked"
  sleep "$poll_s"
done
echo "All checks passed."
