#!/usr/bin/env bash
# Checks the Terraform module for AWS targets (docs/11 G16):
#   scripts/aws-target-test.sh            format, validate and test it
#   scripts/aws-target-test.sh selftest   planted mistakes must fail the tests
#
# The provider is mocked in the tests: this needs no AWS account and calls
# none. It downloads the AWS provider, which the lock file pins. TERRAFORM
# names the program, by default terraform.
set -euo pipefail
cd "$(dirname "$0")/.."
tf=${TERRAFORM:-terraform}
export CHECKPOINT_DISABLE=1 TF_IN_AUTOMATION=1
module=deploy/aws-target
data=$(mktemp -d); trap 'rm -rf "$data"' EXIT
export TF_DATA_DIR=$data/terraform

"$tf" -chdir="$module" init -backend=false -input=false -lockfile=readonly >"$data/init" 2>&1 || { cat "$data/init"; exit 1; }

case ${1:-} in
  "")
    "$tf" -chdir="$module" fmt -check -diff -recursive
    "$tf" -chdir="$module" validate -no-color
    # A key made by Terraform is a secret in its state.
    if grep -nE '"aws_iam_(access_key|user_login_profile|service_specific_credential)"' "$module"/*.tf; then
      echo "the module makes a credential"; exit 1
    fi
    "$tf" -chdir="$module" test -no-color ;;
  selftest)
    # plant NAME MESSAGE SED: the tests must fail on that change, by the
    # assertion with that message.
    plant() {
      local copy=$data/$1
      cp -r "$module" "$copy"
      sed -i "$3" "$copy/main.tf"
      if cmp -s "$module/main.tf" "$copy/main.tf"; then echo "FAIL: $1 changes nothing"; exit 1; fi
      if "$tf" -chdir="$copy" test -no-color -filter=tests/module.tftest.hcl >"$data/$1.out" 2>&1; then echo "FAIL: the tests pass with $1"; exit 1; fi
      # Terraform wraps the message.
      tr -s '\n' ' ' <"$data/$1.out" | grep -F "$2" >/dev/null || { cat "$data/$1.out"; echo "FAIL: $1 failed for another reason"; exit 1; }
      echo "ok: $1"
    }
    plant no-source-identity "only with that human's source identity" 's/"sts:SourceIdentity" = each.key/"aws:PrincipalTag\/x" = each.key/'
    plant any-role "may only assume the humans' roles" 's/Resource = sort(.*/Resource = "*"/'
    plant session-token "only with its key itself" 's/"aws:TokenIssueTime" = "false"/"aws:TokenIssueTime" = "true"/'
    plant no-boundary "must have the boundary" '/permissions_boundary/d'
    plant iam-writes "must leave out the services" 's/"coda-access:\*", "iam:\*", /"coda-access:*", /'
    plant cloudformation "must leave out the services" 's/ ? \[\] : \["cloudformation:\*"\]/ ? [] : []/' ;;
  *) echo "usage: $0 [selftest]" >&2; exit 2 ;;
esac
