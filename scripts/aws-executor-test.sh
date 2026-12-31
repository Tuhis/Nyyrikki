#!/usr/bin/env bash
# Tests of the AWS executor in its image, with the real CLI (docs/11 G2, G3,
# G7, G13, G14): scripts/aws-executor-test.sh IMAGE
#
# The containers have what the chart will give them: no root, no
# capabilities, a read-only root, Docker's default seccomp profile. AWS is a
# fake inside the test; nothing leaves the container.
set -euo pipefail
image=${1:?usage: $0 IMAGE}
work=$(mktemp -d)
name=nyyrikki-aws-executor-test-$$
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker volume rm "$name" >/dev/null 2>&1 || true
  docker rmi "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

CGO_ENABLED=0 go test -c -o "$work/awsexec.test" ./internal/awsexec
CGO_ENABLED=0 go test -c -o "$work/awstarget.test" ./internal/awstarget
# The test binary goes on top of the image, in one that is thrown away.
printf 'FROM %s\nCOPY awsexec.test awstarget.test /\n' "$image" >"$work/Dockerfile"
docker build -q -t "$name" "$work" >/dev/null
hardened=(--read-only --cap-drop ALL --security-opt no-new-privileges)
tests=awsexec # the package whose tests run
tester() { # tester USER [docker options…] -- [test flags…]
  local user=$1 options=(); shift
  while [ "$1" != -- ]; do options+=("$1"); shift; done
  shift
  local status=0
  docker run --rm "${hardened[@]}" --user "$user:$user" --workdir / "${options[@]}" --entrypoint "/$tests.test" "$name" \
    -test.v "$@" >"$work/log" 2>&1 || status=$?
  grep -vE '^=== |^\s*--- PASS' "$work/log" || true
  [ "$status" = 0 ] || return "$status"
}

echo "== the package's tests in the image, with the real CLI"
tester 65533 --network none --tmpfs /tmp:exec,mode=1777 -e NYYRIKKI_TEST_AWS_CLI=/opt/aws-cli -- -test.timeout 10m -test.parallel 4
for t in TestCLIAgrees TestCLIS3 TestCLIReadsNoFile TestSandbox TestCuts; do
  grep -q "^--- PASS: $t " "$work/log" || { echo "$t didn't run"; exit 1; }
done

echo "== an executor in a container of its own"
# The socket's directory is writable for the executor only, as in the chart.
docker volume create "$name" -o type=tmpfs -o device=tmpfs -o o=uid=65533,mode=0755 >/dev/null
# The limit on open files is what some container runtimes give a pod.
docker run -d --name "$name" "${hardened[@]}" --ulimit nofile=1073741816:1073741816 --network none -v "$name:/run/nyyrikki-aws" \
  --tmpfs /run/nyyrikki-aws-runs:uid=65533,mode=0700 "$image" >/dev/null
for user in 65532:ran 65533:executor_unavailable 65531:executor_unavailable; do
  tester "${user%%:*}" --network none -v "$name:/run/nyyrikki-aws:ro" -e NYYRIKKI_TEST_AWS_SOCKET=/run/nyyrikki-aws/executor.sock \
    -e "NYYRIKKI_TEST_AWS_EXPECT=${user#*:}" -- -test.run '^TestDeployed$' || { docker logs "$name"; exit 1; }
  grep -q "^--- PASS: TestDeployed " "$work/log" || { echo "TestDeployed didn't run"; exit 1; }
  echo "user ${user%%:*}: ${user#*:}"
done
echo "== Nyyrikki's runner, with a fake STS, and that executor"
tests=awstarget tester 65532 --network none --tmpfs /tmp:mode=1777 -v "$name:/run/nyyrikki-aws:ro" \
  -e NYYRIKKI_TEST_AWS_SOCKET=/run/nyyrikki-aws/executor.sock -- -test.run '^TestRunnerDeployed$' || { docker logs "$name"; exit 1; }
grep -q "^--- PASS: TestRunnerDeployed " "$work/log" || { echo "TestRunnerDeployed didn't run"; exit 1; }
docker logs "$name"
if docker logs "$name" 2>&1 | grep -q fake-; then echo "a session is in the log"; exit 1; fi
