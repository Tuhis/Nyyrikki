# The table of AWS CLI commands

Which `aws` commands and arguments an AWS target accepts, and which of
their values are paths or secrets ([docs/11](../../../docs/11-aws-target.md)
D5–D8, D12). It is generated from one official build of the AWS CLI:

| File | What |
|---|---|
| `pin.txt` | the CLI version, and the SHA-256 of its two Linux builds |
| `reviewed/*.txt` | decisions by people, where the build's own data doesn't settle something. Each file explains its format |
| `table.json.gz` | the result. Never edited by hand |
| `gen/` | the generator |

`scripts/gates.sh aws-table` fails if the table isn't what the pinned
build and the lists make, or if the build has something that isn't in the
lists.

## Taking in a new CLI version

1. `go run ./internal/awstarget/table/gen -pin VERSION` downloads both
   builds, checks AWS's signature on each, pins them and generates the
   table. It then lists whatever nobody has reviewed yet.
2. Review each line it prints and add an entry to a list:
   - **an argument the CLI added or changed**: read its code in the
     [CLI's source](https://github.com/aws/aws-cli) at the version's tag.
     Does it open a file, or run another program? Does it read JSON or
     `key=value` out of a string? Then its class is `fields`.
   - **an operation that may return a credential**: does its result still
     work after the approval, without Nyyrikki? `operations.txt` says when
     to refuse. If the name holds no such credential in any operation that
     returns that structure, it goes in `outputs.txt` instead. Read the
     descriptions of new operations too: a credential called `id` or `url`
     isn't found.
   - **a name in the results of other operations than reviewed**: does its
     reason in `outputs.txt` hold for the added operations too? Then copy
     the new set the generator prints. If not, refuse those operations.
   - **a secret-sounding name**: is the value itself secret, or does it
     only name one?
   - **an operation replaced by the CLI's own code**: refuse it, unless the
     code does no more than the operation.
   - **a new parameter the models mark as sensitive**: the generator
     doesn't ask, and it is hidden. If it holds the code or commands that
     will run, `secrets.txt` can show it with the class `code`.
   - **code in other operations or with other fields than reviewed**: does
     the parameter hold what will run there too, and is no new field below
     it a secret? Then copy the new set.
   When in doubt, refuse or hide.
3. Look for new code under old names, which the generator can't always see:
   in `awscli/customizations`, a new handler for `building-command-table`
   or `building-argument-table`, or a new `ServiceOperation` or
   `CLIOperationCaller` subclass. Compare `awscli/shorthand.py`
   with `internal/awstarget/shorthand.go`. Compare `_OLD_LIST_CASES` in
   `awscli/argprocess.py` and the options in `awscli/data/cli.json` with
   the lists in `internal/awstarget/request_test.go`. For the `aws s3`
   commands, compare `awscli/customizations/s3/subcommands.py`: the generator
   sees a new argument, but not a new kind of path.
4. Run step 1's command again without `-pin VERSION`. It reports which
   commands and arguments changed; put that in the pull request, because
   the table's own diff shows nothing.

If AWS replaces its signing key, `gen/aws-cli-team.asc` and the
fingerprint in `gen/main.go` come from the CLI's installation guide.

The names in the table come from the AWS CLI and its service models:
Copyright Amazon.com, Inc. or its affiliates, under the
[Apache License 2.0](https://github.com/aws/aws-cli/blob/v2/LICENSE.txt).
