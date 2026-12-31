# nyyrikkid image (docs/06 D1): one static binary on distroless, non-root,
# with the licence texts of what is compiled into it (docs/09 D3).
# Base images are pinned by digest; Renovate proposes updates.
# The build stage runs on the build host's platform and cross-compiles
# (CGO is off and SQLite is pure Go), so a multi-platform build needs no
# emulation.

# What CI's runners have of this build's downloads (scripts/ci-image.sh): Go
# modules in ci-cache's goproxy, the AWS CLI's zip in ci-awscli. CI replaces
# these stages with build contexts of the same names. Everywhere else, the
# release included, they are empty and the build downloads. Nothing in them
# is trusted. Two, so that building both images compiles nyyrikkid once: a
# context that differs in any file makes every step that mounts it run again.
FROM scratch AS ci-cache
FROM scratch AS ci-awscli

FROM --platform=$BUILDPLATFORM golang:1.27-bookworm@sha256:972b4110ba0f47539a975c31e52c64765e1ff19f2d74469ae4a595c6676e80a5 AS build
WORKDIR /src
# go-licenses, for the licence notices (docs/09 D3). Keep the version equal
# to GO_LICENSES_VERSION in .github/workflows/ci.yml; the CI image job
# checks that they match. Built for the build host: it only runs here.
ARG GO_LICENSES_VERSION=v2.0.1
# Go's own default. CI puts /ci-cache/goproxy in front of it; Go checks each
# module against go.sum or the checksum database, wherever it is from.
ARG GOPROXY=https://proxy.golang.org,direct
RUN --mount=type=bind,from=ci-cache,target=/ci-cache \
  GOBIN=/usr/local/bin go install github.com/google/go-licenses/v2@${GO_LICENSES_VERSION}
COPY go.mod go.sum ./
RUN --mount=type=bind,from=ci-cache,target=/ci-cache \
  go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
# The SSH host setup script, embedded and served as is (docs/07 D16).
COPY deploy/ssh-host/embed.go deploy/ssh-host/nyyrikki-host-setup.sh ./deploy/ssh-host/
COPY LICENSE ./
COPY scripts/save-licenses.sh ./scripts/
ARG VERSION=dev
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOFLAGS=-mod=readonly go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/nyyrikkid ./cmd/nyyrikkid
# The licence texts of every module compiled into nyyrikkid, for the
# target's package set (docs/09 D3, §5.3).
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH GOFLAGS=-mod=readonly scripts/save-licenses.sh ./cmd/nyyrikkid /out/licenses

# The AWS CLI for the executor image (docs/11 D12): the build pinned in
# internal/awstarget/table/pin.txt, whose hash the tool checks. Everything in
# it is AWS's; nothing is added or removed but the installer. A zip from CI's
# cache goes where the tool keeps its downloads: one with another hash is
# downloaded again.
FROM build AS awscli
RUN --mount=type=bind,from=ci-awscli,target=/ci-awscli \
  mkdir -p /root/.cache && cp -r /ci-awscli /root/.cache/nyyrikki-awscli \
  && case $TARGETARCH in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) exit 1 ;; esac \
  && go run ./internal/awstarget/table/gen -unpack /out/awscli -arch "$arch" \
  && cp LICENSE /out/awscli/licenses/aws-cli/LICENSE

# The container that runs the AWS CLI (docs/11 D3), built with
# --target aws-executor. base, not static: the CLI needs glibc. It runs as
# another user than nyyrikkid, which it recognises by its user ID (D14).
FROM gcr.io/distroless/base-debian12:nonroot@sha256:7f0c72cd138b442ae0deeb69c08b1acf5525439ba251a49ad93c320a061567e5 AS aws-executor
COPY --from=awscli /out/awscli/aws-cli /opt/aws-cli
COPY --from=awscli /out/awscli/licenses /usr/share/doc/nyyrikki/licenses
COPY --from=build /out/licenses /usr/share/doc/nyyrikki/licenses
COPY --from=build /out/nyyrikkid /usr/local/bin/nyyrikkid
USER 65533:65533
ENTRYPOINT ["/usr/local/bin/nyyrikkid", "aws-executor"]

# The default target.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/nyyrikkid /usr/local/bin/nyyrikkid
COPY --from=build /out/licenses /usr/share/doc/nyyrikki/licenses
USER 65532:65532
EXPOSE 8443 8081
ENTRYPOINT ["/usr/local/bin/nyyrikkid"]
CMD ["--config", "/etc/nyyrikki/config.yaml"]
