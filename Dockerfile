# SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
# SPDX-License-Identifier: AGPL-3.0-only
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# The version of a release: docker build --build-arg VERSION=$(git describe --tags) .
# Without it the binaries call themselves a development build.
ARG VERSION=
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-X bitstort/internal/version.Version=${VERSION}" -o /out/bitstortd ./cmd/bitstortd && \
    CGO_ENABLED=0 go build -trimpath -ldflags "-X bitstort/internal/version.Version=${VERSION}" -o /out/bitstort ./cmd/bitstort

FROM alpine:3.21
RUN adduser -D -H -u 10001 bitstort && mkdir /data && chown bitstort /data
COPY --from=build /out/bitstortd /out/bitstort /usr/local/bin/
USER bitstort
ENV BITSTORT_DATA_DIR=/data BITSTORT_LISTEN=:8080
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["bitstortd"]
CMD ["serve"]
