# Stock `age` and `age-keygen` (the reference implementation, built from
# source), for the test stack's audit archive (docker-compose.test.yml:
# archive-keygen and age-tools). The archive encrypts to post-quantum age
# recipients and must be readable by the stock tool: the end-to-end test
# decrypts an archived object with this one. Test fixture only.
#
# Base image pinned by digest, as in the main Dockerfile. The age release is
# pinned by tag; Go's module checksum database verifies what is built.
FROM golang:1.27@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
ENV CGO_ENABLED=0 GOBIN=/out
RUN go install filippo.io/age/cmd/age@v1.4.0 filippo.io/age/cmd/age-keygen@v1.4.0

FROM scratch
COPY --from=build /out/age /out/age-keygen /usr/local/bin/
