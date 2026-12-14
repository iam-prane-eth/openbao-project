FROM golang:1.25 AS builder

WORKDIR /app

COPY go.* ./

RUN go mod download

COPY . ./

RUN go build -o openbao .

FROM ubuntu:22.04

RUN groupadd --gid 65532 nonroot \
    && useradd --uid 65532 --gid 65532 --shell /usr/sbin/nologin --create-home nonroot

COPY --from=builder /app/openbao /openbao
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

USER 65532:65532

CMD ["/openbao"]
