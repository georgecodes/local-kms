FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download || true
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/local-kms ./cmd/local-kms

FROM alpine:3.20
RUN adduser -D -u 10001 kms && mkdir -p /data /config && chown kms:kms /data
USER kms
COPY --from=build /out/local-kms /usr/local/bin/local-kms
ENV LOCAL_KMS_LISTEN=:8080 \
    LOCAL_KMS_DATA_DIR=/data \
    LOCAL_KMS_SEED=/config/seed.yaml \
    LOCAL_KMS_REGION=us-east-1 \
    LOCAL_KMS_ACCOUNT=000000000000
EXPOSE 8080
VOLUME ["/data", "/config"]
ENTRYPOINT ["/usr/local/bin/local-kms"]
