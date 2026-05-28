# local-kms

A small, focused re-implementation of the AWS KMS API for local development
and integration testing. Point any AWS KMS client at it and it will speak the
same JSON-1.1 wire protocol as the real service.

Built because LocalStack's KMS implementation has long-standing correctness
bugs that block real testing of sign/verify and envelope-encryption flows.
This is deliberately a much narrower service: no IAM, no grants, no key
policies, no SigV4 validation — just the crypto.

## What it supports

**Operations**

- `CreateKey`, `DescribeKey`, `ListKeys`
- `CreateAlias`, `UpdateAlias`, `DeleteAlias`, `ListAliases`
- `Encrypt`, `Decrypt`
- `GenerateDataKey`, `GenerateDataKeyWithoutPlaintext`
- `Sign`, `Verify`
- `GetPublicKey`

**Key types**

| KeySpec           | Usage           | Algorithms                                                                                 |
| ----------------- | --------------- | ------------------------------------------------------------------------------------------ |
| `SYMMETRIC_DEFAULT` | `ENCRYPT_DECRYPT` | AES-256-GCM (with encryption-context bound as AAD)                                       |
| `RSA_2048/3072/4096` | `ENCRYPT_DECRYPT` or `SIGN_VERIFY` | `RSAES_OAEP_SHA_1`, `RSAES_OAEP_SHA_256`, `RSASSA_PSS_SHA_256/384/512`, `RSASSA_PKCS1_V1_5_SHA_256/384/512` |
| `ECC_NIST_P256/384/521` | `SIGN_VERIFY` | `ECDSA_SHA_256/384/512` (DER-encoded signatures, matching AWS) |

Key identifiers, ARNs, alias names, and alias ARNs are all accepted wherever
the AWS API takes a `KeyId`.

## Quick start

```sh
docker compose up --build
```

The service listens on `http://localhost:8080`. Three example keys are seeded
from `seed/example.yaml`:

| Alias                       | KeySpec              | Usage             |
| --------------------------- | -------------------- | ----------------- |
| `alias/example-symmetric`   | `SYMMETRIC_DEFAULT`  | `ENCRYPT_DECRYPT` |
| `alias/example-rsa`         | `RSA_2048`           | `SIGN_VERIFY`     |
| `alias/example-ecdsa`       | `ECC_NIST_P256`      | `SIGN_VERIFY`     |

Health check: `curl http://localhost:8080/health`.

## Pointing an SDK at it

### AWS SDK for Java v2

```java
var kms = KmsClient.builder()
    .endpointOverride(URI.create("http://localhost:8080"))
    .region(Region.US_EAST_1)
    .credentialsProvider(StaticCredentialsProvider.create(
        AwsBasicCredentials.create("test", "test")))
    .build();

var resp = kms.sign(SignRequest.builder()
    .keyId("alias/example-rsa")
    .messageType(MessageType.RAW)
    .signingAlgorithm(SigningAlgorithmSpec.RSASSA_PSS_SHA_256)
    .message(SdkBytes.fromUtf8String("hello"))
    .build());
```

### AWS SDK for Go v2

```go
cfg, _ := config.LoadDefaultConfig(ctx,
    config.WithRegion("us-east-1"),
    config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider("test", "test", "")),
)
client := kms.NewFromConfig(cfg, func(o *kms.Options) {
    o.BaseEndpoint = aws.String("http://localhost:8080")
})

out, err := client.Encrypt(ctx, &kms.EncryptInput{
    KeyId:     aws.String("alias/example-symmetric"),
    Plaintext: []byte("hello"),
})
```

The static credentials are required by the SDK but the service ignores them —
there is no SigV4 verification.

### AWS CLI

```sh
aws --endpoint-url http://localhost:8080 \
    --region us-east-1 \
    kms list-aliases
```

## Seeding your own keys

Mount a directory containing `seed.yaml` and key files at `/config`. The seed
file describes each key with a stable `keyId` and any aliases. File paths are
resolved relative to the seed file's directory.

```yaml
keys:
  - keyId: 11111111-1111-1111-1111-111111111111
    description: Tenant-A signing key
    aliases: [alias/tenant-a-signer]
    keyUsage: SIGN_VERIFY
    privateKeyFile: tenant-a.pem        # PKCS#8, PKCS#1, or SEC1 PEM

  - keyId: 22222222-2222-2222-2222-222222222222
    aliases: [alias/tenant-a-kek]
    keyUsage: ENCRYPT_DECRYPT
    keySpec: SYMMETRIC_DEFAULT
    keyMaterialFile: tenant-a-aes.bin   # exactly 32 raw bytes
```

`keySpec` is optional for asymmetric keys — it is derived from the PEM file.

Seeded keys are written to the data directory on first boot, so subsequent
restarts use the persisted copy. Re-running seed against a non-empty data
directory is a no-op for keys that already exist.

## Configuration

| Env var               | Default                 | Notes                                       |
| --------------------- | ----------------------- | ------------------------------------------- |
| `LOCAL_KMS_LISTEN`    | `:8080`                 | HTTP listen address                         |
| `LOCAL_KMS_DATA_DIR`  | `/data`                 | Persisted keys and alias mappings           |
| `LOCAL_KMS_SEED`      | `/config/seed.yaml`     | Optional; missing file is fine              |
| `LOCAL_KMS_REGION`    | `us-east-1`             | Used only to construct ARNs                 |
| `LOCAL_KMS_ACCOUNT`   | `000000000000`          | Used only to construct ARNs                 |

## Data layout

```
<data-dir>/
  keys/
    <key-id>.json          # metadata
    <key-id>.material      # raw bytes (symmetric)
    <key-id>.pem           # PKCS#8 private key (asymmetric)
  aliases.json             # alias -> keyId map
```

Mount this directory as a Docker volume to persist across restarts. The
example `docker-compose.yml` mounts `./data` for this purpose.

## Ciphertext blob format

The opaque `CiphertextBlob` returned by `Encrypt` is a versioned, self-
describing payload that embeds the `KeyId`, so `Decrypt` does not require a
`KeyId` argument — the same behaviour as real KMS. For symmetric ciphertexts
the encryption context is bound as additional authenticated data, so a
decrypt with a different context fails closed.

## Development

```sh
go test ./...        # unit + roundtrip tests
go build ./...
go run ./cmd/local-kms
```

A non-Docker run uses `./data` and `./config/seed.yaml` by default if you
override the env vars accordingly.

## CI / publishing

Two workflows live in `.github/workflows/`:

- `test.yml` runs `go vet`, `go build`, and `go test -race` on every pull
  request and on pushes to `main`.
- `release.yml` runs on merges to `main`. It re-runs the test suite, then
  builds a multi-arch (`linux/amd64`, `linux/arm64`) image with Buildx and
  pushes it to Docker Hub as `georgemc/local-kms:latest` plus a
  `sha-<short-sha>` tag for traceability.

The release workflow needs two repository secrets:

- `DOCKERHUB_USERNAME` — the Docker Hub account that owns the image
- `DOCKERHUB_TOKEN` — a Docker Hub access token with write scope

Pull the published image with:

```sh
docker pull georgemc/local-kms:latest
```

## Limitations

This is a development tool. It is **not** a drop-in security-equivalent of
AWS KMS.

- No SigV4 validation; any credentials are accepted.
- No IAM, key policies, grants, or audit log.
- No key rotation, deletion scheduling, or pending-window semantics.
- No HMAC keys or SM2.
- Symmetric keys are stored as raw bytes on disk; protect the data volume.
