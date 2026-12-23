# bi_pii_tokenizer

A Go service that tokenizes and detokenizes Indian Personally Identifiable Information (PII). Tokens keep the format of the original value. Originals are stored in PostgreSQL encrypted with AES-GCM, with an optional Redis cache.

## Features

- Format-preserving tokens (FPT) for PAN, AADHAAR, MOBILE, PHONE, EMAIL, DL (v4 only), PASSPORT, VOTERID and DATE_OF_BIRTH
- Two API versions sharing one vault and cache: v1 (SHA-256 based) and v4 (FF1 based)
- The same normalized value always returns its existing token, from either version
- Optional role-based permissions (RBAC) with NONE / MASKED / FULL detokenize access
- Audit logging of tokenize and detokenize requests

## Requirements

- Go 1.22+
- PostgreSQL
- Optional: a single-node Redis for the cache

## Environment Variables

Values are read from the environment, or from a `.env` file in the working directory.

| Variable | Required | Description |
|---|---|---|
| `DATABASE_URL` | yes | PostgreSQL connection string |
| `API_KEY` | yes | Expected value of the `X-API-Key` header; all requests are rejected without it |
| `AES_KEY_BASE64` | yes | Base64 AES key that encrypts stored values. If lost, originals cannot be recovered |
| `HMAC_KEY_BASE64` | yes | Base64 HMAC key for blind indexes. Changing it breaks deduplication |
| `FPE_KEY_BASE64` | for v4 | Base64 FF1 key. Without it `/v4/tokenize` returns 503 |
| `FPE_KEY_VERSION` | no | Label written to the startup log (default `v1`) |
| `HTTP_ADDR` | no | Listen address (default `:8081`) |
| `REDIS_ADDR`, `REDIS_PASS` | no | Redis `host:port` and password; the service runs without a cache if Redis is unreachable at startup |
| `CACHE_TTL_SECONDS` | no | Cache TTL (default 7 days) |
| `AUDIT_LOG_ENABLED` | no | Default on; `false` disables it |
| `AUDIT_LOG_DIR` | no | Local audit file directory (default `./audit-wal`) |
| `AUDIT_SYNC_INTERVAL` | no | Sync interval such as `1h`; overrides `AUDIT_SYNC_TIME` |
| `AUDIT_SYNC_TIME` | no | Daily sync time, `HH:MM` UTC (default `02:00`) |
| `PERMISSION_CHECK_ENABLED` | no | Enables RBAC (default `false`) |
| `PERMISSION_CACHE_TTL_SECONDS` | no | Permission refresh interval (default 60) |

## Build & Run

Run from this directory, because the migration paths are relative. Migrations are applied at startup.

```bash
go build -o bin/bi_pii_tokenizer ./cmd/server
./bin/bi_pii_tokenizer
```

## HTTP API

Base path: `/api/fpt-tokenization`

Every request needs the `X-API-Key` header, including `/health`. When RBAC is enabled, all routes except `/health` also need `X-Role-Code`. Errors are returned as `{"error":"description"}`.

| Method and path | Purpose |
|---|---|
| `POST /tokenize`, `POST /v4/tokenize` | Value to token |
| `POST /detokenize`, `POST /v4/detokenize` | Token to value |
| `GET /audit/events` | Query audit events |
| `GET /health` | Service status |
| `/admin/...` | Role and permission management |

### Tokenize

Request: `{"pii_type":"VOTERID","pii_value":"ABC1234567"}`

Response (200): `{"fpt":"MFX3847050","pii_type":"VOTERID"}`

| Status | Example error |
|---|---|
| 400 | `Invalid PII Type`, `Invalid VOTERID Format` |
| 401 | `Missing API key`, `Invalid API key` |
| 403 | `role code is required`, `not permitted`, `permission expired` (RBAC only) |
| 503 | v4 generator not configured |

### Detokenize

`actor` and `reason` are required and are recorded in the audit log.

Request: `{"fpt":"MFX3847050","actor":"user1","reason":"KYC"}`

Response (200): `{"fpt":"MFX3847050","pii_type":"VOTERID","pii_value":"ABC1234567"}`

An unknown token returns 404 `{"error":"token not found"}`.

## Voter ID formats

Both formats use `pii_type` `VOTERID` in both API versions. The format is detected automatically.

| Format | Pattern | Example | Example token | Masked value |
|---|---|---|---|---|
| New | 3 letters + 7 digits | `ABC1234567` | `MFX3847050` | `XXXXXXX567` |
| Old | `AA/NN/NNN/NNNNNN` | `PB/05/038/314559` | `OJ/36/376/929888` | `XXXXXXXXXXXXX559` |

- Input is trimmed and uppercased, so `pb/05/038/314559` returns the same token as `PB/05/038/314559`.
- Tokens keep the length, letter and digit positions, and slashes. They do not carry a real state or constituency code.
- Anything else is rejected with 400, including `PB-05-038-314559`, `PB05038314559` and other historical formats.

### Examples

Tokens differ per deployment because they depend on its keys, and v4 also uses a random tweak.

```bash
BASE=http://localhost:8081/api/fpt-tokenization
API_KEY="<api key>"

# v1, new format -> {"fpt":"MFX3847050","pii_type":"VOTERID"}
curl -X POST "$BASE/tokenize" -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" \
  -d '{"pii_type":"VOTERID","pii_value":"ABC1234567"}'

# v1, old format -> {"fpt":"OJ/36/376/929888","pii_type":"VOTERID"}
curl -X POST "$BASE/tokenize" -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" \
  -d '{"pii_type":"VOTERID","pii_value":"PB/05/038/314559"}'

# v4, new format -> {"fpt":"IBC8112517","pii_type":"VOTERID"}
curl -X POST "$BASE/v4/tokenize" -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" \
  -d '{"pii_type":"VOTERID","pii_value":"XYZ9876543"}'

# v4, old format -> {"fpt":"NV/44/153/074864","pii_type":"VOTERID"}
curl -X POST "$BASE/v4/tokenize" -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" \
  -d '{"pii_type":"VOTERID","pii_value":"PB/05/038/314560"}'

# detokenize (use /v4/detokenize for v4; either accepts tokens from both versions)
# -> {"fpt":"OJ/36/376/929888","pii_type":"VOTERID","pii_value":"PB/05/038/314559"}
curl -X POST "$BASE/detokenize" -H "Content-Type: application/json" -H "X-API-Key: $API_KEY" \
  -d '{"fpt":"OJ/36/376/929888","actor":"user1","reason":"KYC"}'
```

## Testing

```bash
go test ./...          # integration tests are skipped without the variables below
go test -race ./...

# Integration tests write rows: use a THROWAWAY database and Redis.
TEST_DATABASE_URL="postgres://user@host:port/throwaway?sslmode=disable" \
TEST_REDIS_ADDR="host:port" go test ./...
```
