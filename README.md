# Auth0 DCR Shim for Tyk Developer Portal

**Date:** 2026-04-24
**Category:** portal
**Status:** ready
**Tags:** auth0, dcr, oauth2, portal, virtual-endpoint, rfc7591, rfc7592

---

## Problem

Tyk Developer Portal supports **Dynamic Client Registration (DCR)**, allowing developers to self-serve OAuth2 client credentials when requesting access to API products. When a developer's access request is approved, the Portal automatically registers an OAuth2 client with the configured Identity Provider and returns the credentials to the developer.

The Portal's DCR implementation is based on two RFCs:

- **RFC 7591** — Dynamic Client Registration (initial registration)
- **RFC 7592** — Dynamic Client Registration Management (update and delete)

Auth0 partially supports RFC 7591 via its `/oidc/register` endpoint, but **does not support RFC 7592**. Specifically, Auth0's registration endpoint does not return the `registration_access_token` or `registration_client_uri` fields that Tyk Portal requires to subsequently update and delete registered clients. As a result, Auth0 cannot be configured directly as a DCR provider in Tyk Developer Portal.

## Solution

This shim is a lightweight microservice implemented as a **Tyk Virtual Endpoint** on a Tyk OAS API. It sits between Tyk Developer Portal and Auth0, exposing a fully RFC 7591/7592-compliant DCR interface to the Portal while translating all operations to Auth0 Management API calls.

```
Tyk Developer Portal
        │  (configured with shim's /.well-known URL)
        ▼
Tyk Gateway — Virtual Endpoint (this shim)
        │  GET  /.well-known/openid-configuration
        │  POST /register                          ← RFC 7591
        │  GET|PUT|DELETE /register/{clientId}     ← RFC 7592
        ▼
Auth0 Management API
```

**Key design decisions:**

- The shim proxies Auth0's OIDC discovery document but overrides `registration_endpoint` to point at itself.
- Client registration and lifecycle management use the Auth0 Management API (`/api/v2/clients`), not Auth0's native `/oidc/register`, as the native endpoint lacks RFC 7592 support.
- The `registration_access_token` returned to the Portal is an HMAC-SHA256 of the Auth0 `client_id`, signed with a configurable secret. This allows the shim to validate management requests without storing any state.
- The `registration_client_uri` embeds the Auth0 `client_id` in the path (`/register/{clientId}`), so the shim can route management calls without a lookup table.
- For `client_credentials` clients, the shim automatically creates an Auth0 **client-grant** linking the new client to the configured Resource Server — this is required by Auth0 before a client can obtain tokens. The grant carries the scopes the Portal requests (the API Product and plan scopes), so they appear in the token's `scope` claim and Tyk's scope-to-policy mapping applies the right policies.

---

## Prerequisites

### Auth0

#### 1. Create a Resource Server (API)

This represents the API you want to protect. Its identifier becomes the `audience` value used when requesting tokens.

1. In the Auth0 dashboard go to **Applications → APIs → Create API**
2. Set a **Name** and an **Identifier** (e.g. `https://my-api`). Note the identifier — this is `YOUR_AUTH0_API_AUDIENCE`.
3. Leave signing algorithm as RS256.
4. On the API's **Permissions** tab, add every scope you set on your Portal API Products and plans. Auth0 is inconsistent about undefined scopes: it accepts them when a client-grant is created (and puts them in tokens), but rejects them when a grant is updated, so a partner adding a product with an undefined scope gets an error.

#### 2. Create a Machine-to-Machine Application

This is the credential the shim uses to call the Auth0 Management API.

1. Go to **Applications → Applications → Create Application**
2. Select **Machine to Machine Applications**
3. When prompted, select **Auth0 Management API** as the API to authorise
4. Grant the following scopes:
   - `create:clients`
   - `read:clients`
   - `update:clients`
   - `delete:clients`
   - `create:client_grants`
   - `read:client_grants`
   - `update:client_grants`
5. Note the **Domain**, **Client ID**, and **Client Secret** from the application's Settings tab.

---

## Installation

### 1. Configure the virtual endpoint

Open `fixtures/virtual-endpoint.js` and replace the seven placeholder values in the `CONFIGURATION` section at the top of the file:

```javascript
var AUTH0_DOMAIN         = "YOUR_AUTH0_DOMAIN.auth0.com";
var AUTH0_M2M_CLIENT_ID  = "YOUR_M2M_CLIENT_ID";
var AUTH0_M2M_CLIENT_SECRET = "YOUR_M2M_CLIENT_SECRET";
var SHIM_BASE_URL        = "https://YOUR_GATEWAY_HOST/auth0-dcr-shim";
var HMAC_SECRET          = "YOUR_HMAC_SECRET_CHANGE_ME";
var AUTH0_API_AUDIENCE   = "YOUR_AUTH0_API_AUDIENCE";
var INITIAL_ACCESS_TOKEN = "YOUR_INITIAL_ACCESS_TOKEN";
```

| Variable | Description |
|---|---|
| `AUTH0_DOMAIN` | Your Auth0 tenant domain, e.g. `mycompany.eu.auth0.com` |
| `AUTH0_M2M_CLIENT_ID` | Client ID of the M2M app created above |
| `AUTH0_M2M_CLIENT_SECRET` | Client secret of the M2M app |
| `SHIM_BASE_URL` | Public URL of the shim on your Tyk Gateway — no trailing slash |
| `HMAC_SECRET` | Any strong random string used to sign `registration_access_token` values |
| `AUTH0_API_AUDIENCE` | Identifier of the Auth0 Resource Server created above |
| `INITIAL_ACCESS_TOKEN` | Long random string, e.g. from `openssl rand -hex 32`. `POST /register` requires it as a Bearer token, so only the Portal can create Auth0 clients. Set the same value as the Portal provider's Initial Access Token (step 4). The shim refuses every registration with 500 while this is empty or still the placeholder |

### 2. Rebuild the API definition

After editing `virtual-endpoint.js`, re-encode it into `api-definition.json`:

```bash
B64=$(base64 -i virtual-endpoint.js | tr -d '\n')
python3 - <<EOF
import json
with open('api-definition.json') as f:
    d = json.load(f)
for op in d['x-tyk-api-gateway']['middleware']['operations'].values():
    op['virtualEndpoint']['body'] = """${B64}"""
with open('api-definition.json', 'w') as f:
    json.dump(d, f, indent=2)
EOF
```

### 3. Load the API into Tyk

Import `fixtures/api-definition.json` via the Tyk Dashboard (**APIs → Import API**) or apply it with Tyk Operator.

Update the `orgId` field in `api-definition.json` to match your Tyk organisation ID before importing.

### 4. Configure the DCR provider in Tyk Developer Portal

1. In the Developer Portal go to **Settings → OAuth2 Providers → Add Provider**
2. Set the following:
   - **Type**: Keycloak (not Other, see below)
   - **OIDC Well-Known URL**: `https://YOUR_GATEWAY_HOST/auth0-dcr-shim/.well-known/openid-configuration`
   - **Initial Access Token**: the shim's `INITIAL_ACCESS_TOKEN`
3. Test the connection — the Portal will fetch the well-known document via the shim.

Why Keycloak: in Portal 1.20.1 the "Other" type uses the dcr library's standard provider, whose client update is an unimplemented stub. Approving a request that adds a product to an existing credential then fails with HTTP 500 (a nil pointer in the Portal's `DcrUpdate`) and the shim never receives the `PUT`. The Keycloak provider sends a standard RFC 7592 `PUT {registration_endpoint}/{client_id}`, which the shim handles. The Keycloak provider sends the Initial Access Token as a Bearer header on `POST /register`, and on `PUT` and `DELETE` sends the client's stored `registration_access_token`. On `POST` and `PUT` it sends the header only when the Initial Access Token is set, so leaving it blank breaks registration and updates.

Then attach the provider to an API Product's **DCR Template**, selecting the appropriate grant type (typically `client_credentials` for M2M access).

---

## How It Works

| Portal action | Shim behaviour |
|---|---|
| Test connection / sync | `GET /.well-known/openid-configuration` — proxies Auth0's discovery doc with `registration_endpoint` overridden to the shim |
| Developer access request approved | `POST /register` — checks the Bearer initial access token (401 if missing or wrong), then creates Auth0 client via Management API; creates client-grant with the requested product and plan scopes for `client_credentials` clients (deletes the client and fails if the grant is rejected); returns `client_id`, `client_secret`, `registration_client_uri`, and HMAC-signed `registration_access_token` |
| Developer subscribes to additional products | `PUT /register/{clientId}` — updates Auth0 client via Management API and replaces the client-grant's scopes with the full set the Portal sends |
| Developer or admin deletes application | `DELETE /register/{clientId}` — deletes Auth0 client via Management API |

---

## Notes

- **Token caching**: The shim fetches a fresh Auth0 Management API token on every request. This adds one round-trip of latency per operation. For a production deployment, caching the token for its `expires_in` duration would reduce this overhead.
- **Scope handling**: Auth0 does not accept `scope` on the client itself — scopes are defined on the Resource Server and granted per client through the client-grant. The shim takes the space-separated `scope` the Portal sends on `POST` and `PUT` and writes it to the client-grant, so Auth0 M2M tokens carry the product and plan scopes that Tyk's scope-to-policy mapping needs. Without them the gateway falls back to the API's default (no-op) policy.
- **Portal app analytics**: The gateway tags traffic with the Portal app only when it finds the client ID in a `clientId`, `cid` or `client_id` claim (Gateway 5.13.8, `gateway/mw_jwt.go`). Auth0 M2M tokens carry it only in `azp`, and Auth0 silently drops a custom `client_id` claim, so add an Auth0 Action on the Machine to Machine (Credentials Exchange) trigger that sets `cid`:

  ```js
  exports.onExecuteCredentialsExchange = async (event, api) => {
    api.accessToken.setCustomClaim("cid", event.client.client_id);
  };
  ```

- **Grant type mapping**: The shim maps RFC 7591 `grant_types` to Auth0's `app_type` field (`client_credentials` → `non_interactive`, `authorization_code` → `regular_web`, `implicit` → `spa`).
- **Stateless token verification**: The `registration_access_token` is HMAC-SHA256(HMAC_SECRET, client_id) — no database or cache needed. Any gateway instance with the same `HMAC_SECRET` can verify it. Both it and the initial access token are compared in constant time.

## Fixtures

- [`fixtures/virtual-endpoint.js`](fixtures/virtual-endpoint.js) — the virtual endpoint script (configure the `CONFIGURATION` block at the top)
- [`fixtures/api-definition.json`](fixtures/api-definition.json) — Tyk OAS API definition with the virtual endpoint pre-embedded (re-embed after editing the JS)

## Tests

`test/shim.test.js` runs the shim in a Node VM with Tyk's `TykMakeHttpRequest` and `TykJsResponse` stubbed, so it needs no Gateway or Auth0 tenant. It covers registration scopes, grant failure rollback, scope updates, and the initial and registration access token checks.

```bash
node test/shim.test.js
```

Keep `fixtures/` free of real values. Put configured copies in a `*.configured.js` file, which `.gitignore` excludes.
