// ============================================================
// Auth0 DCR Shim - Tyk Virtual Endpoint
//
// Implements RFC 7591 (Dynamic Client Registration) and
// RFC 7592 (Client Management) on top of the Auth0 Management API,
// enabling Tyk Developer Portal DCR to work with Auth0.
//
// Endpoints served:
//   GET  /.well-known/openid-configuration  → proxies Auth0, overrides registration_endpoint
//   POST /register                           → RFC 7591 registration via Auth0 Management API (needs the initial access token)
//   GET  /register/{clientId}               → RFC 7592 client read
//   PUT  /register/{clientId}               → RFC 7592 client update
//   DELETE /register/{clientId}             → RFC 7592 client delete
// ============================================================

// === CONFIGURATION ===
// Replace all YOUR_* placeholders before loading into Tyk.

var AUTH0_DOMAIN         = "YOUR_AUTH0_DOMAIN.auth0.com";   // e.g. mycompany.eu.auth0.com
var AUTH0_M2M_CLIENT_ID  = "YOUR_M2M_CLIENT_ID";            // M2M app with scopes: create:clients read:clients update:clients delete:clients create:client_grants read:client_grants update:client_grants
var AUTH0_M2M_CLIENT_SECRET = "YOUR_M2M_CLIENT_SECRET";
var SHIM_BASE_URL        = "https://YOUR_GATEWAY_HOST/auth0-dcr-shim"; // No trailing slash
var HMAC_SECRET          = "YOUR_HMAC_SECRET_CHANGE_ME";    // Arbitrary secret for signing registration_access_token
var AUTH0_API_AUDIENCE   = "YOUR_AUTH0_API_AUDIENCE"; // Auth0 Resource Server identifier — leave empty to skip client-grant creation
var INITIAL_ACCESS_TOKEN = "YOUR_INITIAL_ACCESS_TOKEN";  // Long random value; set the same value as the Portal OAuth provider's Initial Access Token. POST /register is refused until this is set.

// ============================================================
// === PURE-JS SHA-256 (byte-array based) ===
// Operates entirely on Uint8-range integer arrays to avoid
// any string encoding ambiguity in Tyk's Otto JS engine.
// ============================================================

var SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function rotr32(x, n) {
    return ((x >>> n) | (x << (32 - n))) >>> 0;
}

// Accepts an array of byte values (0-255), returns a 32-byte array.
function sha256Bytes(data) {
    var H = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ];

    // Padding
    var bytes = data.slice();
    var msgLen = bytes.length;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    // 64-bit big-endian bit length (we only handle messages < 2^32 bits)
    var bitLen = msgLen * 8;
    bytes.push(0, 0, 0, 0);
    bytes.push((bitLen >>> 24) & 0xff);
    bytes.push((bitLen >>> 16) & 0xff);
    bytes.push((bitLen >>> 8)  & 0xff);
    bytes.push( bitLen         & 0xff);

    // Process 64-byte chunks
    for (var offset = 0; offset < bytes.length; offset += 64) {
        var W = [];
        var i;
        for (i = 0; i < 16; i++) {
            W[i] = ((bytes[offset + i*4]     << 24) |
                    (bytes[offset + i*4 + 1] << 16) |
                    (bytes[offset + i*4 + 2] << 8)  |
                     bytes[offset + i*4 + 3]) >>> 0;
        }
        for (i = 16; i < 64; i++) {
            var s0 = (rotr32(W[i-15], 7)  ^ rotr32(W[i-15], 18) ^ (W[i-15] >>> 3))  >>> 0;
            var s1 = (rotr32(W[i-2],  17) ^ rotr32(W[i-2],  19) ^ (W[i-2]  >>> 10)) >>> 0;
            W[i] = (W[i-16] + s0 + W[i-7] + s1) >>> 0;
        }

        var a = H[0], b = H[1], c = H[2], d = H[3];
        var e = H[4], f = H[5], g = H[6], h = H[7];

        for (i = 0; i < 64; i++) {
            var S1   = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
            var ch   = ((e & f) ^ (~e & g)) >>> 0;
            var tmp1 = (h + S1 + ch + SHA256_K[i] + W[i]) >>> 0;
            var S0   = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
            var maj  = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
            var tmp2 = (S0 + maj) >>> 0;

            h = g; g = f; f = e; e = (d + tmp1) >>> 0;
            d = c; c = b; b = a; a = (tmp1 + tmp2) >>> 0;
        }

        H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
        H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
        H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
        H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }

    var result = [];
    for (var j = 0; j < 8; j++) {
        result.push((H[j] >>> 24) & 0xff);
        result.push((H[j] >>> 16) & 0xff);
        result.push((H[j] >>> 8)  & 0xff);
        result.push( H[j]         & 0xff);
    }
    return result;
}

function strToUtf8Bytes(str) {
    var bytes = [];
    for (var i = 0; i < str.length; i++) {
        var c = str.charCodeAt(i);
        if (c < 0x80) {
            bytes.push(c);
        } else if (c < 0x800) {
            bytes.push((c >> 6) | 0xc0);
            bytes.push((c & 0x3f) | 0x80);
        } else {
            bytes.push((c >> 12) | 0xe0);
            bytes.push(((c >> 6) & 0x3f) | 0x80);
            bytes.push((c & 0x3f) | 0x80);
        }
    }
    return bytes;
}

function bytesToHex(bytes) {
    var hex = "";
    for (var i = 0; i < bytes.length; i++) {
        hex += ("0" + bytes[i].toString(16)).slice(-2);
    }
    return hex;
}

// HMAC-SHA256: key and message are JS strings; returns lowercase hex string.
function hmacSha256(key, message) {
    var blockSize = 64;
    var keyBytes  = strToUtf8Bytes(key);
    var msgBytes  = strToUtf8Bytes(message);

    if (keyBytes.length > blockSize) {
        keyBytes = sha256Bytes(keyBytes);
    }
    while (keyBytes.length < blockSize) keyBytes.push(0);

    var ipad = [], opad = [];
    for (var i = 0; i < blockSize; i++) {
        ipad.push(keyBytes[i] ^ 0x36);
        opad.push(keyBytes[i] ^ 0x5c);
    }

    var innerHash = sha256Bytes(ipad.concat(msgBytes));
    var outerHash = sha256Bytes(opad.concat(innerHash));
    return bytesToHex(outerHash);
}

// ============================================================
// === SHARED HELPERS ===
// ============================================================

// Wraps TykMakeHttpRequest; returns parsed {Code, Body, Headers}.
function httpRequest(method, url, headers, body) {
    var raw = TykMakeHttpRequest(JSON.stringify({
        Method:  method,
        Domain:  url,
        Headers: headers,
        Body:    body || ""
    }));
    return JSON.parse(raw);
}

function errorResponse(code, description) {
    return TykJsResponse({
        Body:    JSON.stringify({ error: description }),
        Code:    code,
        Headers: { "Content-Type": "application/json" }
    }, {});
}

// Fetches a short-lived Auth0 Management API access token using M2M client credentials.
function getAuth0ManagementToken() {
    var resp = httpRequest(
        "POST",
        "https://" + AUTH0_DOMAIN + "/oauth/token",
        { "Content-Type": "application/json" },
        JSON.stringify({
            grant_type:    "client_credentials",
            client_id:     AUTH0_M2M_CLIENT_ID,
            client_secret: AUTH0_M2M_CLIENT_SECRET,
            audience:      "https://" + AUTH0_DOMAIN + "/api/v2/"
        })
    );
    if (resp.Code !== 200) {
        log("[DCRShim] Failed to get M2M token, Auth0 status: " + resp.Code + " body: " + resp.Body);
        return null;
    }
    return JSON.parse(resp.Body).access_token;
}

// Maps RFC 7591 grant_types to the Auth0 Management API app_type field.
function grantTypesToAppType(grantTypes) {
    if (!grantTypes || grantTypes.length === 0) return "regular_web";
    // client_credentials only → M2M / non_interactive
    if (grantTypes.length === 1 && grantTypes[0] === "client_credentials") {
        return "non_interactive";
    }
    // authorization_code present → regular web app
    for (var i = 0; i < grantTypes.length; i++) {
        if (grantTypes[i] === "authorization_code") return "regular_web";
    }
    // implicit only → SPA
    for (var i = 0; i < grantTypes.length; i++) {
        if (grantTypes[i] === "implicit") return "spa";
    }
    return "regular_web";
}

// Turns the RFC 7591 "scope" value (a space-separated string) into a
// de-duplicated array, which is the shape Auth0 client-grants expect.
// Returns null when the request carried no scope, so callers can tell
// "not sent" apart from "sent but empty".
function parseScopes(scope) {
    if (scope === undefined || scope === null) return null;
    var parts = typeof scope === "string" ? scope.split(" ") : scope;
    var seen = {};
    var result = [];
    for (var i = 0; i < parts.length; i++) {
        var s = String(parts[i]);
        if (s && !seen[s]) {
            seen[s] = true;
            result.push(s);
        }
    }
    return result;
}

function mgmtHeaders(mgmtToken) {
    return {
        "Authorization": "Bearer " + mgmtToken,
        "Content-Type":  "application/json"
    };
}

// Returns the client-grant linking clientId to AUTH0_API_AUDIENCE, null if
// there is none, or undefined if Auth0 could not be queried.
function findClientGrant(mgmtToken, clientId) {
    var resp = httpRequest(
        "GET",
        "https://" + AUTH0_DOMAIN + "/api/v2/client-grants?client_id=" +
            encodeURIComponent(clientId) + "&audience=" + encodeURIComponent(AUTH0_API_AUDIENCE),
        mgmtHeaders(mgmtToken),
        ""
    );
    if (resp.Code !== 200) {
        log("[DCRShim] Client-grant lookup failed (" + resp.Code + "): " + resp.Body);
        return undefined;
    }
    var grants = JSON.parse(resp.Body);
    return grants.length > 0 ? grants[0] : null;
}

function createClientGrant(mgmtToken, clientId, scopes) {
    return httpRequest(
        "POST",
        "https://" + AUTH0_DOMAIN + "/api/v2/client-grants",
        mgmtHeaders(mgmtToken),
        JSON.stringify({ client_id: clientId, audience: AUTH0_API_AUDIENCE, scope: scopes })
    );
}

// Generates the registration_access_token as HMAC-SHA256(clientId, HMAC_SECRET).
// The portal stores this and returns it as a Bearer token on PUT/DELETE calls.
// The shim verifies it on each management request, preventing arbitrary clients
// from managing registrations they didn't create.
function makeRegistrationToken(clientId) {
    return hmacSha256(HMAC_SECRET, clientId);
}

// Compares two strings in time that depends only on their lengths, so a caller
// can't recover a token one character at a time from response timings.
function constantTimeEquals(a, b) {
    a = String(a); b = String(b);
    var diff = a.length ^ b.length;
    for (var i = 0; i < a.length; i++) {
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i % (b.length || 1));
    }
    return diff === 0;
}

function verifyRegistrationToken(token, clientId) {
    return constantTimeEquals(token, makeRegistrationToken(clientId));
}

// POST /register must carry the Portal's Initial Access Token as a Bearer token,
// otherwise anyone who can reach the gateway could create Auth0 clients.
// Fails closed while INITIAL_ACCESS_TOKEN is empty or still the placeholder.
function initialAccessTokenConfigured() {
    return INITIAL_ACCESS_TOKEN !== "" && INITIAL_ACCESS_TOKEN.indexOf("YOUR_") !== 0;
}

function verifyInitialAccessToken(token) {
    return initialAccessTokenConfigured() && !!token && constantTimeEquals(token, INITIAL_ACCESS_TOKEN);
}

// Extracts the last path segment from a URL (the clientId in /register/{clientId}).
// Works regardless of whether the listen path prefix has been stripped or not.
function extractClientIdFromUrl(url) {
    var path = url.split("?")[0];
    var parts = path.split("/");
    for (var i = parts.length - 1; i >= 0; i--) {
        if (parts[i]) return parts[i];
    }
    return "";
}

// Extracts the Bearer token from an Authorization header map.
// Tyk passes headers as map[string][]string in Go, which Otto exposes as arrays,
// so we normalise to a plain string before checking.
function extractBearerToken(headers) {
    var auth = headers["Authorization"] || headers["authorization"] || "";
    if (typeof auth === "object" && auth !== null) {
        auth = auth[0] || "";
    }
    auth = String(auth);
    if (auth.indexOf("Bearer ") === 0) return auth.substring(7);
    return "";
}

// ============================================================
// === ENDPOINT HANDLERS ===
// ============================================================

// GET /.well-known/openid-configuration
//
// Proxies Auth0's OIDC discovery document but overrides registration_endpoint
// to point at this shim's /register path, so Tyk Portal calls us for DCR.
function wellKnownHandler(request, session, config) {
    log("[DCRShim] wellKnownHandler");

    var resp = httpRequest(
        "GET",
        "https://" + AUTH0_DOMAIN + "/.well-known/openid-configuration",
        {},
        ""
    );
    if (resp.Code !== 200) {
        return errorResponse(502, "Failed to fetch Auth0 discovery document");
    }

    var doc = JSON.parse(resp.Body);
    doc.registration_endpoint = SHIM_BASE_URL + "/register";

    return TykJsResponse({
        Body:    JSON.stringify(doc),
        Code:    200,
        Headers: { "Content-Type": "application/json" }
    }, session.meta_data);
}

// POST /register  (RFC 7591)
//
// Accepts a standard DCR request from Tyk Portal, creates the client via
// the Auth0 Management API, and returns an RFC 7591-compliant response
// including registration_client_uri and registration_access_token for
// subsequent RFC 7592 management calls.
function registerClientHandler(request, session, config) {
    log("[DCRShim] registerClientHandler");

    if (!initialAccessTokenConfigured()) {
        return errorResponse(500, "Shim INITIAL_ACCESS_TOKEN is not configured");
    }
    if (!verifyInitialAccessToken(extractBearerToken(request.Headers || {}))) {
        return errorResponse(401, "Invalid or missing initial access token");
    }

    var body;
    try {
        body = JSON.parse(request.Body);
    } catch (e) {
        return errorResponse(400, "Invalid JSON body");
    }

    if (!body.client_name) {
        return errorResponse(400, "client_name is required");
    }

    var grantTypes              = body.grant_types              || ["authorization_code"];
    var responseTypes           = body.response_types           || ["code"];
    var redirectUris            = (body.redirect_uris || []).filter(function(u) { return u && u.length > 0; });
    var tokenEndpointAuthMethod = body.token_endpoint_auth_method || "client_secret_post";

    var mgmtToken = getAuth0ManagementToken();
    if (!mgmtToken) {
        return errorResponse(502, "Failed to obtain Auth0 management token");
    }

    var auth0Payload = {
        name:                      body.client_name,
        app_type:                  grantTypesToAppType(grantTypes),
        grant_types:               grantTypes,
        token_endpoint_auth_method: tokenEndpointAuthMethod,
        oidc_conformant:           true
    };
    if (redirectUris.length > 0) {
        auth0Payload.callbacks = redirectUris;
    }

    var createResp = httpRequest(
        "POST",
        "https://" + AUTH0_DOMAIN + "/api/v2/clients",
        {
            "Authorization": "Bearer " + mgmtToken,
            "Content-Type":  "application/json"
        },
        JSON.stringify(auth0Payload)
    );

    if (createResp.Code !== 201) {
        log("[DCRShim] Auth0 client creation failed (" + createResp.Code + "): " + createResp.Body);
        return errorResponse(createResp.Code, "Auth0 client creation failed");
    }

    var auth0Client = JSON.parse(createResp.Body);
    var clientId    = auth0Client.client_id;

    // For client_credentials clients, Auth0 requires an explicit client-grant
    // linking the client to the Resource Server before it can obtain tokens.
    // The grant carries the scopes the Portal asked for (the API Product and
    // plan scopes), which Auth0 then puts in the token's "scope" claim. Tyk's
    // scope-to-policy mapping uses that claim to apply the product and plan
    // policies, so a grant without them leaves the partner on the default policy.
    // Define every scope as a permission on the Auth0 API: Auth0 accepts
    // undefined scopes when creating a grant but rejects them on update.
    var scopes = parseScopes(body.scope) || [];
    if (AUTH0_API_AUDIENCE && grantTypes.indexOf("client_credentials") !== -1) {
        var grantResp = createClientGrant(mgmtToken, clientId, scopes);
        if (grantResp.Code !== 201) {
            log("[DCRShim] Client-grant creation failed (" + grantResp.Code + "): " + grantResp.Body +
                " — deleting client " + clientId);
            // A client without its grant cannot get tokens, so remove it and
            // fail the registration rather than hand the Portal a dead credential.
            httpRequest("DELETE", "https://" + AUTH0_DOMAIN + "/api/v2/clients/" + clientId,
                { "Authorization": "Bearer " + mgmtToken }, "");
            return errorResponse(grantResp.Code === 400 ? 400 : 502,
                "Auth0 client-grant creation failed");
        }
        log("[DCRShim] Client-grant created for client " + clientId + " on audience " +
            AUTH0_API_AUDIENCE + " with scopes [" + scopes.join(" ") + "]");
    }

    return TykJsResponse({
        Body: JSON.stringify({
            client_id:                  clientId,
            client_secret:              auth0Client.client_secret,
            client_name:                auth0Client.name,
            redirect_uris:              auth0Client.callbacks || [],
            grant_types:                grantTypes,
            response_types:             responseTypes,
            token_endpoint_auth_method: tokenEndpointAuthMethod,
            scope:                      scopes.join(" "),
            client_secret_expires_at:   0,
            registration_client_uri:    SHIM_BASE_URL + "/register/" + clientId,
            registration_access_token:  makeRegistrationToken(clientId)
        }),
        Code:    201,
        Headers: { "Content-Type": "application/json" }
    }, session.meta_data);
}

// GET /register/{clientId}  (RFC 7592)
//
// Used by the portal as an idempotency check after a failed DELETE:
// returning 404 signals the client is already gone (treated as success).
function getClientHandler(request, session, config) {
    log("[DCRShim] getClientHandler");

    var clientId    = extractClientIdFromUrl(request.URL);
    var bearerToken = extractBearerToken(request.Headers);

    if (!bearerToken || !verifyRegistrationToken(bearerToken, clientId)) {
        return errorResponse(401, "Invalid or missing registration_access_token");
    }

    var mgmtToken = getAuth0ManagementToken();
    if (!mgmtToken) {
        return errorResponse(502, "Failed to obtain Auth0 management token");
    }

    var resp = httpRequest(
        "GET",
        "https://" + AUTH0_DOMAIN + "/api/v2/clients/" + clientId,
        { "Authorization": "Bearer " + mgmtToken },
        ""
    );

    if (resp.Code === 404) {
        return errorResponse(404, "Client not found");
    }
    if (resp.Code !== 200) {
        return errorResponse(resp.Code, "Failed to retrieve client");
    }

    var auth0Client = JSON.parse(resp.Body);

    return TykJsResponse({
        Body: JSON.stringify({
            client_id:               auth0Client.client_id,
            client_secret:           auth0Client.client_secret,
            client_name:             auth0Client.name,
            redirect_uris:           auth0Client.callbacks || [],
            registration_client_uri: SHIM_BASE_URL + "/register/" + clientId,
            registration_access_token: bearerToken
        }),
        Code:    200,
        Headers: { "Content-Type": "application/json" }
    }, session.meta_data);
}

// PUT /register/{clientId}  (RFC 7592)
//
// Tyk Portal sends a full PUT when it needs to update a registered client
// (e.g. scope changes when the developer subscribes to additional products).
// Translated to a PATCH against the Auth0 Management API.
function updateClientHandler(request, session, config) {
    log("[DCRShim] updateClientHandler");

    var clientId    = extractClientIdFromUrl(request.URL);
    var bearerToken = extractBearerToken(request.Headers);

    if (!bearerToken || !verifyRegistrationToken(bearerToken, clientId)) {
        return errorResponse(401, "Invalid or missing registration_access_token");
    }

    var body;
    try {
        body = JSON.parse(request.Body);
    } catch (e) {
        return errorResponse(400, "Invalid JSON body");
    }

    var mgmtToken = getAuth0ManagementToken();
    if (!mgmtToken) {
        return errorResponse(502, "Failed to obtain Auth0 management token");
    }

    // Build Auth0 PATCH payload from whichever RFC 7592 fields were sent
    var auth0Payload = {};
    if (body.client_name)               auth0Payload.name = body.client_name;
    var updateRedirectUris = (body.redirect_uris || []).filter(function(u) { return u && u.length > 0; });
    if (updateRedirectUris.length > 0)  auth0Payload.callbacks = updateRedirectUris;
    if (body.grant_types)               auth0Payload.grant_types = body.grant_types;
    if (body.token_endpoint_auth_method) auth0Payload.token_endpoint_auth_method = body.token_endpoint_auth_method;

    // Auth0 rejects an empty PATCH, so when only the scope changed, read the
    // client instead of updating it.
    var hasClientChanges = false;
    for (var field in auth0Payload) { hasClientChanges = true; break; }
    var patchResp = hasClientChanges
        ? httpRequest(
            "PATCH",
            "https://" + AUTH0_DOMAIN + "/api/v2/clients/" + clientId,
            mgmtHeaders(mgmtToken),
            JSON.stringify(auth0Payload)
          )
        : httpRequest(
            "GET",
            "https://" + AUTH0_DOMAIN + "/api/v2/clients/" + clientId,
            { "Authorization": "Bearer " + mgmtToken },
            ""
          );

    if (patchResp.Code === 404) {
        return errorResponse(404, "Client not found");
    }
    if (patchResp.Code !== 200) {
        log("[DCRShim] Auth0 client update failed (" + patchResp.Code + "): " + patchResp.Body);
        return errorResponse(patchResp.Code, "Auth0 client update failed");
    }

    var auth0Client = JSON.parse(patchResp.Body);

    // The Portal sends the full scope set (products + plan) whenever the app's
    // subscriptions change, so replace the grant's scopes to match it.
    var scopes = parseScopes(body.scope);
    var clientGrantTypes = auth0Client.grant_types || body.grant_types || [];
    if (scopes !== null && AUTH0_API_AUDIENCE && clientGrantTypes.indexOf("client_credentials") !== -1) {
        var grant = findClientGrant(mgmtToken, clientId);
        var grantResp;
        if (grant === undefined) {
            return errorResponse(502, "Failed to look up Auth0 client-grant");
        } else if (grant === null) {
            grantResp = createClientGrant(mgmtToken, clientId, scopes);
        } else {
            grantResp = httpRequest(
                "PATCH",
                "https://" + AUTH0_DOMAIN + "/api/v2/client-grants/" + grant.id,
                mgmtHeaders(mgmtToken),
                JSON.stringify({ scope: scopes })
            );
        }
        if (grantResp.Code !== 200 && grantResp.Code !== 201) {
            log("[DCRShim] Client-grant scope update failed (" + grantResp.Code + "): " + grantResp.Body);
            return errorResponse(grantResp.Code === 400 ? 400 : 502,
                "Auth0 client-grant scope update failed; check every requested scope is a permission on the Auth0 API");
        }
        log("[DCRShim] Client-grant for " + clientId + " now has scopes [" + scopes.join(" ") + "]");
    }

    return TykJsResponse({
        Body: JSON.stringify({
            client_id:                  auth0Client.client_id,
            client_secret:              auth0Client.client_secret,
            client_name:                auth0Client.name,
            redirect_uris:              auth0Client.callbacks || [],
            grant_types:                body.grant_types || [],
            response_types:             body.response_types || [],
            token_endpoint_auth_method: body.token_endpoint_auth_method || "client_secret_post",
            scope:                      scopes !== null ? scopes.join(" ") : undefined,
            registration_client_uri:    SHIM_BASE_URL + "/register/" + clientId,
            registration_access_token:  bearerToken
        }),
        Code:    200,
        Headers: { "Content-Type": "application/json" }
    }, session.meta_data);
}

// DELETE /register/{clientId}  (RFC 7592)
//
// Deletes the Auth0 client. Returns 204 on success or if the client is
// already gone (idempotent). The portal's fallback check (GET after a
// failed DELETE) will also be satisfied by our getClientHandler returning 404.
function deleteClientHandler(request, session, config) {
    log("[DCRShim] deleteClientHandler");

    var clientId    = extractClientIdFromUrl(request.URL);
    var bearerToken = extractBearerToken(request.Headers);

    log("[DCRShim] deleteClientHandler - clientId: " + clientId);

    if (!bearerToken || !verifyRegistrationToken(bearerToken, clientId)) {
        return errorResponse(401, "Invalid or missing registration_access_token");
    }

    var mgmtToken = getAuth0ManagementToken();
    if (!mgmtToken) {
        return errorResponse(502, "Failed to obtain Auth0 management token");
    }

    var resp = httpRequest(
        "DELETE",
        "https://" + AUTH0_DOMAIN + "/api/v2/clients/" + clientId,
        { "Authorization": "Bearer " + mgmtToken },
        ""
    );

    // Auth0 returns 200 on successful delete; 404 means already gone - both are fine
    if (resp.Code === 200 || resp.Code === 204 || resp.Code === 404) {
        return TykJsResponse({
            Body:    "",
            Code:    204,
            Headers: {}
        }, session.meta_data);
    }

    log("[DCRShim] Auth0 client deletion failed (" + resp.Code + "): " + resp.Body);
    return errorResponse(resp.Code, "Auth0 client deletion failed");
}

log("[DCRShim] Virtual endpoint script loaded");
