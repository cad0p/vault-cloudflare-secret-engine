package cloudflaresecrets

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
)

const (
	testAccountID   = "4793d734c0b8e484dfc37ec392b5fa8a"
	testParentTok   = "parent-config-token"
	testMintedID    = "f267e341f3dd4697bd3b9f71dd96247f"
	testMintedValue = "minted-parent-api-token-value"
)

// cfMock is a minimal Cloudflare v4 API mock covering the endpoints the
// r2-creds flow uses: permission group catalog, token creation, token delete.
type cfMock struct {
	mu          sync.Mutex
	createBody  map[string]interface{}
	deletedIDs  []string
	authHeaders []string
}

func (m *cfMock) handler(t *testing.T) http.Handler {
	t.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("GET /accounts/"+testAccountID+"/tokens/permission_groups", func(w http.ResponseWriter, r *http.Request) {
		m.recordAuth(r)
		writeCFJSON(w, []map[string]string{
			{"id": "pg-r2-bucket-read", "name": "Workers R2 Storage Bucket Item Read"},
			{"id": "pg-r2-bucket-write", "name": "Workers R2 Storage Bucket Item Write"},
			{"id": "pg-r2-storage-read", "name": "Workers R2 Storage Read"},
			{"id": "pg-r2-storage-write", "name": "Workers R2 Storage Write"},
			{"id": "pg-dns-read", "name": "DNS Read"},
		})
	})

	mux.HandleFunc("POST /accounts/"+testAccountID+"/tokens", func(w http.ResponseWriter, r *http.Request) {
		m.recordAuth(r)
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("create token: bad request body: %v", err)
		}
		m.mu.Lock()
		m.createBody = body
		m.mu.Unlock()
		writeCFJSON(w, map[string]interface{}{
			"id":    testMintedID,
			"name":  body["name"],
			"value": testMintedValue,
		})
	})

	mux.HandleFunc("DELETE /accounts/"+testAccountID+"/tokens/", func(w http.ResponseWriter, r *http.Request) {
		m.recordAuth(r)
		id := strings.TrimPrefix(r.URL.Path, "/accounts/"+testAccountID+"/tokens/")
		m.mu.Lock()
		m.deletedIDs = append(m.deletedIDs, id)
		m.mu.Unlock()
		writeCFJSON(w, nil)
	})

	return mux
}

func (m *cfMock) recordAuth(r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.authHeaders = append(m.authHeaders, r.Header.Get("Authorization"))
}

func writeCFJSON(w http.ResponseWriter, result interface{}) {
	w.Header().Set("Content-Type", "application/json")
	raw, _ := json.Marshal(result)
	resp := map[string]interface{}{
		"success":  true,
		"errors":   []interface{}{},
		"messages": []interface{}{},
		"result":   json.RawMessage(raw),
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// withCFMock points the plugin's Cloudflare client at a mock server for the
// duration of the test.
func withCFMock(t *testing.T) *cfMock {
	t.Helper()
	m := &cfMock{}
	server := httptest.NewServer(m.handler(t))
	t.Cleanup(server.Close)

	orig := cloudflareAPIBase
	cloudflareAPIBase = server.URL
	t.Cleanup(func() { cloudflareAPIBase = orig })
	return m
}

func configureAccount(t *testing.T, ctx context.Context, b logical.Backend, s logical.Storage) {
	t.Helper()
	mustWrite(t, ctx, b, s, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  testParentTok,
	})
}

func readR2Creds(t *testing.T, ctx context.Context, b logical.Backend, s logical.Storage, path string, data map[string]interface{}) *logical.Response {
	t.Helper()
	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      path,
		Storage:   s,
		Data:      data,
	})
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return resp
}

func TestR2Creds_FullFlow(t *testing.T) {
	mock := withCFMock(t)
	ctx, b, storage := testBackend(t)
	configureAccount(t, ctx, b, storage)

	mustWrite(t, ctx, b, storage, "r2-role/vvterm-ota", map[string]interface{}{
		"bucket":   "vvterm-ota",
		"scope":    "object-read-write",
		"prefixes": "pr-{{.pr}}/",
		"ttl":      "15m",
	})

	before := time.Now()
	resp := readR2Creds(t, ctx, b, storage, "r2-creds/vvterm-ota", map[string]interface{}{
		"params": "pr=154",
	})
	after := time.Now()
	if resp == nil || resp.IsError() {
		t.Fatalf("read: %v", resp)
	}
	if resp.Secret == nil {
		t.Fatal("expected a leased secret")
	}

	// --- The parent token request ---
	mock.mu.Lock()
	createBody := mock.createBody
	mock.mu.Unlock()
	if createBody == nil {
		t.Fatal("cloudflare mock never saw a token creation")
	}
	policies, ok := createBody["policies"].([]interface{})
	if !ok || len(policies) != 1 {
		t.Fatalf("policies: %v", createBody["policies"])
	}
	pol := policies[0].(map[string]interface{})
	pgs := pol["permission_groups"].([]interface{})
	if pg := pgs[0].(map[string]interface{}); pg["id"] != "pg-r2-bucket-write" {
		t.Errorf("parent permission group: %v", pg)
	}
	resources := pol["resources"].(map[string]interface{})
	wantResource := "com.cloudflare.edge.r2.bucket." + testAccountID + "_default_vvterm-ota"
	if resources[wantResource] != "*" {
		t.Errorf("parent resources: %v", resources)
	}
	expiresOn, err := time.Parse(time.RFC3339, createBody["expires_on"].(string))
	if err != nil {
		t.Fatalf("expires_on: %v", err)
	}
	// Parent must outlive the temp credential by the margin.
	wantExpiry := before.Add(15*time.Minute + r2ParentExpiryMargin)
	if expiresOn.Before(wantExpiry.Add(-time.Minute)) || expiresOn.After(after.Add(15*time.Minute+r2ParentExpiryMargin+time.Minute)) {
		t.Errorf("expires_on %v not within temp TTL + margin of now", expiresOn)
	}

	// --- The returned S3 triple ---
	accessKeyID, _ := resp.Data["access_key_id"].(string)
	secretAccessKey, _ := resp.Data["secret_access_key"].(string)
	sessionToken, _ := resp.Data["session_token"].(string)

	if accessKeyID != testMintedID {
		t.Errorf("access_key_id must be the parent token id, got %q", accessKeyID)
	}
	if resp.Data["endpoint"] != "https://"+testAccountID+".r2.cloudflarestorage.com" {
		t.Errorf("endpoint: %v", resp.Data["endpoint"])
	}
	if resp.Data["bucket"] != "vvterm-ota" {
		t.Errorf("bucket: %v", resp.Data["bucket"])
	}

	// The parent secret (token value) must never appear in the response.
	for k, v := range resp.Data {
		if s, ok := v.(string); ok && strings.Contains(s, testMintedValue) {
			t.Errorf("response field %q leaks the parent token value", k)
		}
	}

	// Session token decodes to the JWT; signature verifies with the parent
	// secret = hex sha256 of the minted token value.
	jwt := decodeSessionJWT(t, sessionToken)
	parentSecretSum := sha256.Sum256([]byte(testMintedValue))
	claims := verifyJWT(t, jwt, hex.EncodeToString(parentSecretSum[:]))

	if claims["bucket"] != "vvterm-ota" {
		t.Errorf("bucket claim: %v", claims["bucket"])
	}
	if claims["scope"] != "object-read-write" {
		t.Errorf("scope claim: %v", claims["scope"])
	}
	// No actions on this role, so the JWT must carry scope (and omit actions).
	if _, present := claims["actions"]; present {
		t.Errorf("actions must be omitted when the role sets none: %v", claims["actions"])
	}
	if claims["iss"] != testMintedID {
		t.Errorf("iss claim: %v", claims["iss"])
	}
	if claims["sub"] != testAccountID {
		t.Errorf("sub claim: %v", claims["sub"])
	}
	if claims["aud"] != testAccountID+".r2.cloudflarestorage.com" {
		t.Errorf("aud claim: %v", claims["aud"])
	}
	exp := int64(claims["exp"].(float64))
	iat := int64(claims["iat"].(float64))
	if exp-iat != 900 {
		t.Errorf("jwt lifetime = %ds, want 900", exp-iat)
	}
	if iat < before.Unix() || iat > after.Unix() {
		t.Errorf("iat %d outside test window [%d, %d]", iat, before.Unix(), after.Unix())
	}
	paths := claims["paths"].(map[string]interface{})
	prefixPaths := paths["prefixPaths"].([]interface{})
	if len(prefixPaths) != 1 || prefixPaths[0] != "pr-154/" {
		t.Errorf("prefixPaths claim: %v", prefixPaths)
	}

	// secret_access_key = hex sha256 of the JWT.
	sum := sha256.Sum256([]byte(jwt))
	if secretAccessKey != hex.EncodeToString(sum[:]) {
		t.Errorf("secret_access_key does not match sha256(jwt)")
	}

	// --- Lease: TTL = temp TTL, not renewable ---
	if resp.Secret.TTL != 15*time.Minute {
		t.Errorf("lease ttl: %v", resp.Secret.TTL)
	}
	if resp.Secret.Renewable {
		t.Error("temp credentials must not be renewable")
	}

	// --- Revoke deletes the parent token ---
	revResp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation,
		Path:      "r2-creds/vvterm-ota",
		Storage:   storage,
		Secret:    resp.Secret,
	})
	if err != nil || (revResp != nil && revResp.IsError()) {
		t.Fatalf("revoke: err=%v resp=%v", err, revResp)
	}
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.deletedIDs) != 1 || mock.deletedIDs[0] != testMintedID {
		t.Errorf("expected parent token %q deleted, got %v", testMintedID, mock.deletedIDs)
	}

	// All API calls must authenticate with the configured parent token.
	for _, h := range mock.authHeaders {
		if h != "Bearer "+testParentTok {
			t.Errorf("unexpected auth header %q", h)
		}
	}
}

func TestR2Creds_TTLClamp(t *testing.T) {
	withCFMock(t)
	ctx, b, storage := testBackend(t)
	configureAccount(t, ctx, b, storage)

	mustWrite(t, ctx, b, storage, "r2-role/clamped", map[string]interface{}{
		"bucket":  "my-bucket",
		"ttl":     "10m",
		"max_ttl": "20m",
	})

	// Read-time override within bounds is honored.
	resp := readR2Creds(t, ctx, b, storage, "r2-creds/clamped", map[string]interface{}{"ttl": "5m"})
	if resp == nil || resp.IsError() {
		t.Fatalf("read: %v", resp)
	}
	if resp.Secret.TTL != 5*time.Minute {
		t.Errorf("ttl override: %v", resp.Secret.TTL)
	}

	// Override above max_ttl is clamped.
	resp = readR2Creds(t, ctx, b, storage, "r2-creds/clamped", map[string]interface{}{"ttl": "1h"})
	if resp == nil || resp.IsError() {
		t.Fatalf("read: %v", resp)
	}
	if resp.Secret.TTL != 20*time.Minute {
		t.Errorf("expected clamp to max_ttl 20m, got %v", resp.Secret.TTL)
	}
}

func TestR2Creds_AdminScopeAndActions(t *testing.T) {
	mock := withCFMock(t)
	ctx, b, storage := testBackend(t)
	configureAccount(t, ctx, b, storage)

	mustWrite(t, ctx, b, storage, "r2-role/narrow", map[string]interface{}{
		"bucket":       "my-eu-bucket",
		"jurisdiction": "eu",
		"scope":        "object-read-write",
		"actions":      "PutObject,DeleteObject",
	})

	resp := readR2Creds(t, ctx, b, storage, "r2-creds/narrow", nil)
	if resp == nil || resp.IsError() {
		t.Fatalf("read: %v", resp)
	}

	// Jurisdiction must flow into the parent token's resource scoping.
	mock.mu.Lock()
	createBody := mock.createBody
	mock.mu.Unlock()
	pol := createBody["policies"].([]interface{})[0].(map[string]interface{})
	resources := pol["resources"].(map[string]interface{})
	wantResource := "com.cloudflare.edge.r2.bucket." + testAccountID + "_eu_my-eu-bucket"
	if resources[wantResource] != "*" {
		t.Errorf("parent resources: %v", resources)
	}

	// Jurisdiction-bound buckets are only served on their jurisdiction host,
	// and temp credentials are audience-bound to that host — both the returned
	// endpoint and the JWT aud must carry the infix.
	if got := resp.Data["endpoint"].(string); got != "https://"+testAccountID+".eu.r2.cloudflarestorage.com" {
		t.Errorf("endpoint: %v", got)
	}

	jwt := decodeSessionJWT(t, resp.Data["session_token"].(string))
	parentSecretSum := sha256.Sum256([]byte(testMintedValue))
	claims := verifyJWT(t, jwt, hex.EncodeToString(parentSecretSum[:]))
	if claims["aud"] != testAccountID+".eu.r2.cloudflarestorage.com" {
		t.Errorf("aud claim must be the eu endpoint host: %v", claims["aud"])
	}
	// When actions are set, live R2 rejects a JWT that also carries scope, so
	// scope MUST be omitted (the parent permission group still comes from
	// role.Scope — verified above via the parent token resource).
	if _, present := claims["scope"]; present {
		t.Errorf("scope must be omitted when actions are set: %v", claims["scope"])
	}
	actions := claims["actions"].([]interface{})
	if len(actions) != 2 || actions[0] != "PutObject" || actions[1] != "DeleteObject" {
		t.Errorf("actions claim: %v", actions)
	}
	if _, present := claims["paths"]; present {
		t.Errorf("paths must be omitted for an unrestricted role: %v", claims["paths"])
	}
}

func TestR2Creds_Errors(t *testing.T) {
	withCFMock(t)
	ctx, b, storage := testBackend(t)

	// Unknown role.
	resp := readR2Creds(t, ctx, b, storage, "r2-creds/nope", nil)
	if resp == nil || !resp.IsError() {
		t.Fatalf("expected error for unknown role, got %v", resp)
	}

	// Role exists but the backend is not configured (no config written).
	mustWrite(t, ctx, b, storage, "r2-role/unconfigured", map[string]interface{}{
		"bucket": "my-bucket",
	})
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "r2-creds/unconfigured",
		Storage:   storage,
	}); err == nil {
		t.Fatal("expected error when backend is not configured")
	}

	configureAccount(t, ctx, b, storage)
	mustWrite(t, ctx, b, storage, "r2-role/templated", map[string]interface{}{
		"bucket":   "my-bucket",
		"prefixes": "pr-{{.pr}}/",
	})

	// Missing template param.
	resp = readR2Creds(t, ctx, b, storage, "r2-creds/templated", nil)
	if resp == nil || !resp.IsError() {
		t.Fatalf("expected error for missing template param, got %v", resp)
	}

	// Path-unsafe template param value.
	resp = readR2Creds(t, ctx, b, storage, "r2-creds/templated", map[string]interface{}{
		"params": "pr=../other-pr",
	})
	if resp == nil || !resp.IsError() {
		t.Fatalf("expected error for unsafe param value, got %v", resp)
	}
}

func TestR2Creds_UnknownPermissionGroup(t *testing.T) {
	// A catalog without the needed R2 group must produce a clean error.
	m := &cfMock{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeCFJSON(w, []map[string]string{{"id": "pg-dns-read", "name": "DNS Read"}})
	}))
	t.Cleanup(server.Close)
	orig := cloudflareAPIBase
	cloudflareAPIBase = server.URL
	t.Cleanup(func() { cloudflareAPIBase = orig })
	_ = m

	ctx, b, storage := testBackend(t)
	configureAccount(t, ctx, b, storage)
	mustWrite(t, ctx, b, storage, "r2-role/x", map[string]interface{}{
		"bucket": "my-bucket",
	})

	resp := readR2Creds(t, ctx, b, storage, "r2-creds/x", nil)
	if resp == nil || !resp.IsError() {
		t.Fatalf("expected error for unknown permission group, got %v", resp)
	}
	if !strings.Contains(resp.Error().Error(), "Workers R2 Storage Bucket Item Write") {
		t.Errorf("error should name the missing group: %v", resp.Error())
	}
}
