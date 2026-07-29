package cloudflaresecrets

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestR2ParentS3(t *testing.T) {
	// The parent S3 pair is (token id, lowercase hex SHA-256 of token value).
	id, secret := r2ParentS3("tokid123", "token-value")
	if id != "tokid123" {
		t.Fatalf("expected access key id to be the token id, got %q", id)
	}
	want := sha256.Sum256([]byte("token-value"))
	if secret != hex.EncodeToString(want[:]) {
		t.Fatalf("expected secret %x, got %q", want, secret)
	}
}

func TestValidateR2Actions(t *testing.T) {
	cases := []struct {
		name    string
		scope   string
		actions []string
		wantErr bool
	}{
		{"no actions", r2ScopeObjectReadWrite, nil, false},
		{"read actions under read-only", r2ScopeObjectReadOnly, []string{"GetObject", "HeadObject"}, false},
		{"write actions under read-write", r2ScopeObjectReadWrite, []string{"PutObject", "DeleteObject"}, false},
		{"multipart under admin read-write", r2ScopeAdminReadWrite, []string{"CreateMultipartUpload", "UploadPart"}, false},
		{"write action under read-only", r2ScopeObjectReadOnly, []string{"PutObject"}, true},
		{"write action under admin read-only", r2ScopeAdminReadOnly, []string{"DeleteObject"}, true},
		{"unknown action", r2ScopeObjectReadWrite, []string{"LaunchMissiles"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateR2Actions(c.scope, c.actions)
			if c.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !c.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestRenderR2Templates(t *testing.T) {
	out, err := renderR2Templates("prefix", []string{"pr-{{.pr}}/", "shared/"}, map[string]string{"pr": "154"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(out) != 2 || out[0] != "pr-154/" || out[1] != "shared/" {
		t.Fatalf("unexpected render: %v", out)
	}

	// A missing parameter must fail loudly rather than render "<no value>".
	if _, err := renderR2Templates("prefix", []string{"pr-{{.pr}}/"}, nil); err == nil {
		t.Fatal("expected error for missing template param")
	}

	// Bad template syntax must fail.
	if _, err := renderR2Templates("prefix", []string{"pr-{{.pr}/"}, map[string]string{"pr": "1"}); err == nil {
		t.Fatal("expected error for malformed template")
	}
}

func TestValidateR2Params(t *testing.T) {
	valid := map[string]string{"pr": "154", "branch": "feature-x.1_2"}
	if err := validateR2Params(valid); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	invalid := []map[string]string{
		{"pr": "../escape"},              // path escape attempt
		{"pr": "a/b"},                    // slash lets a caller break out of the prefix shape
		{"pr": ""},                       // empty
		{"1bad": "x"},                    // keys must start with a letter
		{"pr": strings.Repeat("x", 200)}, // overlong
	}
	for _, p := range invalid {
		if err := validateR2Params(p); err == nil {
			t.Errorf("expected error for %v", p)
		}
	}
}

// decodeSessionJWT extracts the signed JWT from a base64("jwt/"+jwt) session
// token.
func decodeSessionJWT(t *testing.T, sessionToken string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(sessionToken)
	if err != nil {
		t.Fatalf("session token is not standard base64: %v", err)
	}
	if !strings.HasPrefix(string(raw), "jwt/") {
		t.Fatalf("session token does not start with jwt/: %q", raw)
	}
	return strings.TrimPrefix(string(raw), "jwt/")
}

// verifyJWT parses a signed JWT and checks its HS256 signature against key.
func verifyJWT(t *testing.T, jwt, key string) map[string]interface{} {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}

	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("bad header encoding: %v", err)
	}
	var header map[string]interface{}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		t.Fatalf("bad header json: %v", err)
	}
	if header["alg"] != "HS256" || header["typ"] != "JWT" {
		t.Fatalf("unexpected header: %v", header)
	}

	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	wantSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if parts[2] != wantSig {
		t.Fatal("JWT signature does not verify with the parent secret")
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("bad payload encoding: %v", err)
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		t.Fatalf("bad payload json: %v", err)
	}
	return claims
}

func TestSignAndDerive_EndToEnd(t *testing.T) {
	accountID := "4793d734c0b8e484dfc37ec392b5fa8a"
	tokenID := "f267e341f3dd4697bd3b9f71dd96247f"
	tokenValue := "some-cloudflare-api-token-value"

	parentAccessKeyID, parentSecret := r2ParentS3(tokenID, tokenValue)
	if parentAccessKeyID != tokenID {
		t.Fatal("parent access key id must be the token id")
	}

	now := time.Unix(1_800_000_000, 0)
	ttl := 15 * time.Minute
	claims := r2JWTClaims{
		Bucket: "vvterm-ota",
		Scope:  r2ScopeObjectReadWrite,
		Paths:  &r2JWTPaths{PrefixPaths: []string{"pr-154/"}, ObjectPaths: []string{}},
	}

	jwt, err := signR2TempJWT(accountID, "default", parentAccessKeyID, parentSecret, claims, now, ttl)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	// Signature verifies with the parent secret (hex SHA-256 of token value).
	got := verifyJWT(t, jwt, parentSecret)

	if got["bucket"] != "vvterm-ota" {
		t.Errorf("bucket claim: %v", got["bucket"])
	}
	if got["scope"] != r2ScopeObjectReadWrite {
		t.Errorf("scope claim: %v", got["scope"])
	}
	if got["iss"] != tokenID {
		t.Errorf("iss claim: %v", got["iss"])
	}
	if got["sub"] != accountID {
		t.Errorf("sub claim: %v", got["sub"])
	}
	if got["aud"] != accountID+".r2.cloudflarestorage.com" {
		t.Errorf("aud claim: %v", got["aud"])
	}
	if got["iat"] != float64(now.Unix()) {
		t.Errorf("iat claim: %v", got["iat"])
	}
	if got["exp"] != float64(now.Add(ttl).Unix()) {
		t.Errorf("exp claim: %v", got["exp"])
	}
	paths, ok := got["paths"].(map[string]interface{})
	if !ok {
		t.Fatalf("paths claim missing: %v", got)
	}
	prefixes, ok := paths["prefixPaths"].([]interface{})
	if !ok || len(prefixes) != 1 || prefixes[0] != "pr-154/" {
		t.Errorf("prefixPaths claim: %v", paths["prefixPaths"])
	}

	// Derive the S3 triple from the JWT.
	ak, sk, st := deriveR2TempCredentials(parentAccessKeyID, jwt)
	if ak != tokenID {
		t.Errorf("temp access key id must reuse the parent's, got %q", ak)
	}
	wantSK := sha256.Sum256([]byte(jwt))
	if sk != hex.EncodeToString(wantSK[:]) {
		t.Errorf("temp secret must be hex sha256 of the jwt, got %q", sk)
	}
	if decoded := decodeSessionJWT(t, st); decoded != jwt {
		t.Errorf("session token must decode to jwt/<jwt>")
	}
}

func TestSignR2TempJWT_OmitsEmptyOptionalClaims(t *testing.T) {
	jwt, err := signR2TempJWT("acct", "default", "keyid", "secret", r2JWTClaims{
		Bucket: "b",
		Scope:  r2ScopeObjectReadOnly,
	}, time.Unix(1_800_000_000, 0), time.Minute)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	got := verifyJWT(t, jwt, "secret")
	if _, present := got["actions"]; present {
		t.Errorf("actions must be omitted when empty: %v", got["actions"])
	}
	if _, present := got["paths"]; present {
		t.Errorf("paths must be omitted when unrestricted: %v", got["paths"])
	}
}

// TestSignR2TempJWT_ScopeAndActionsAreMutuallyExclusive locks the live-R2
// finding that a session JWT must not carry both scope and actions: the
// caller is responsible for leaving Scope empty when Actions is set (see
// pathR2CredsRead), but this test pins the expected wire shape for each
// branch so a regression in the claims struct or signing is caught here.
// Refs cad0p/pcad.it-infra#154 comment 5120438076.
func TestSignR2TempJWT_ScopeAndActionsAreMutuallyExclusive(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)

	// Actions branch: scope left empty → JWT carries actions, no scope.
	jwt, err := signR2TempJWT("acct", "default", "keyid", "secret", r2JWTClaims{
		Bucket:  "b",
		Actions: []string{"PutObject", "DeleteObject"},
	}, now, time.Minute)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	got := verifyJWT(t, jwt, "secret")
	if _, present := got["scope"]; present {
		t.Errorf("scope must be omitted when actions are set: %v", got["scope"])
	}
	actions, ok := got["actions"].([]interface{})
	if !ok || len(actions) != 2 || actions[0] != "PutObject" || actions[1] != "DeleteObject" {
		t.Errorf("actions claim: %v", got["actions"])
	}

	// Scope branch: no actions → JWT carries scope, no actions.
	jwt2, err := signR2TempJWT("acct", "default", "keyid", "secret", r2JWTClaims{
		Bucket: "b",
		Scope:  r2ScopeObjectReadWrite,
	}, now, time.Minute)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	got2 := verifyJWT(t, jwt2, "secret")
	if got2["scope"] != r2ScopeObjectReadWrite {
		t.Errorf("scope claim: %v", got2["scope"])
	}
	if _, present := got2["actions"]; present {
		t.Errorf("actions must be omitted when scope is set: %v", got2["actions"])
	}
}
