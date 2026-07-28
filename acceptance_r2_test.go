package cloudflaresecrets

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

// TestAcceptance_R2Lifecycle exercises the R2 temporary-credentials flow
// against the live Cloudflare API: configure the backend, create an R2 role,
// mint a temporary S3 credential, verify its structure, and revoke it —
// confirming the parent token is deleted (which also kills the derived
// credential). Skipped unless VAULT_ACC is set.
//
// Required environment:
//   - VAULT_ACC=1
//   - CLOUDFLARE_ACCOUNT_ID        account that owns the bucket
//   - CLOUDFLARE_API_TOKEN         parent token with "Account · API Tokens · Edit"
//   - CLOUDFLARE_R2_TEST_BUCKET    an existing R2 bucket in that account
//
// The test does not perform S3 operations against the bucket; exercising the
// derived credential end-to-end is left to the consuming CI (e.g. aws s3 cp).
func TestAcceptance_R2Lifecycle(t *testing.T) {
	if os.Getenv("VAULT_ACC") == "" {
		t.Skip("acceptance test; set VAULT_ACC=1 to run")
	}

	accountID := requireEnv(t, "CLOUDFLARE_ACCOUNT_ID")
	parentToken := requireEnv(t, "CLOUDFLARE_API_TOKEN")
	bucket := os.Getenv("CLOUDFLARE_R2_TEST_BUCKET")
	if bucket == "" {
		t.Skip("set CLOUDFLARE_R2_TEST_BUCKET (an existing R2 bucket in the account) to run the R2 case")
	}

	ctx := context.Background()
	storage := &logical.InmemStorage{}
	conf := logical.TestBackendConfig()
	conf.StorageView = storage
	b, err := Factory(ctx, conf)
	if err != nil {
		t.Fatalf("factory: %v", err)
	}

	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": accountID,
		"cloudflare_api_token":  parentToken,
	})
	mustWrite(t, ctx, b, storage, "r2-role/acc-test", map[string]interface{}{
		"bucket":   bucket,
		"scope":    "object-read-write",
		"prefixes": "vault-acc-test/",
		"ttl":      "15m",
	})

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "r2-creds/acc-test",
		Storage:   storage,
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("r2-creds read: err=%v resp=%v", err, resp)
	}
	if resp == nil || resp.Secret == nil {
		t.Fatal("r2-creds read returned no secret")
	}

	accessKeyID, _ := resp.Data["access_key_id"].(string)
	secretAccessKey, _ := resp.Data["secret_access_key"].(string)
	sessionToken, _ := resp.Data["session_token"].(string)
	if accessKeyID == "" || secretAccessKey == "" || sessionToken == "" {
		t.Fatalf("incomplete triple: %v", resp.Data)
	}
	t.Logf("minted r2 temp credential access_key_id=%s", accessKeyID)

	// The JWT must verify against the parent secret — but the parent token
	// value is only known to the plugin, so verify shape + claims here and
	// verify the signature indirectly: the derived secret must be the hex
	// SHA-256 of the JWT.
	jwt := decodeSessionJWT(t, sessionToken)
	sum := sha256.Sum256([]byte(jwt))
	if secretAccessKey != hex.EncodeToString(sum[:]) {
		t.Fatal("secret_access_key is not sha256(jwt)")
	}

	// Revoke: the parent token must be deleted from Cloudflare. Deleting it
	// again directly must fail.
	revResp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation,
		Path:      "r2-creds/acc-test",
		Storage:   storage,
		Secret:    resp.Secret,
	})
	if err != nil || (revResp != nil && revResp.IsError()) {
		t.Fatalf("revoke: err=%v resp=%v", err, revResp)
	}

	client := newCloudflareClient(parentToken)
	scope := tokenScope{Type: tokenTypeAccount, AccountID: accountID}
	if err := client.deleteToken(ctx, scope, accessKeyID); err == nil {
		t.Fatal("expected second delete to fail (parent token should already be revoked)")
	}
}
