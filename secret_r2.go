package cloudflaresecrets

import (
	"context"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

// r2S3CredsType is the secret type registered for temporary R2 S3 credential
// triples. These secrets are intentionally not renewable: the credential's
// expiry is baked into its signed JWT, so renewal could only extend the Vault
// lease, not the credential — a fresh read is required instead.
const r2S3CredsType = "r2_s3_credentials"

func secretR2Creds(b *cloudflareBackend) *framework.Secret {
	return &framework.Secret{
		Type: r2S3CredsType,
		Fields: map[string]*framework.FieldSchema{
			"access_key_id": {
				Type:        framework.TypeString,
				Description: "Temporary R2 access key ID.",
			},
			"secret_access_key": {
				Type:        framework.TypeString,
				Description: "Temporary R2 secret access key.",
			},
			"session_token": {
				Type:        framework.TypeString,
				Description: "Temporary R2 session token (sent as X-Amz-Security-Token).",
			},
		},
		Revoke: b.secretR2CredsRevoke,
	}
}

// secretR2CredsRevoke deletes the parent Cloudflare API token when the lease
// expires or is explicitly revoked. Cloudflare kills all temporary credentials
// derived from a parent the moment it is revoked, so this also invalidates the
// S3 triple ahead of its JWT expiry.
func (b *cloudflareBackend) secretR2CredsRevoke(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	return b.revokeCloudflareToken(ctx, req)
}
