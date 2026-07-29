package cloudflaresecrets

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

// r2ParentExpiryMargin is added to the temporary credential's TTL when setting
// the parent API token's Cloudflare-side expiry. Cloudflare kills derived
// temporary credentials the moment the parent token is revoked or expires, so
// the parent must outlive the temp credential by a small margin; Vault's lease
// (TTL = temp TTL) is what actually bounds the parent's life in the normal
// case, and expires_on is the backstop if revocation never happens.
const r2ParentExpiryMargin = 5 * time.Minute

func pathR2Creds(b *cloudflareBackend) *framework.Path {
	return &framework.Path{
		Pattern: "r2-creds/" + framework.GenericNameRegex("name"),
		Fields: map[string]*framework.FieldSchema{
			"name": {
				Type:        framework.TypeLowerCaseString,
				Description: "Name of the R2 role to generate credentials from.",
				Required:    true,
			},
			"ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Optional credential lifetime override in seconds. Capped by the role's max_ttl.",
			},
			"params": {
				Type:        framework.TypeKVPairs,
				Description: "Template parameters for the role's prefixes/objects, as k=v pairs (e.g. params=pr=154). Values must be path-safe.",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation:   &framework.PathOperation{Callback: b.pathR2CredsRead},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.pathR2CredsRead},
		},
		HelpSynopsis:    "Generate temporary R2 S3 credentials from a role.",
		HelpDescription: "Mints a short-lived, bucket-scoped Cloudflare API token (the parent), derives an R2 temporary S3 credential triple from it via local JWT signing, and returns only the derived triple. The parent token is leased by Vault and deleted on expiry, which also kills the derived credential.",
	}
}

func (b *cloudflareBackend) pathR2CredsRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	roleName := d.Get("name").(string)

	role, err := b.getR2Role(ctx, req.Storage, roleName)
	if err != nil {
		return nil, err
	}
	if role == nil {
		return logical.ErrorResponse("r2 role %q does not exist", roleName), nil
	}

	config, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if config == nil {
		return nil, errBackendNotConfigured
	}

	// R2 tokens are account-owned; a user-context-only config cannot mint them.
	accountID := role.AccountID
	if accountID == "" {
		accountID = config.AccountID
	}
	if accountID == "" {
		return logical.ErrorResponse("r2 role %q has no account_id and the config sets none", roleName), nil
	}
	parentToken, err := config.parentTokenFor(tokenTypeAccount)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	// Lease bounds: read-time override < role ttl < default; capped by
	// role max_ttl, falling back to the config max_ttl.
	ttl := role.TTL
	if ttl <= 0 {
		ttl = defaultR2TTL
	}
	if v, ok := d.GetOk("ttl"); ok {
		ttl = time.Duration(v.(int)) * time.Second
	}
	maxTTL := config.MaxTTL
	if role.MaxTTL > 0 {
		maxTTL = role.MaxTTL
	}
	if maxTTL > 0 && ttl > maxTTL {
		ttl = maxTTL
	}

	// Render the operator's prefix/object templates against caller params.
	params := map[string]string{}
	if v, ok := d.GetOk("params"); ok {
		params = v.(map[string]string)
	}
	if err := validateR2Params(params); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	prefixes, err := renderR2Templates("prefix", role.Prefixes, params)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	objects, err := renderR2Templates("object", role.Objects, params)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	// Mint the parent: an account API token confined to the role's bucket,
	// expiring at temp TTL + margin (see r2ParentExpiryMargin).
	scope := tokenScope{Type: tokenTypeAccount, AccountID: accountID}
	client := newCloudflareClient(parentToken)

	policies := []policy{{
		Effect:           "allow",
		Resources:        r2BucketResource(accountID, role.Jurisdiction, role.Bucket),
		PermissionGroups: []permissionGroup{{Name: r2ScopeParentGroup[role.Scope]}},
	}}
	groups, err := client.listPermissionGroups(ctx, scope)
	if err != nil {
		return nil, fmt.Errorf("error listing cloudflare permission groups: %w", err)
	}
	if err := resolvePermissionGroups(policies, groups); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	tokenReq := &createTokenRequest{
		Name:      fmt.Sprintf("vault-r2-%s-%d", roleName, time.Now().Unix()),
		Policies:  policies,
		ExpiresOn: time.Now().UTC().Add(ttl + r2ParentExpiryMargin).Format(time.RFC3339),
	}
	token, err := client.createToken(ctx, scope, tokenReq)
	if err != nil {
		return nil, fmt.Errorf("error creating cloudflare token: %w", err)
	}

	// Bridge locally: token id + value → parent S3 pair → HS256-signed JWT →
	// temporary S3 triple. Only the derived triple is returned; the parent
	// never leaves Vault.
	parentAccessKeyID, parentSecret := r2ParentS3(token.ID, token.Value)

	// Live R2 rejects any session JWT carrying both `scope` and `actions`
	// (InvalidArgument: X-Amz-Security-Token), even though the docs show them
	// combined. When the role pins explicit actions, omit `scope` from the JWT
	// entirely; `role.Scope` still drives the parent permission-group selection
	// above, so the parent grants the broad capability and `actions` narrows it.
	// See https://github.com/cad0p/pcad.it-infra/issues/154#issuecomment-5120438076
	claims := r2JWTClaims{
		Bucket:  role.Bucket,
		Actions: role.Actions,
	}
	if len(role.Actions) == 0 {
		claims.Scope = role.Scope
	}
	if len(prefixes) > 0 || len(objects) > 0 {
		claims.Paths = &r2JWTPaths{PrefixPaths: prefixes, ObjectPaths: objects}
	}

	jwt, err := signR2TempJWT(accountID, role.Jurisdiction, parentAccessKeyID, parentSecret, claims, time.Now(), ttl)
	if err != nil {
		return nil, fmt.Errorf("error signing r2 temporary credential: %w", err)
	}
	accessKeyID, secretAccessKey, sessionToken := deriveR2TempCredentials(parentAccessKeyID, jwt)

	resp := b.Secret(r2S3CredsType).Response(
		map[string]interface{}{
			"access_key_id":     accessKeyID,
			"secret_access_key": secretAccessKey,
			"session_token":     sessionToken,
			"endpoint":          "https://" + r2EndpointHost(accountID, role.Jurisdiction),
			"bucket":            role.Bucket,
			"role":              roleName,
		},
		map[string]interface{}{
			// Internal data used at revoke time: the parent token to delete.
			"token_id":   token.ID,
			"token_type": tokenTypeAccount,
			"account_id": accountID,
		},
	)
	resp.Secret.TTL = ttl
	resp.Secret.MaxTTL = ttl

	return resp, nil
}
