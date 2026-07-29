package cloudflaresecrets

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

// defaultR2TTL is the default lifetime of a temporary R2 S3 credential.
const defaultR2TTL = 15 * time.Minute

// r2RoleEntry defines how temporary R2 S3 credentials are minted for a role:
// the bucket they are bound to, the permitted operations (scope and/or
// actions — see the r2JWTClaims doc for why these never coexist in the JWT),
// optional prefix/object restrictions, and the credential TTL.
//
// `scope` always selects the parent API token's permission group. When the
// role also pins `actions`, the JWT omits `scope` (live R2 rejects both
// together) and carries `actions` instead, which narrows the parent's broad
// capability to the listed S3 operations.
//
// Prefixes and objects are Go text/templates rendered at read time against
// caller-supplied parameters (e.g. "pr-{{.pr}}/"), so operators pin the path
// shape while CI fills in only the variable part.
type r2RoleEntry struct {
	AccountID    string        `json:"account_id,omitempty"`
	Bucket       string        `json:"bucket"`
	Jurisdiction string        `json:"jurisdiction"`
	Scope        string        `json:"scope"`
	Actions      []string      `json:"actions,omitempty"`
	Prefixes     []string      `json:"prefixes,omitempty"`
	Objects      []string      `json:"objects,omitempty"`
	TTL          time.Duration `json:"ttl"`
	MaxTTL       time.Duration `json:"max_ttl"`
}

func (r *r2RoleEntry) toResponseData() map[string]interface{} {
	return map[string]interface{}{
		"account_id":   r.AccountID,
		"bucket":       r.Bucket,
		"jurisdiction": r.Jurisdiction,
		"scope":        r.Scope,
		"actions":      r.Actions,
		"prefixes":     r.Prefixes,
		"objects":      r.Objects,
		"ttl":          int64(r.TTL.Seconds()),
		"max_ttl":      int64(r.MaxTTL.Seconds()),
	}
}

func pathR2Role(b *cloudflareBackend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "r2-role/" + framework.GenericNameRegex("name"),
			Fields: map[string]*framework.FieldSchema{
				"name": {
					Type:        framework.TypeLowerCaseString,
					Description: "Name of the R2 role.",
					Required:    true,
				},
				"account_id": {
					Type:        framework.TypeString,
					Description: "Account ID that owns the bucket. Defaults to the backend config's cloudflare_account_id.",
				},
				"bucket": {
					Type:        framework.TypeString,
					Description: "R2 bucket the temporary credentials are bound to. Required.",
					Required:    true,
				},
				"jurisdiction": {
					Type:        framework.TypeString,
					Description: `Jurisdiction of the bucket ("default", "eu", ...). Used to scope the parent token's resource.`,
					Default:     "default",
				},
				"scope": {
					Type:        framework.TypeString,
					Description: `Preset operation set: "object-read-only", "object-read-write" (default), "admin-read-only", or "admin-read-write".`,
					Default:     r2ScopeObjectReadWrite,
				},
				"actions": {
					Type:        framework.TypeCommaStringSlice,
					Description: `Optional explicit S3 actions (e.g. "PutObject,DeleteObject"). Must not exceed scope. When set, the session JWT carries actions and omits scope (live R2 rejects both together); scope still selects the parent token's permission group.`,
				},
				"prefixes": {
					Type:        framework.TypeCommaStringSlice,
					Description: `Optional key prefixes the credential may access. Go templates are rendered at read time against caller params, e.g. "pr-{{.pr}}/".`,
				},
				"objects": {
					Type:        framework.TypeCommaStringSlice,
					Description: `Optional exact object keys the credential may access. Templated like prefixes.`,
				},
				"ttl": {
					Type:        framework.TypeDurationSecond,
					Description: "Lifetime of the temporary credential in seconds. Defaults to 900.",
				},
				"max_ttl": {
					Type:        framework.TypeDurationSecond,
					Description: "Maximum ttl a read may request. Falls back to the backend config max_ttl.",
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation:   &framework.PathOperation{Callback: b.pathR2RolesRead},
				logical.CreateOperation: &framework.PathOperation{Callback: b.pathR2RolesWrite},
				logical.UpdateOperation: &framework.PathOperation{Callback: b.pathR2RolesWrite},
				logical.DeleteOperation: &framework.PathOperation{Callback: b.pathR2RolesDelete},
			},
			ExistenceCheck:  b.pathR2RoleExistenceCheck,
			HelpSynopsis:    "Manage roles used to generate temporary R2 S3 credentials.",
			HelpDescription: "An R2 role binds a bucket, an operation scope, and optional prefix/object restrictions. Reading its r2-creds endpoint mints a short-lived parent API token and derives a temporary S3 credential triple from it.",
		},
		{
			Pattern: "r2-role/?$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{Callback: b.pathR2RolesList},
			},
			HelpSynopsis:    "List the configured R2 roles.",
			HelpDescription: "List the existing R2 roles in the Cloudflare secrets backend by name.",
		},
	}
}

func (b *cloudflareBackend) pathR2RoleExistenceCheck(ctx context.Context, req *logical.Request, d *framework.FieldData) (bool, error) {
	entry, err := b.getR2Role(ctx, req.Storage, d.Get("name").(string))
	if err != nil {
		return false, fmt.Errorf("error reading r2 role: %w", err)
	}
	return entry != nil, nil
}

func (b *cloudflareBackend) pathR2RolesList(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	entries, err := req.Storage.List(ctx, "r2-role/")
	if err != nil {
		return nil, err
	}
	return logical.ListResponse(entries), nil
}

func (b *cloudflareBackend) pathR2RolesRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	entry, err := b.getR2Role(ctx, req.Storage, d.Get("name").(string))
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, nil
	}
	return &logical.Response{Data: entry.toResponseData()}, nil
}

func (b *cloudflareBackend) pathR2RolesWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name, ok := d.GetOk("name")
	if !ok {
		return logical.ErrorResponse("missing role name"), nil
	}

	role, err := b.getR2Role(ctx, req.Storage, name.(string))
	if err != nil {
		return nil, err
	}
	if role == nil {
		role = &r2RoleEntry{}
	}

	if v, ok := d.GetOk("account_id"); ok {
		role.AccountID = v.(string)
	}

	if v, ok := d.GetOk("bucket"); ok {
		role.Bucket = v.(string)
	}
	if role.Bucket == "" {
		return logical.ErrorResponse("missing bucket"), nil
	}
	if !r2BucketNameRegex.MatchString(role.Bucket) {
		return logical.ErrorResponse("invalid bucket name %q", role.Bucket), nil
	}

	if v, ok := d.GetOk("jurisdiction"); ok {
		role.Jurisdiction = v.(string)
	}
	if role.Jurisdiction == "" {
		role.Jurisdiction = "default"
	}
	if !r2JurisdictionRegex.MatchString(role.Jurisdiction) {
		return logical.ErrorResponse("invalid jurisdiction %q", role.Jurisdiction), nil
	}

	if v, ok := d.GetOk("scope"); ok {
		role.Scope = v.(string)
	}
	if role.Scope == "" {
		role.Scope = r2ScopeObjectReadWrite
	}
	if !validR2Scope(role.Scope) {
		return logical.ErrorResponse("scope must be one of %q, %q, %q, %q",
			r2ScopeObjectReadOnly, r2ScopeObjectReadWrite, r2ScopeAdminReadOnly, r2ScopeAdminReadWrite), nil
	}

	if v, ok := d.GetOk("actions"); ok {
		role.Actions = v.([]string)
	}
	if err := validateR2Actions(role.Scope, role.Actions); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	if v, ok := d.GetOk("prefixes"); ok {
		role.Prefixes = v.([]string)
	}
	for _, p := range role.Prefixes {
		if err := parseR2Template(p); err != nil {
			return logical.ErrorResponse("invalid prefix template %q: %s", p, err), nil
		}
	}

	if v, ok := d.GetOk("objects"); ok {
		role.Objects = v.([]string)
	}
	for _, o := range role.Objects {
		if err := parseR2Template(o); err != nil {
			return logical.ErrorResponse("invalid object template %q: %s", o, err), nil
		}
	}

	if v, ok := d.GetOk("ttl"); ok {
		role.TTL = time.Duration(v.(int)) * time.Second
	}
	if role.TTL <= 0 {
		role.TTL = defaultR2TTL
	}
	if v, ok := d.GetOk("max_ttl"); ok {
		role.MaxTTL = time.Duration(v.(int)) * time.Second
	}
	if role.MaxTTL > 0 && role.TTL > role.MaxTTL {
		return logical.ErrorResponse("ttl cannot exceed max_ttl"), nil
	}

	entry, err := logical.StorageEntryJSON("r2-role/"+name.(string), role)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, err
	}
	return nil, nil
}

func (b *cloudflareBackend) pathR2RolesDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if err := req.Storage.Delete(ctx, "r2-role/"+d.Get("name").(string)); err != nil {
		return nil, fmt.Errorf("error deleting r2 role: %w", err)
	}
	return nil, nil
}

func (b *cloudflareBackend) getR2Role(ctx context.Context, s logical.Storage, name string) (*r2RoleEntry, error) {
	if name == "" {
		return nil, fmt.Errorf("missing role name")
	}
	entry, err := s.Get(ctx, "r2-role/"+name)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, nil
	}
	var role r2RoleEntry
	if err := entry.DecodeJSON(&role); err != nil {
		return nil, err
	}
	return &role, nil
}
