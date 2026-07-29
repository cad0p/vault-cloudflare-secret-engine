package cloudflaresecrets

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"text/template"
	"time"
)

// R2 temporary-credential scopes (Cloudflare "scope" claim / API "permission").
// A temporary credential can never exceed its parent token's permissions, so
// each scope maps to the parent permission group the plugin must mint.
const (
	r2ScopeObjectReadOnly  = "object-read-only"
	r2ScopeObjectReadWrite = "object-read-write"
	r2ScopeAdminReadOnly   = "admin-read-only"
	r2ScopeAdminReadWrite  = "admin-read-write"
)

// r2ScopeParentGroup maps a temp-credential scope to the Cloudflare permission
// group the parent API token needs. Bucket-scoped groups are used where
// possible so the parent is confined to the role's single bucket.
var r2ScopeParentGroup = map[string]string{
	r2ScopeObjectReadOnly:  "Workers R2 Storage Bucket Item Read",
	r2ScopeObjectReadWrite: "Workers R2 Storage Bucket Item Write",
	r2ScopeAdminReadOnly:   "Workers R2 Storage Read",
	r2ScopeAdminReadWrite:  "Workers R2 Storage Write",
}

// S3 action categories for the optional "actions" claim, per the Cloudflare
// docs. Read-category actions are allowed under any scope; write and multipart
// actions require a read-write scope so the temp credential stays within its
// parent.
var r2ReadActions = map[string]bool{
	"HeadObject":           true,
	"GetObject":            true,
	"GetBucketLocation":    true,
	"ListObjectsV1":        true,
	"ListObjectsV2":        true,
	"ListMultipartUploads": true,
	"ListParts":            true,
}

var r2WriteActions = map[string]bool{
	"PutObject":               true,
	"DeleteObject":            true,
	"DeleteObjects":           true,
	"CopyObject":              true,
	"CreateMultipartUpload":   true,
	"UploadPart":              true,
	"UploadPartCopy":          true,
	"AbortMultipartUpload":    true,
	"CompleteMultipartUpload": true,
}

func validR2Scope(scope string) bool {
	_, ok := r2ScopeParentGroup[scope]
	return ok
}

// validateR2Actions checks that every action is a known S3 operation and that
// no action exceeds what the role's scope (and therefore its parent token)
// can grant.
func validateR2Actions(scope string, actions []string) error {
	for _, a := range actions {
		if r2ReadActions[a] {
			continue
		}
		if r2WriteActions[a] {
			if scope == r2ScopeObjectReadOnly || scope == r2ScopeAdminReadOnly {
				return fmt.Errorf("action %q requires a read-write scope (scope is %q)", a, scope)
			}
			continue
		}
		return fmt.Errorf("unknown R2 action %q", a)
	}
	return nil
}

// r2Resource returns the Cloudflare policy resource that scopes a token to
// exactly one R2 bucket.
func r2BucketResource(accountID, jurisdiction, bucket string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(
		`{"com.cloudflare.edge.r2.bucket.%s_%s_%s":"*"}`, accountID, jurisdiction, bucket))
}

// r2EndpointHost returns the S3 endpoint host for an account. Temporary
// credentials are audience-bound to this host, and jurisdiction-bound
// buckets (e.g. eu) are ONLY served on their jurisdiction-specific host
// (https://developers.cloudflare.com/r2/api/tokens/) — so aud and the
// returned endpoint must both carry the jurisdiction infix.
func r2EndpointHost(accountID, jurisdiction string) string {
	if jurisdiction == "" || jurisdiction == "default" {
		return accountID + ".r2.cloudflarestorage.com"
	}
	return accountID + "." + jurisdiction + ".r2.cloudflarestorage.com"
}

// Validation patterns for role fields and read-time template parameters.
// Parameter values are deliberately kept path-safe (no "/", "\", or "..") so a
// caller can never escape the prefix shape the operator wrote into the role.
var (
	r2BucketNameRegex   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	r2JurisdictionRegex = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	r2ParamKeyRegex     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)
	r2ParamValueRegex   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// parseR2Template validates a prefix/object template at role-write time.
func parseR2Template(tmpl string) error {
	_, err := template.New("r2").Option("missingkey=error").Parse(tmpl)
	return err
}

// validateR2Params checks read-time template parameter keys and values.
func validateR2Params(params map[string]string) error {
	for k, v := range params {
		if !r2ParamKeyRegex.MatchString(k) {
			return fmt.Errorf("invalid template parameter name %q", k)
		}
		if !r2ParamValueRegex.MatchString(v) {
			return fmt.Errorf("invalid value for template parameter %q: must be 1-128 chars of [A-Za-z0-9._-], starting alphanumeric", k)
		}
	}
	return nil
}

// renderR2Templates renders prefix/object templates against read-time
// parameters. Templates come from the operator-written role; only the
// (validated) parameter values come from the caller. A reference to a
// parameter that was not supplied is an error (missingkey=error).
func renderR2Templates(kind string, templates []string, params map[string]string) ([]string, error) {
	out := make([]string, 0, len(templates))
	for _, tmpl := range templates {
		t, err := template.New("r2").Option("missingkey=error").Parse(tmpl)
		if err != nil {
			return nil, fmt.Errorf("%s template %q is invalid: %w", kind, tmpl, err)
		}
		var sb strings.Builder
		if err := t.Execute(&sb, params); err != nil {
			return nil, fmt.Errorf("%s template %q: %w", kind, tmpl, err)
		}
		if sb.Len() == 0 {
			return nil, fmt.Errorf("%s template %q rendered empty", kind, tmpl)
		}
		out = append(out, sb.String())
	}
	return out, nil
}

// r2JWTPaths is the optional path restriction of a temporary credential.
type r2JWTPaths struct {
	PrefixPaths []string `json:"prefixPaths"`
	ObjectPaths []string `json:"objectPaths"`
}

// r2JWTClaims is the JWT payload Cloudflare R2 expects for locally-signed
// temporary credentials, per the R2 docs ("Generate locally / client-side
// signing").
//
// Live-finding (cad0p/pcad.it-infra#154, comment 5120438076): live R2 rejects
// any session JWT that carries both `scope` and `actions` together with
// `InvalidArgument: X-Amz-Security-Token`, even though the docs' example
// shows them combined ("you must provide at least one"). The two are
// therefore mutually exclusive in R2 session-JWT validation: when `actions`
// is set, `scope` MUST be omitted (the parent permission group still comes
// from role.Scope at parent-mint time, so `actions` only narrows it). When
// `actions` is empty, `scope` carries the preset operation set as before.
// https://github.com/cad0p/pcad.it-infra/issues/154#issuecomment-5120438076
type r2JWTClaims struct {
	Bucket   string      `json:"bucket"`
	Scope    string      `json:"scope,omitempty"`
	Actions  []string    `json:"actions,omitempty"`
	Paths    *r2JWTPaths `json:"paths,omitempty"`
	Issuer   string      `json:"iss"`
	Subject  string      `json:"sub"`
	Audience string      `json:"aud"`
	IssuedAt int64       `json:"iat"`
	Expiry   int64       `json:"exp"`
}

// r2ParentS3 derives the parent S3 credential pair from a minted Cloudflare
// API token: the access key ID is the token ID and the secret access key is
// the lowercase hex SHA-256 of the token value.
func r2ParentS3(tokenID, tokenValue string) (accessKeyID, secretAccessKey string) {
	sum := sha256.Sum256([]byte(tokenValue))
	return tokenID, hex.EncodeToString(sum[:])
}

// signR2TempJWT builds and HS256-signs the temporary-credential JWT with the
// parent secret access key. R2 validates this signature and the registered
// claims (iss = parent access key ID, sub = account ID, aud = endpoint host)
// on every S3 request that presents the derived session token.
func signR2TempJWT(accountID, jurisdiction, parentAccessKeyID, parentSecret string, claims r2JWTClaims, now time.Time, ttl time.Duration) (string, error) {
	claims.Issuer = parentAccessKeyID
	claims.Subject = accountID
	claims.Audience = r2EndpointHost(accountID, jurisdiction)
	claims.IssuedAt = now.Unix()
	claims.Expiry = now.Add(ttl).Unix()

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(payloadJSON)

	signingInput := header + "." + payload
	mac := hmac.New(sha256.New, []byte(parentSecret))
	mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// deriveR2TempCredentials converts a signed JWT into the S3 credential triple:
// the temporary access key ID is the parent's, the temporary secret access key
// is the lowercase hex SHA-256 of the JWT, and the session token is
// base64("jwt/" + jwt).
func deriveR2TempCredentials(parentAccessKeyID, jwt string) (accessKeyID, secretAccessKey, sessionToken string) {
	sum := sha256.Sum256([]byte(jwt))
	return parentAccessKeyID,
		hex.EncodeToString(sum[:]),
		base64.StdEncoding.EncodeToString([]byte("jwt/" + jwt))
}
