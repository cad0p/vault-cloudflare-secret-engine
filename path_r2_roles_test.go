package cloudflaresecrets

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

func testBackend(t *testing.T) (context.Context, logical.Backend, logical.Storage) {
	t.Helper()
	ctx := context.Background()
	storage := &logical.InmemStorage{}
	conf := logical.TestBackendConfig()
	conf.StorageView = storage
	b, err := Factory(ctx, conf)
	if err != nil {
		t.Fatalf("factory: %v", err)
	}
	return ctx, b, storage
}

// writeRaw performs a create/update and returns the response without failing
// the test, so validation errors can be asserted.
func writeRaw(t *testing.T, ctx context.Context, b logical.Backend, s logical.Storage, path string, data map[string]interface{}) *logical.Response {
	t.Helper()
	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      path,
		Storage:   s,
		Data:      data,
	})
	if err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return resp
}

func TestR2Role_CRUD(t *testing.T) {
	ctx, b, storage := testBackend(t)

	mustWrite(t, ctx, b, storage, "r2-role/vvterm-ota", map[string]interface{}{
		"bucket":   "vvterm-ota",
		"scope":    "object-read-write",
		"prefixes": "pr-{{.pr}}/",
		"ttl":      "15m",
		"max_ttl":  "30m",
	})

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "r2-role/vvterm-ota",
		Storage:   storage,
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("read: err=%v resp=%v", err, resp)
	}
	if resp == nil {
		t.Fatal("expected role back, got nil")
	}
	if resp.Data["bucket"] != "vvterm-ota" {
		t.Errorf("bucket: %v", resp.Data["bucket"])
	}
	if resp.Data["jurisdiction"] != "default" {
		t.Errorf("jurisdiction default: %v", resp.Data["jurisdiction"])
	}
	if resp.Data["ttl"] != int64(900) {
		t.Errorf("ttl: %v", resp.Data["ttl"])
	}
	prefixes, ok := resp.Data["prefixes"].([]string)
	if !ok || len(prefixes) != 1 || prefixes[0] != "pr-{{.pr}}/" {
		t.Errorf("prefixes: %v", resp.Data["prefixes"])
	}

	// List.
	lresp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ListOperation,
		Path:      "r2-role/",
		Storage:   storage,
	})
	if err != nil || (lresp != nil && lresp.IsError()) {
		t.Fatalf("list: err=%v resp=%v", err, lresp)
	}
	keys, ok := lresp.Data["keys"].([]string)
	if !ok || len(keys) != 1 || keys[0] != "vvterm-ota" {
		t.Fatalf("list keys: %v", lresp.Data["keys"])
	}

	// Delete.
	dresp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.DeleteOperation,
		Path:      "r2-role/vvterm-ota",
		Storage:   storage,
	})
	if err != nil || (dresp != nil && dresp.IsError()) {
		t.Fatalf("delete: err=%v resp=%v", err, dresp)
	}
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "r2-role/vvterm-ota",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("read after delete: %v", err)
	}
	if resp != nil {
		t.Fatal("expected nil after delete")
	}
}

func TestR2Role_Defaults(t *testing.T) {
	ctx, b, storage := testBackend(t)

	mustWrite(t, ctx, b, storage, "r2-role/minimal", map[string]interface{}{
		"bucket": "my-bucket",
	})

	role, err := b.(*cloudflareBackend).getR2Role(ctx, storage, "minimal")
	if err != nil || role == nil {
		t.Fatalf("getR2Role: %v", err)
	}
	if role.Scope != r2ScopeObjectReadWrite {
		t.Errorf("scope default: %q", role.Scope)
	}
	if role.Jurisdiction != "default" {
		t.Errorf("jurisdiction default: %q", role.Jurisdiction)
	}
	if role.TTL != defaultR2TTL {
		t.Errorf("ttl default: %v", role.TTL)
	}
}

func TestR2Role_Validation(t *testing.T) {
	ctx, b, storage := testBackend(t)

	cases := []struct {
		name string
		data map[string]interface{}
		want string
	}{
		{
			"missing bucket",
			map[string]interface{}{"scope": "object-read-write"},
			"bucket",
		},
		{
			"bad bucket name",
			map[string]interface{}{"bucket": "Bad_Bucket!"},
			"invalid bucket",
		},
		{
			"bad jurisdiction",
			map[string]interface{}{"bucket": "ok-bucket", "jurisdiction": "EU"},
			"jurisdiction",
		},
		{
			"bad scope",
			map[string]interface{}{"bucket": "ok-bucket", "scope": "god-mode"},
			"scope",
		},
		{
			"unknown action",
			map[string]interface{}{"bucket": "ok-bucket", "actions": "FlyToMoon"},
			"unknown R2 action",
		},
		{
			"write action under read-only scope",
			map[string]interface{}{"bucket": "ok-bucket", "scope": "object-read-only", "actions": "PutObject"},
			"read-write scope",
		},
		{
			"bad prefix template",
			map[string]interface{}{"bucket": "ok-bucket", "prefixes": "pr-{{.pr}/"},
			"prefix template",
		},
		{
			"ttl exceeds max_ttl",
			map[string]interface{}{"bucket": "ok-bucket", "ttl": "1h", "max_ttl": "15m"},
			"ttl cannot exceed max_ttl",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp := writeRaw(t, ctx, b, storage, "r2-role/bad", c.data)
			if resp == nil || !resp.IsError() {
				t.Fatalf("expected error response containing %q, got %v", c.want, resp)
			}
			if !strings.Contains(resp.Error().Error(), c.want) {
				t.Fatalf("error %q does not contain %q", resp.Error(), c.want)
			}
		})
	}
}
