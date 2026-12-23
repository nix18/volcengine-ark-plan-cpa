package catalog

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"volcengine-ark-plan-cpa/internal/config"
	"volcengine-ark-plan-cpa/internal/volc"
)

type stubHTTP func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)

func (f stubHTTP) Do(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	return f(ctx, req)
}

func TestBuiltinCatalogAndCustomModels(t *testing.T) {
	cfg, err := config.Load([]byte("custom-models: [\"doubao-seed-next\"]\n"))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	mgr := New(cfg)
	mgr.SeedBuiltin()
	models := mgr.Models()
	if len(models) != len(builtinCatalog)+1 {
		t.Fatalf("len(models) = %d, want %d", len(models), len(builtinCatalog)+1)
	}
	if models[0].ShortID != AutoModelID || models[0].PublicID != "ark-plan/ark-code-latest" {
		t.Fatalf("first model = %+v, want ark-code-latest", models[0])
	}
	if rec, ok := mgr.Lookup("ark-plan/doubao-seed-next"); !ok || rec.ShortID != "doubao-seed-next" || rec.Source != "custom" {
		t.Fatalf("custom model lookup failed: %+v (%v)", rec, ok)
	}
}

func TestRefreshLiveMergeAndStaleFallback(t *testing.T) {
	cfg, err := config.Load([]byte("custom-models: [\"my-custom-id\"]\n"))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	mgr := New(cfg)

	failNext := false
	client := &volc.Client{
		HTTP: stubHTTP(func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if failNext {
				return pluginapi.HTTPResponse{StatusCode: http.StatusInternalServerError, Body: []byte("boom")}, nil
			}
			raw, _ := json.Marshal(map[string]any{
				"Result": map[string]any{
					"Data": []map[string]any{{
						"VirtualModelID": "glm-5.4",
						"ModelCapability": map[string]any{
							"ContextWindow":       200000,
							"MaxCompletionTokens": 32768,
							"InputModalities":     []string{"text", "image"},
							"OutputModalities":    []string{"text"},
						},
					}},
				},
			})
			return pluginapi.HTTPResponse{StatusCode: 200, Body: raw}, nil
		}),
	}

	creds := volc.Credentials{AccessKeyID: "AKLT1", SecretAccessKey: "sk-1"}
	if err := mgr.Refresh(context.Background(), client, creds, "personal", "max"); err != nil {
		t.Fatalf("Refresh error = %v", err)
	}
	if mgr.Source() != "live" {
		t.Fatalf("Source = %q, want live", mgr.Source())
	}
	// Live list + ensured ark-code-latest + custom model = 3 models.
	if got := len(mgr.Models()); got != 3 {
		t.Fatalf("len(Models) = %d, want 3: %+v", got, mgr.Models())
	}
	if _, ok := mgr.Lookup("ark-plan/ark-code-latest"); !ok {
		t.Fatalf("ark-code-latest should always be merged into live catalog")
	}
	if _, ok := mgr.Lookup("ark-plan/my-custom-id"); !ok {
		t.Fatalf("custom-models should always be merged into live catalog")
	}

	// Refresh failure retains stale live snapshot when stale-while-unavailable is true.
	failNext = true
	if err := mgr.Refresh(context.Background(), client, creds, "personal", "max"); err == nil {
		t.Fatalf("expected error on 500")
	}
	if len(mgr.Models()) != 3 || mgr.Source() != "live" {
		t.Fatalf("expected stale live catalog to be retained, got len=%d source=%q", len(mgr.Models()), mgr.Source())
	}
}
