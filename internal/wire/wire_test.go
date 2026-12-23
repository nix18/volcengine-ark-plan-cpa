package wire

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRewriteRequestModel(t *testing.T) {
	body := []byte(`{"model":"ark-plan/doubao-seed-2.1-pro","messages":[{"role":"user","content":"hi"}],"temperature":0.2}`)
	out, eErr := RewriteRequestModel("doubao-seed-2.1-pro", body, "openai")
	if eErr != nil {
		t.Fatalf("RewriteRequestModel error = %v", eErr)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if m["model"] != "doubao-seed-2.1-pro" {
		t.Fatalf("model = %v", m["model"])
	}
	if m["temperature"] != 0.2 {
		t.Fatalf("temperature lost: %v", m["temperature"])
	}
}

func TestPrepareRequestPromptCacheKey(t *testing.T) {
	// 1. Injects prompt_cache_key for openai & openai-response when absent.
	body := []byte(`{"model":"ark-plan/glm-5.4","messages":[{"role":"user","content":"hi"}]}`)
	for _, format := range []string{"openai", "openai-response"} {
		out, eErr := PrepareRequest("glm-5.4", "cpa_abc123", body, format)
		if eErr != nil {
			t.Fatalf("%s PrepareRequest err = %v", format, eErr)
		}
		var m map[string]any
		_ = json.Unmarshal(out, &m)
		if m["prompt_cache_key"] != "cpa_abc123" {
			t.Fatalf("%s prompt_cache_key = %v, want cpa_abc123", format, m["prompt_cache_key"])
		}
	}

	// 2. Never overwrites a client-provided prompt_cache_key.
	withExisting := []byte(`{"model":"glm-5.4","prompt_cache_key":"client-custom-key","messages":[]}`)
	out, eErr := PrepareRequest("glm-5.4", "cpa_should_not_override", withExisting, "openai")
	if eErr != nil {
		t.Fatalf("existing key err = %v", eErr)
	}
	var m map[string]any
	_ = json.Unmarshal(out, &m)
	if m["prompt_cache_key"] != "client-custom-key" {
		t.Fatalf("client prompt_cache_key was overwritten: %v", m["prompt_cache_key"])
	}

	// 3. Fills when client sent null or empty prompt_cache_key.
	withEmpty := []byte(`{"model":"glm-5.4","prompt_cache_key":"","messages":[]}`)
	out, eErr = PrepareRequest("glm-5.4", "cpa_filled", withEmpty, "openai-response")
	if eErr != nil {
		t.Fatalf("empty key err = %v", eErr)
	}
	m = nil
	_ = json.Unmarshal(out, &m)
	if m["prompt_cache_key"] != "cpa_filled" {
		t.Fatalf("expected empty prompt_cache_key to be filled, got %v", m["prompt_cache_key"])
	}

	// 4. Never injects prompt_cache_key for Anthropic Messages ("claude").
	out, eErr = PrepareRequest("glm-5.4", "cpa_abc123", body, "claude")
	if eErr != nil {
		t.Fatalf("claude err = %v", eErr)
	}
	m = nil
	_ = json.Unmarshal(out, &m)
	if _, exists := m["prompt_cache_key"]; exists {
		t.Fatalf("claude must not receive prompt_cache_key: %s", string(out))
	}
}

func TestModelRewriterPreservesAutoResolution(t *testing.T) {
	rw := NewModelRewriter("ark-plan/doubao-seed-2.1-pro", "doubao-seed-2.1-pro")
	echoed := []byte(`{"id":"1","model":"doubao-seed-2.1-pro","choices":[]}`)
	got := string(rw.Apply(echoed))
	if !strings.Contains(got, `"model":"ark-plan/doubao-seed-2.1-pro"`) {
		t.Fatalf("expected prefixed model restoration, got %s", got)
	}

	// For ark-code-latest resolving to an actual underlying model, keep the resolved model visible!
	autoRW := NewModelRewriter("ark-plan/ark-code-latest", "ark-code-latest")
	resolved := []byte(`{"id":"2","model":"doubao-seed-2.1-pro","choices":[]}`)
	if out := string(autoRW.Apply(resolved)); out != string(resolved) {
		t.Fatalf("auto resolution should remain untouched, got %s", out)
	}
}

func TestStreamPassthroughFormats(t *testing.T) {
	// OpenAI chat completions: bare JSON payloads, stop on [DONE].
	sp := NewStreamPassthrough("openai")
	evts, done, err := sp.Feed([]byte("data: {\"id\":\"1\",\"model\":\"glm-5.4\"}\n\ndata: [DONE]\n\n"))
	if err != nil || !done || len(evts) != 1 || string(evts[0]) != `{"id":"1","model":"glm-5.4"}` {
		t.Fatalf("openai stream => evts=%q done=%v err=%v", evts, done, err)
	}

	// Claude messages: verbatim SSE blocks, stop on message_stop.
	spC := NewStreamPassthrough("claude")
	chunk := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"glm-5.4\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	evts, done, err = spC.Feed([]byte(chunk))
	if err != nil || !done || len(evts) != 2 {
		t.Fatalf("claude stream => len=%d done=%v err=%v", len(evts), done, err)
	}

	// OpenAI Responses: verbatim SSE blocks, stop on response.completed.
	spR := NewStreamPassthrough("openai-response")
	rChunk := "event: response.created\ndata: {\"type\":\"response.created\"}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\"}\n\n"
	evts, done, err = spR.Feed([]byte(rChunk))
	if err != nil || !done || len(evts) != 2 {
		t.Fatalf("responses stream => len=%d done=%v err=%v", len(evts), done, err)
	}
}
