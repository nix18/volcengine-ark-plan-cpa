package errclass

import (
	"strings"
	"testing"
)

func TestRedactSecrets(t *testing.T) {
	in := `Authorization: Bearer ark-secret-1234567890 x-api-key: ark-key-9876543210 ` +
		`AKTP1234567890abcdef AKLTabcdef1234567890 ` +
		`X-Security-Token: sessTokenSuperSecret123 ` +
		`https://example.com/v1?api_key=mysecret&token=tok999`
	got := Redact(in)
	for _, secret := range []string{
		"ark-secret-1234567890",
		"ark-key-9876543210",
		"AKTP1234567890abcdef",
		"AKLTabcdef1234567890",
		"sessTokenSuperSecret123",
		"mysecret",
		"tok999",
	} {
		if strings.Contains(got, secret) {
			t.Errorf("Redact leaked secret %q in output: %s", secret, got)
		}
	}
	if !strings.Contains(got, "Bearer [redacted]") || !strings.Contains(got, "ark-[redacted]") || !strings.Contains(got, "AK[redacted]") {
		t.Errorf("unexpected redacted format: %s", got)
	}
}

func TestFromStatusClassification(t *testing.T) {
	if e := FromStatus(401, "invalid key"); e.Class != ClassAuth || !e.Retryable {
		t.Fatalf("401 => %+v", e)
	}
	if e := FromStatus(429, "plan quota exceeded"); e.Class != ClassQuota || !e.Retryable {
		t.Fatalf("429 quota => %+v", e)
	}
	if e := FromStatus(429, "too many requests"); e.Class != ClassRateLimit || !e.Retryable {
		t.Fatalf("429 rate => %+v", e)
	}
	if e := FromStatus(404, "model missing"); e.Class != ClassInvalidModel || e.Retryable {
		t.Fatalf("404 => %+v", e)
	}
	if e := FromStatus(503, "unavailable"); e.Class != ClassUpstream || !e.Retryable {
		t.Fatalf("503 => %+v", e)
	}
}
