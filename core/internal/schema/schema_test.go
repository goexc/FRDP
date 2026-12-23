package schema

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestEventEmitterRedactsJSONEscapedAndPEMSecrets(t *testing.T) {
	var buf bytes.Buffer
	em := NewEventEmitter(&buf)

	specialSecret := `tok"en\1<&>secret`
	shortPrefix := `tok"en`
	pemSecret := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\nSECONDLINEOFPRIVATEKEYBODY1234567890ABCDEF\n-----END PRIVATE KEY-----"

	// Register shorter secret first to verify longest-first sorting prevents partial leak.
	em.AddSecret(shortPrefix)
	em.AddSecret(specialSecret)
	em.AddSecret(pemSecret)

	em.Log("warn", "failed with "+specialSecret+" and key "+pemSecret)
	em.Error("err "+specialSecret, map[string]any{
		"detail": "nested " + specialSecret,
		"items":  []any{"arr " + pemSecret, "line SECONDLINEOFPRIVATEKEYBODY1234567890ABCDEF"},
	})
	em.State("error", "127.0.0.1:"+specialSecret, "remote-"+specialSecret, "nat-"+specialSecret, "msg")

	output := buf.String()
	for _, forbidden := range []string{
		specialSecret,
		`tok\"en\\1`,
		`\u003c`,
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ",
		"SECONDLINEOFPRIVATEKEYBODY1234567890ABCDEF",
		`en\1`,
	} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("secret or escaped variant %q leaked in NDJSON output:\n%s", forbidden, output)
		}
	}

	// Every emitted line must remain valid JSON.
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 NDJSON lines, got %d", len(lines))
	}
	for i, line := range lines {
		var ev EngineEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("line %d is invalid JSON: %v\n%s", i, err, line)
		}
	}
}

func TestEventEmitterPreservesResultDataWhileRedactingMessage(t *testing.T) {
	var buf bytes.Buffer
	em := NewEventEmitter(&buf)
	secret := "intentional-ipc-return-secret-999"
	em.AddSecret(secret)

	em.Result(map[string]string{"authToken": secret}, "generated token "+secret)

	var ev EngineEvent
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &ev); err != nil {
		t.Fatalf("unmarshal result event: %v", err)
	}
	if strings.Contains(ev.Message, secret) {
		t.Fatalf("expected secret in result message to be redacted, got %q", ev.Message)
	}
	dataMap, ok := ev.Data.(map[string]any)
	if !ok || dataMap["authToken"] != secret {
		t.Fatalf("expected structured result Data to remain intact for private stdout IPC, got %#v", ev.Data)
	}
}
