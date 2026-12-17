package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestConsentDoesNotGrantPersistentTargetAuthorization(t *testing.T) {
	consentStore.Lock()
	oldPath, oldRec := consentStore.path, consentStore.rec
	consentStore.path = filepath.Join(t.TempDir(), "consent.json")
	consentStore.rec = nil
	consentStore.Unlock()
	defer func() {
		consentStore.Lock()
		consentStore.path, consentStore.rec = oldPath, oldRec
		consentStore.Unlock()
	}()
	r := httptest.NewRequest(http.MethodPost, "/api/consent", strings.NewReader(`{"agree":true}`))
	r.Header.Set("X-OracleShell-Token", token)
	w := httptest.NewRecorder()
	handleConsent(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("notice acknowledgement failed: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "默认授权") || !strings.Contains(w.Body.String(), "不替代") {
		t.Fatalf("notice claimed blanket authorization: %s", w.Body.String())
	}
}
