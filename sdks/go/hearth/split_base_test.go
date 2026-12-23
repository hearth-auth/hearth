package hearth

import (
	"errors"
	"testing"
)

func TestSplitBase(t *testing.T) {
	const uuidSetting = "11111111-1111-1111-1111-111111111111"
	for _, tc := range []struct {
		name       string
		base       string
		setting    string
		wantRoot   string
		wantRealm  string
		wantIssuer string
	}{
		{"root and name", "https://h.example.com", "acme",
			"https://h.example.com", "acme", "https://h.example.com/realms/acme"},
		{"root and UUID", "https://h.example.com", uuidSetting,
			"https://h.example.com", uuidSetting, "https://h.example.com/realms/" + uuidSetting},
		{"issuer and nothing", "https://h.example.com/realms/acme", "",
			"https://h.example.com", "acme", "https://h.example.com/realms/acme"},
		{"issuer and same name", "https://h.example.com/realms/acme", "acme",
			"https://h.example.com", "acme", "https://h.example.com/realms/acme"},
		{"issuer and UUID", "https://h.example.com/realms/acme", uuidSetting,
			"https://h.example.com", "acme", "https://h.example.com/realms/acme"},
		{"path prefix", "https://h.example.com/auth/realms/acme", "acme",
			"https://h.example.com/auth", "acme", "https://h.example.com/auth/realms/acme"},
		{"trailing slash", "https://h.example.com/realms/acme/", "",
			"https://h.example.com", "acme", "https://h.example.com/realms/acme"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, issuer, realm, err := splitBase(tc.base, tc.setting)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if root != tc.wantRoot {
				t.Errorf("root = %q, want %q", root, tc.wantRoot)
			}
			if realm != tc.wantRealm {
				t.Errorf("realm = %q, want %q", realm, tc.wantRealm)
			}
			if issuer != tc.wantIssuer {
				t.Errorf("issuer = %q, want %q", issuer, tc.wantIssuer)
			}
		})
	}
}

func TestSplitBaseRejectsAConflictingRealmName(t *testing.T) {
	_, _, _, err := splitBase("https://h.example.com/realms/acme", "other")
	var cfg *ConfigurationError
	if err == nil {
		t.Fatal("expected a configuration error for a conflicting realm name")
	}
	if !errors.As(err, &cfg) {
		t.Fatalf("expected *ConfigurationError, got %T: %v", err, err)
	}
}
