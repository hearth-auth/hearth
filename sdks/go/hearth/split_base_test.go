package hearth

import (
	"errors"
	"testing"
)

func TestSplitBase(t *testing.T) {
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
		{"issuer and nothing", "https://h.example.com/realms/acme", "",
			"https://h.example.com", "acme", "https://h.example.com/realms/acme"},
		{"issuer and same name", "https://h.example.com/realms/acme", "acme",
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

func TestSplitBaseRejects(t *testing.T) {
	const uuidSetting = "11111111-1111-1111-1111-111111111111"
	for _, tc := range []struct {
		name    string
		base    string
		setting string
	}{
		{"a realm UUID setting", "https://h.example.com", uuidSetting},
		{"a realm UUID even next to an address", "https://h.example.com/realms/acme", uuidSetting},
		{"a realm name that conflicts with the address", "https://h.example.com/realms/acme", "other"},
		{"a base URL with a query", "https://h.example.com/realms/acme?x=1", ""},
		{"a base URL with a fragment", "https://h.example.com/realms/acme#x", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := splitBase(tc.base, tc.setting)
			var cfg *ConfigurationError
			if err == nil {
				t.Fatal("expected a configuration error")
			}
			if !errors.As(err, &cfg) {
				t.Fatalf("expected *ConfigurationError, got %T: %v", err, err)
			}
		})
	}
}
