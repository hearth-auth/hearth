package hearth

import "testing"

func TestValidateDiscoveryEndpoints(t *testing.T) {
	const base = "https://auth.example.com"

	good := &oidcDiscovery{
		Issuer:        base + "/realms/acme",
		JwksURI:       base + "/realms/acme/.well-known/jwks.json",
		TokenEndpoint: base + "/realms/acme/token",
	}
	if err := validateDiscoveryEndpoints(good, base); err != nil {
		t.Fatalf("same-origin https endpoints under the base must pass: %v", err)
	}

	foreign := &oidcDiscovery{
		Issuer:        base + "/realms/acme",
		TokenEndpoint: "https://evil.example.com/token",
	}
	if err := validateDiscoveryEndpoints(foreign, base); err == nil {
		t.Fatal("a token_endpoint on a foreign origin must be rejected")
	}

	insecure := &oidcDiscovery{
		Issuer:        base,
		TokenEndpoint: "http://auth.example.com/token",
	}
	if err := validateDiscoveryEndpoints(insecure, base); err == nil {
		t.Fatal("a plain-http endpoint on a non-loopback host must be rejected")
	}

	normalized := &oidcDiscovery{
		Issuer:        "https://auth.example.com:443",
		JwksURI:       "https://AUTH.example.com/jwks",
		TokenEndpoint: base + "/token",
	}
	if err := validateDiscoveryEndpoints(normalized, base); err != nil {
		t.Fatalf("an explicit :443 and a mixed-case host are the same origin: %v", err)
	}

	const loop = "http://127.0.0.1:8420"
	loopback := &oidcDiscovery{
		Issuer:        loop,
		TokenEndpoint: loop + "/token",
	}
	if err := validateDiscoveryEndpoints(loopback, loop); err != nil {
		t.Fatalf("plain http on a loopback address must pass: %v", err)
	}
}
