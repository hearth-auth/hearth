package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/hearth-auth/hearth/sdks/go/v5/hearth"
)

// realmBaseURL returns the base URL of the bootstrapped realm.
//
// Realm-scoped routes are keyed by the realm's *name*, and a UUID there answers
// 404; bootstrap hands back only the id, so the name is looked up.
func realmBaseURL(t *testing.T, baseURL string, bootstrap *hearth.BootstrapResponse) string {
	t.Helper()
	req, err := http.NewRequest("GET", baseURL+"/admin/realms/"+bootstrap.RealmID, nil)
	if err != nil {
		t.Fatalf("realm lookup request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+bootstrap.AccessToken)
	req.Header.Set("X-Realm-ID", bootstrap.RealmID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("realm lookup: %v", err)
	}
	defer resp.Body.Close()
	var realm struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&realm); err != nil {
		t.Fatalf("decode realm: %v", err)
	}
	if realm.Name == "" {
		t.Fatalf("realm %s has no name (status %d)", bootstrap.RealmID, resp.StatusCode)
	}
	return baseURL + "/realms/" + realm.Name
}

// testServer holds a running Hearth dev server and its bootstrap credentials.
type testServer struct {
	port      int
	baseURL   string
	cmd       *exec.Cmd
	bootstrap *hearth.BootstrapResponse
	client    *hearth.Client
}

// findFreePort finds an available port on localhost.
func findFreePort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	return port, nil
}

// hearthBinPath resolves the hearth binary path.
func hearthBinPath() string {
	// Walk up from test file to find project root
	_, filename, _, _ := runtime.Caller(0)
	projectRoot := filepath.Join(filepath.Dir(filename), "..", "..")

	targetDir := os.Getenv("CARGO_TARGET_DIR")
	if targetDir == "" {
		targetDir = filepath.Join(projectRoot, "target")
	}
	return filepath.Join(targetDir, "debug", "hearth")
}

// startServer starts a Hearth dev server and returns a testServer.
func startServer(t *testing.T) *testServer {
	t.Helper()

	// Build the binary
	buildCmd := exec.Command("cargo", "build", "--bin", "hearth", "--features", "dev-endpoints")
	_, filename, _, _ := runtime.Caller(0)
	buildCmd.Dir = filepath.Join(filepath.Dir(filename), "..", "..")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("cargo build failed: %v\n%s", err, out)
	}

	port, err := findFreePort()
	if err != nil {
		t.Fatalf("find free port: %v", err)
	}

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	cmd := exec.Command(hearthBinPath(), "serve", "--dev", "--port", fmt.Sprintf("%d", port))
	cmd.Env = append(os.Environ(), "RUST_LOG=warn")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start hearth: %v", err)
	}

	// Wait for health
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for {
		if ctx.Err() != nil {
			_ = cmd.Process.Kill() // best effort; the test is failing anyway
			t.Fatal("hearth did not start in time")
		}
		resp, err := http.Get(baseURL + "/health")
		if err == nil && resp.StatusCode == 200 {
			resp.Body.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Bootstrap
	bootstrap, err := hearth.Bootstrap(context.Background(), baseURL)
	if err != nil {
		_ = cmd.Process.Kill() // best effort; the test is failing anyway
		t.Fatalf("bootstrap: %v", err)
	}

	client := hearth.NewClient(realmBaseURL(t, baseURL, bootstrap), "")

	t.Cleanup(func() {
		// Best-effort teardown: Kill fails if the server already exited, and
		// Wait then reports the kill signal. Neither is a test failure.
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	return &testServer{
		port:      port,
		baseURL:   baseURL,
		cmd:       cmd,
		bootstrap: bootstrap,
		client:    client,
	}
}

func TestAuthCodeFlow(t *testing.T) {
	srv := startServer(t)
	ctx := context.Background()

	// 1. Register an OAuth client. Registration is an admin operation and
	// answers 401 without a bearer token.
	oauthClient, err := srv.client.RegisterClient(ctx, hearth.RegisterClientRequest{
		ClientName:   "go-test-app",
		RedirectURIs: []string{"http://localhost:3000/callback"},
		// First-party: JSON /authorize issues a code only for a client that
		// needs no consent (or holds a recorded consent).
		TrustLevel: hearth.TrustLevelFirstParty,
	}, srv.bootstrap.AccessToken)
	if err != nil {
		t.Fatalf("register client: %v", err)
	}
	if oauthClient.ClientID == "" {
		t.Fatal("client_id is empty")
	}

	// 2. Create a user
	admin := srv.client.Admin(srv.bootstrap.AccessToken, srv.bootstrap.RealmID)
	user, err := admin.CreateUser(ctx, hearth.CreateUserRequest{
		Email:       "go-alice@test.local",
		DisplayName: "Go Alice",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 3. Authorize — Hearth mandates PKCE for public clients, so derive a
	// challenge/verifier pair and send the challenge here.
	pkce, err := hearth.GeneratePKCE()
	if err != nil {
		t.Fatalf("generate pkce: %v", err)
	}
	authResp, err := srv.client.Authorize(ctx, hearth.AuthorizeRequest{
		ClientID:            oauthClient.ClientID,
		RedirectURI:         "http://localhost:3000/callback",
		Scope:               "openid profile email",
		State:               "go-state-123",
		UserID:              user.ID,
		CodeChallenge:       pkce.Challenge,
		CodeChallengeMethod: pkce.Method,
	}, srv.bootstrap.AccessToken)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	if authResp.Code == "" {
		t.Fatal("auth code is empty")
	}
	if authResp.State != "go-state-123" {
		t.Fatalf("state mismatch: got %q", authResp.State)
	}

	// 4. Exchange code for tokens — supply the matching PKCE verifier.
	tokens, err := srv.client.ExchangeCode(ctx, hearth.TokenRequest{
		ClientID:     oauthClient.ClientID,
		Code:         authResp.Code,
		RedirectURI:  "http://localhost:3000/callback",
		CodeVerifier: pkce.Verifier,
	})
	if err != nil {
		t.Fatalf("exchange code: %v", err)
	}
	if tokens.AccessToken == "" {
		t.Fatal("access_token is empty")
	}
	if tokens.RefreshToken == "" {
		t.Fatal("refresh_token is empty")
	}
	if tokens.IDToken == "" {
		t.Fatal("id_token is empty")
	}

	// 5. Call userinfo
	userinfo, err := srv.client.UserInfo(ctx, tokens.AccessToken)
	if err != nil {
		t.Fatalf("userinfo: %v", err)
	}
	if userinfo.Sub == "" {
		t.Fatal("sub is empty")
	}

	// 6. Refresh tokens
	refreshed, err := srv.client.RefreshTokens(ctx, oauthClient.ClientID, tokens.RefreshToken)
	if err != nil {
		t.Fatalf("refresh tokens: %v", err)
	}
	if refreshed.AccessToken == "" {
		t.Fatal("refreshed access_token is empty")
	}
	if refreshed.AccessToken == tokens.AccessToken {
		t.Fatal("refreshed access_token should differ from original")
	}
}

func TestAdminCRUD(t *testing.T) {
	srv := startServer(t)
	ctx := context.Background()
	admin := srv.client.Admin(srv.bootstrap.AccessToken, srv.bootstrap.RealmID)

	// === User CRUD ===

	// Create
	user, err := admin.CreateUser(ctx, hearth.CreateUserRequest{
		Email:       "go-crud@test.local",
		DisplayName: "Go CRUD User",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if user.Email != "go-crud@test.local" {
		t.Fatalf("email mismatch: %q", user.Email)
	}

	// Read
	fetched, err := admin.GetUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if fetched.ID != user.ID {
		t.Fatalf("id mismatch: %q != %q", fetched.ID, user.ID)
	}

	// Update
	newName := "Updated Go Name"
	updated, err := admin.UpdateUser(ctx, user.ID, hearth.UpdateUserRequest{
		DisplayName: &newName,
	})
	if err != nil {
		t.Fatalf("update user: %v", err)
	}
	if updated.DisplayName != "Updated Go Name" {
		t.Fatalf("display_name mismatch: %q", updated.DisplayName)
	}

	// List
	page, err := admin.ListUsers(ctx, hearth.ListOptions{Limit: 10})
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	if len(page.Items) < 1 {
		t.Fatal("expected at least 1 user")
	}

	// Delete
	if err := admin.DeleteUser(ctx, user.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}

	// Verify deleted
	_, err = admin.GetUser(ctx, user.ID)
	if err == nil {
		t.Fatal("expected error after delete")
	}
	apiErr, ok := err.(*hearth.APIError)
	if !ok || apiErr.StatusCode != 404 {
		t.Fatalf("expected 404, got: %v", err)
	}

	// === Realm read paths ===
	//
	// Realms are provisioned via hearth.yaml, not the admin API: POST and
	// PATCH /admin/realms now return 405 ("Realms are managed via
	// hearth.yaml"). Only the list and get endpoints remain, so exercise
	// those against the realm the dev server bootstrapped.

	// List
	realmPage, err := admin.ListRealms(ctx, hearth.ListOptions{Limit: 10})
	if err != nil {
		t.Fatalf("list realms: %v", err)
	}
	if len(realmPage.Items) < 1 {
		t.Fatal("expected at least 1 realm")
	}

	// Read the bootstrapped realm by ID
	fetchedRealm, err := admin.GetRealm(ctx, srv.bootstrap.RealmID)
	if err != nil {
		t.Fatalf("get realm: %v", err)
	}
	if fetchedRealm.ID != srv.bootstrap.RealmID {
		t.Fatalf("realm id mismatch: %q != %q", fetchedRealm.ID, srv.bootstrap.RealmID)
	}
}

func TestTransparentRefresh(t *testing.T) {
	srv := startServer(t)
	ctx := context.Background()

	// 1. Register client and create user
	oauthClient, err := srv.client.RegisterClient(ctx, hearth.RegisterClientRequest{
		ClientName:   "go-refresh-app",
		RedirectURIs: []string{"http://localhost:3000/callback"},
		// First-party: JSON /authorize issues a code only for a client that
		// needs no consent (or holds a recorded consent).
		TrustLevel: hearth.TrustLevelFirstParty,
	}, srv.bootstrap.AccessToken)
	if err != nil {
		t.Fatalf("register client: %v", err)
	}

	admin := srv.client.Admin(srv.bootstrap.AccessToken, srv.bootstrap.RealmID)
	user, err := admin.CreateUser(ctx, hearth.CreateUserRequest{
		Email:       "go-refresh@test.local",
		DisplayName: "Go Refresh User",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 2. Get initial tokens via auth code flow (PKCE is mandatory).
	pkce, err := hearth.GeneratePKCE()
	if err != nil {
		t.Fatalf("generate pkce: %v", err)
	}
	authResp, err := srv.client.Authorize(ctx, hearth.AuthorizeRequest{
		ClientID:            oauthClient.ClientID,
		RedirectURI:         "http://localhost:3000/callback",
		Scope:               "openid profile email",
		State:               "refresh-test",
		UserID:              user.ID,
		CodeChallenge:       pkce.Challenge,
		CodeChallengeMethod: pkce.Method,
	}, srv.bootstrap.AccessToken)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}

	tokens, err := srv.client.ExchangeCode(ctx, hearth.TokenRequest{
		ClientID:     oauthClient.ClientID,
		Code:         authResp.Code,
		RedirectURI:  "http://localhost:3000/callback",
		CodeVerifier: pkce.Verifier,
	})
	if err != nil {
		t.Fatalf("exchange code: %v", err)
	}

	// 3. Refresh tokens
	refreshed1, err := srv.client.RefreshTokens(ctx, oauthClient.ClientID, tokens.RefreshToken)
	if err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	if refreshed1.AccessToken == tokens.AccessToken {
		t.Fatal("first refresh should produce a different access token")
	}

	// 4. Use the refreshed access token
	userinfo, err := srv.client.UserInfo(ctx, refreshed1.AccessToken)
	if err != nil {
		t.Fatalf("userinfo after refresh: %v", err)
	}
	if userinfo.Sub == "" {
		t.Fatal("sub is empty after refresh")
	}

	// 5. Refresh again with the new refresh token
	refreshed2, err := srv.client.RefreshTokens(ctx, oauthClient.ClientID, refreshed1.RefreshToken)
	if err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	if refreshed2.AccessToken == refreshed1.AccessToken {
		t.Fatal("second refresh should produce a different access token")
	}

	// 6. Verify the latest access token works
	userinfo2, err := srv.client.UserInfo(ctx, refreshed2.AccessToken)
	if err != nil {
		t.Fatalf("userinfo after second refresh: %v", err)
	}
	if userinfo2.Sub != userinfo.Sub {
		t.Fatal("sub should be the same across refreshes")
	}
}

// TestVerifyToken verifies that VerifyToken performs full Ed25519/EdDSA local
// signature verification against a live Hearth-issued JWT (spec §2, §7.1 —
// required per [HEA-1559]).
//
// The token is obtained from a real auth-code exchange against the dev server;
// no mocks are used for signature verification.
func TestVerifyToken(t *testing.T) {
	srv := startServer(t)
	ctx := context.Background()

	// 1. Register an OAuth client and create a user.
	oauthClient, err := srv.client.RegisterClient(ctx, hearth.RegisterClientRequest{
		ClientName:   "verify-token-test",
		RedirectURIs: []string{"http://localhost:3000/callback"},
		// First-party: JSON /authorize issues a code only for a client that
		// needs no consent (or holds a recorded consent).
		TrustLevel: hearth.TrustLevelFirstParty,
	}, srv.bootstrap.AccessToken)
	if err != nil {
		t.Fatalf("register client: %v", err)
	}

	admin := srv.client.Admin(srv.bootstrap.AccessToken, srv.bootstrap.RealmID)
	user, err := admin.CreateUser(ctx, hearth.CreateUserRequest{
		Email:       "verify-token@test.local",
		DisplayName: "Verify Token User",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 2. Obtain a real access token via the auth code flow.
	pkce, err := hearth.GeneratePKCE()
	if err != nil {
		t.Fatalf("generate pkce: %v", err)
	}
	authResp, err := srv.client.Authorize(ctx, hearth.AuthorizeRequest{
		ClientID:            oauthClient.ClientID,
		RedirectURI:         "http://localhost:3000/callback",
		Scope:               "openid profile email",
		State:               "vt-state",
		UserID:              user.ID,
		CodeChallenge:       pkce.Challenge,
		CodeChallengeMethod: pkce.Method,
	}, srv.bootstrap.AccessToken)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}

	tokens, err := srv.client.ExchangeCode(ctx, hearth.TokenRequest{
		ClientID:     oauthClient.ClientID,
		Code:         authResp.Code,
		RedirectURI:  "http://localhost:3000/callback",
		CodeVerifier: pkce.Verifier,
	})
	if err != nil {
		t.Fatalf("exchange code: %v", err)
	}
	if tokens.AccessToken == "" {
		t.Fatal("access token empty")
	}

	// 3. VerifyToken must succeed and return correct claims.
	//
	// Verified through a client pointed at the *realm's* base URL, not the
	// server root. A realm signs with its own Ed25519 key and issues
	// `iss = {base}/realms/{name}`; the root discovery document describes the
	// server itself, so its issuer and its JWKS both belong to a different key.
	// Pointing the client one level down makes discovery resolve the realm's
	// issuer and the realm's JWKS, and the existing verification path then
	// works unchanged.
	verifier := hearth.NewClient(realmBaseURL(t, srv.baseURL, srv.bootstrap), "")
	claims, err := verifier.VerifyToken(ctx, tokens.AccessToken)
	if err != nil {
		t.Fatalf("VerifyToken: %v", err)
	}
	if claims.Subject() == "" {
		t.Fatal("subject is empty")
	}
	if claims.Issuer() == "" {
		t.Fatal("issuer is empty")
	}
	if claims.Expiry() == 0 {
		t.Fatal("expiry is zero")
	}

	// 4. A tampered token must be rejected with a typed error and nil claims.
	badToken := tokens.AccessToken[:len(tokens.AccessToken)-4] + "XXXX"
	badClaims, err := verifier.VerifyToken(ctx, badToken)
	if err == nil {
		t.Fatal("expected error for tampered token")
	}
	if _, ok := err.(*hearth.TokenInvalidError); !ok {
		t.Fatalf("expected *hearth.TokenInvalidError for tampered token, got %T: %v", err, err)
	}
	if badClaims != nil {
		t.Fatalf("expected nil claims for tampered token, got %+v", badClaims)
	}
}
