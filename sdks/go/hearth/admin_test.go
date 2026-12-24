package hearth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAdminRefusesARealmName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()
	err := NewClient(srv.URL, "r1").Admin("tok", "r1").DeleteUser(context.Background(), "u1")
	var cfg *ConfigurationError
	if !errors.As(err, &cfg) {
		t.Fatalf("expected *ConfigurationError for a realm name, got %T: %v", err, err)
	}
}

const testAdminRealm = "11111111-1111-1111-1111-111111111111"

func newTestAdminClient(srv *httptest.Server) *AdminClient {
	return &AdminClient{
		baseURL:     srv.URL,
		realmID:     testAdminRealm,
		accessToken: "tok",
		http:        &http.Client{},
	}
}

// ─── ListUsers cursor ─────────────────────────────────────────────────────────

func TestAdminListUsersWithCursor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/users" {
			http.NotFound(w, r)
			return
		}
		if got := r.URL.Query().Get("cursor"); got != "cursor-abc" {
			t.Errorf("cursor param: %q", got)
		}
		if got := r.URL.Query().Get("limit"); got != "5" {
			t.Errorf("limit param: %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		next := "cursor-def"
		_ = json.NewEncoder(w).Encode(PageResponse[User]{
			Items:      []User{{ID: "u1", Email: "a@b.com"}},
			NextCursor: &next,
		})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	page, err := admin.ListUsers(context.Background(), ListOptions{Limit: 5, Cursor: "cursor-abc"})
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].ID != "u1" {
		t.Fatalf("items: %v", page.Items)
	}
	if page.NextCursor == nil || *page.NextCursor != "cursor-def" {
		t.Errorf("next_cursor: %v", page.NextCursor)
	}
}

func TestAdminListUsersNoCursor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("cursor"); got != "" {
			t.Errorf("cursor should be absent, got %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(PageResponse[User]{Items: []User{}})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	_, err := admin.ListUsers(context.Background(), ListOptions{Limit: 10})
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
}

// ─── ListRealms ───────────────────────────────────────────────────────────────

func TestAdminListRealms(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/realms" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(PageResponse[Realm]{
			Items: []Realm{{ID: "realm1", Name: "test-realm"}},
		})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	page, err := admin.ListRealms(context.Background(), ListOptions{Limit: 10})
	if err != nil {
		t.Fatalf("ListRealms: %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].ID != "realm1" {
		t.Fatalf("items: %v", page.Items)
	}
}

// ─── Client CRUD ──────────────────────────────────────────────────────────────

func TestAdminCreateClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/applications" || r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(OAuthClient{ClientID: "cl1", ClientName: "my-app"})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	cl, err := admin.CreateClient(context.Background(), CreateClientRequest{
		ClientName:   "my-app",
		RedirectURIs: []string{"https://app.example.com/cb"},
	})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	if cl.ClientID != "cl1" {
		t.Errorf("ClientID = %q", cl.ClientID)
	}
}

func TestAdminGetClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/applications/cl1" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(OAuthClient{ClientID: "cl1", ClientName: "my-app"})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	cl, err := admin.GetClient(context.Background(), "cl1")
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if cl.ClientID != "cl1" {
		t.Errorf("ClientID = %q", cl.ClientID)
	}
}

// The server mounts the whole client family at /admin/applications*: the
// mutation route is PATCH /admin/applications/{id}. /admin/clients* is not a
// route at all — every call to it 404s (audit 2026-08-28 §25.4, §25.18).
func TestAdminUpdateClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/applications/cl1" || r.Method != "PATCH" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(OAuthClient{ClientID: "cl1", ClientName: "updated-app"})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	name := "updated-app"
	cl, err := admin.UpdateClient(context.Background(), "cl1", UpdateClientRequest{ClientName: &name})
	if err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	if cl.ClientName != "updated-app" {
		t.Errorf("ClientName = %q", cl.ClientName)
	}
}

func TestAdminDeleteClient(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/applications/cl1" && r.Method == "DELETE" {
			called = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	if err := admin.DeleteClient(context.Background(), "cl1"); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}
	if !called {
		t.Error("DELETE /admin/applications/cl1 was not called")
	}
}

func TestAdminRegenerateClientSecret(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/applications/cl1/regenerate-secret" || r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"client_id":"cl1","client_name":"svc","redirect_uris":[],"grant_types":[],"client_secret":"new-secret"}`))
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	got, err := admin.RegenerateClientSecret(context.Background(), "cl1")
	if err != nil {
		t.Fatalf("RegenerateClientSecret: %v", err)
	}
	if got.ClientSecret != "new-secret" {
		t.Fatalf("ClientSecret = %q, want the new secret", got.ClientSecret)
	}
}

func TestAdminSendPasswordEmail(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/users/u1/password-email" || r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"PASSWORD_EMAIL_KIND_SETUP"}`))
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	kind, err := admin.SendPasswordEmail(context.Background(), "u1")
	if err != nil {
		t.Fatalf("SendPasswordEmail: %v", err)
	}
	if kind != PasswordEmailSetup {
		t.Fatalf("kind = %q, want %q", kind, PasswordEmailSetup)
	}
}

func TestAdminListClients(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/applications" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(PageResponse[OAuthClient]{
			Items: []OAuthClient{{ClientID: "cl1"}},
		})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	page, err := admin.ListClients(context.Background(), ListOptions{Limit: 10})
	if err != nil {
		t.Fatalf("ListClients: %v", err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("items: %v", page.Items)
	}
}

// ─── Role CRUD ────────────────────────────────────────────────────────────────

func TestAdminCreateRole(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/roles" || r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Role{ID: "11111111-1111-4111-8111-111111111111", Name: "editor"})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	role, err := admin.CreateRole(context.Background(), CreateRoleRequest{Name: "editor"})
	if err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	if role.ID != "11111111-1111-4111-8111-111111111111" || role.Name != "editor" {
		t.Errorf("role: %+v", role)
	}
}

func TestAdminGetRole(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/roles/11111111-1111-4111-8111-111111111111" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Role{ID: "11111111-1111-4111-8111-111111111111", Name: "editor"})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	role, err := admin.GetRole(context.Background(), "11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatalf("GetRole: %v", err)
	}
	if role.ID != "11111111-1111-4111-8111-111111111111" {
		t.Errorf("ID = %q", role.ID)
	}
}

func TestAdminUpdateRole(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/roles/11111111-1111-4111-8111-111111111111" || r.Method != "PATCH" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Role{ID: "11111111-1111-4111-8111-111111111111", Name: "senior-editor"})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	name := "senior-editor"
	role, err := admin.UpdateRole(context.Background(), "11111111-1111-4111-8111-111111111111", UpdateRoleRequest{Name: &name})
	if err != nil {
		t.Fatalf("UpdateRole: %v", err)
	}
	if role.Name != "senior-editor" {
		t.Errorf("Name = %q", role.Name)
	}
}

func TestAdminDeleteRole(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/roles/11111111-1111-4111-8111-111111111111" && r.Method == "DELETE" {
			called = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	if err := admin.DeleteRole(context.Background(), "11111111-1111-4111-8111-111111111111"); err != nil {
		t.Fatalf("DeleteRole: %v", err)
	}
	if !called {
		t.Error("DELETE /admin/roles/11111111-1111-4111-8111-111111111111 was not called")
	}
}

func TestAdminListRoles(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/roles" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(PageResponse[Role]{
			Items: []Role{{ID: "11111111-1111-4111-8111-111111111111", Name: "editor"}},
		})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	page, err := admin.ListRoles(context.Background(), ListOptions{Limit: 10})
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].Name != "editor" {
		t.Fatalf("items: %v", page.Items)
	}
}

// ─── Group CRUD ───────────────────────────────────────────────────────────────

func TestAdminCreateGroup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/groups" || r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Group{ID: "22222222-2222-4222-8222-222222222222", Name: "engineering"})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	grp, err := admin.CreateGroup(context.Background(), CreateGroupRequest{Name: "engineering", Slug: "engineering"})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if grp.ID != "22222222-2222-4222-8222-222222222222" || grp.Name != "engineering" {
		t.Errorf("group: %+v", grp)
	}
}

func TestAdminGetGroup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/groups/22222222-2222-4222-8222-222222222222" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Group{ID: "22222222-2222-4222-8222-222222222222", Name: "engineering"})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	grp, err := admin.GetGroup(context.Background(), "22222222-2222-4222-8222-222222222222")
	if err != nil {
		t.Fatalf("GetGroup: %v", err)
	}
	if grp.ID != "22222222-2222-4222-8222-222222222222" {
		t.Errorf("ID = %q", grp.ID)
	}
}

func TestAdminUpdateGroup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/groups/22222222-2222-4222-8222-222222222222" || r.Method != "PATCH" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Group{ID: "22222222-2222-4222-8222-222222222222", Name: "platform-engineering"})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	name := "platform-engineering"
	grp, err := admin.UpdateGroup(context.Background(), "22222222-2222-4222-8222-222222222222", UpdateGroupRequest{Name: &name})
	if err != nil {
		t.Fatalf("UpdateGroup: %v", err)
	}
	if grp.Name != "platform-engineering" {
		t.Errorf("Name = %q", grp.Name)
	}
}

func TestAdminDeleteGroup(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/groups/22222222-2222-4222-8222-222222222222" && r.Method == "DELETE" {
			called = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	if err := admin.DeleteGroup(context.Background(), "22222222-2222-4222-8222-222222222222"); err != nil {
		t.Fatalf("DeleteGroup: %v", err)
	}
	if !called {
		t.Error("DELETE /admin/groups/22222222-2222-4222-8222-222222222222 was not called")
	}
}

func TestAdminListGroups(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/groups" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(PageResponse[Group]{
			Items: []Group{{ID: "22222222-2222-4222-8222-222222222222", Name: "engineering"}},
		})
	}))
	defer srv.Close()

	admin := newTestAdminClient(srv)
	page, err := admin.ListGroups(context.Background(), ListOptions{Limit: 10})
	if err != nil {
		t.Fatalf("ListGroups: %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].Name != "engineering" {
		t.Fatalf("items: %v", page.Items)
	}
}
