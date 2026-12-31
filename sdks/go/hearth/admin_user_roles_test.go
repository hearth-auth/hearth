package hearth

import (
	"context"
	"errors"
	"testing"
)

const (
	testRoleID       = "c0000000-0000-0000-0000-000000000001"
	testOrgID        = "d0000000-0000-0000-0000-000000000001"
	testAssignmentID = "a0000000-0000-0000-0000-000000000001"
	assignmentJSON   = `{"id":"` + testAssignmentID + `","realm_id":"11111111-1111-1111-1111-111111111111",
"subject":{"type":"user","id":"b0000000-0000-0000-0000-000000000001"},"role_id":"` + testRoleID + `",
"scope":{"type":"org","org_id":"` + testOrgID + `"},"assigned_at":1700000000000000,"assigned_by":null}`
)

func TestAdminListUserRoles(t *testing.T) {
	var got orgCall
	srv := orgServer(t, 200, `{"items":[`+assignmentJSON+`]}`, &got)
	defer srv.Close()

	roles, err := newTestAdminClient(srv).ListUserRoles(context.Background(), "u1")
	if err != nil {
		t.Fatal(err)
	}
	assertCall(t, got, "GET", "/admin/users/u1/roles")
	if len(roles) != 1 || roles[0].RoleId.String() != testRoleID ||
		roles[0].Scope.OrgId == nil || roles[0].Scope.OrgId.String() != testOrgID {
		t.Errorf("roles = %+v", roles)
	}
}

func TestAdminAssignUserRole(t *testing.T) {
	for _, org := range []string{"", testOrgID} {
		var got orgCall
		srv := orgServer(t, 201, assignmentJSON, &got)

		made, err := newTestAdminClient(srv).AssignUserRole(context.Background(), "u1",
			AssignUserRoleRequest{RoleID: testRoleID, OrgID: org})
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		assertCall(t, got, "POST", "/admin/users/u1/roles")
		sent, hasOrg := got.body["org_id"]
		if got.body["role_id"] != testRoleID || hasOrg != (org != "") || hasOrg && sent != org {
			t.Errorf("organization %q: body = %v", org, got.body)
		}
		if made.Id.String() != testAssignmentID {
			t.Errorf("assignment = %+v", *made)
		}
	}
}

func TestAdminAssignUserRoleRefusesABadID(t *testing.T) {
	var got orgCall
	srv := orgServer(t, 201, assignmentJSON, &got)
	defer srv.Close()

	for _, req := range []AssignUserRoleRequest{{}, {RoleID: "editor"}, {RoleID: testRoleID, OrgID: "acme"}} {
		_, err := newTestAdminClient(srv).AssignUserRole(context.Background(), "u1", req)
		var config *ConfigurationError
		if !errors.As(err, &config) {
			t.Errorf("%+v: err = %v, want *ConfigurationError", req, err)
		}
	}
	if got.method != "" {
		t.Errorf("a request was sent: %+v", got)
	}
}

func TestAdminAssignUserRoleForbiddenIsAPIError(t *testing.T) {
	var got orgCall
	srv := orgServer(t, 403, `{"error":"forbidden"}`, &got)
	defer srv.Close()

	_, err := newTestAdminClient(srv).AssignUserRole(context.Background(), "u1", AssignUserRoleRequest{RoleID: testRoleID})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 403 {
		t.Fatalf("err = %v, want *APIError with status 403", err)
	}
}

func TestAdminUnassignRole(t *testing.T) {
	var got orgCall
	srv := orgServer(t, 204, "", &got)
	defer srv.Close()

	if err := newTestAdminClient(srv).UnassignRole(context.Background(), testAssignmentID); err != nil {
		t.Fatal(err)
	}
	assertCall(t, got, "DELETE", "/admin/assignments/"+testAssignmentID)
}
