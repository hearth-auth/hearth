package hearth

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

const (
	testMemberID     = "b0000000-0000-0000-0000-000000000001"
	testInvitationID = "e0000000-0000-0000-0000-000000000001"
	memberJSON       = `{"user_id":"` + testMemberID + `","role":"member","joined_at":1}`
	invitationJSON   = `{"id":"` + testInvitationID + `","email":"bob@example.com","role":"admin","status":"pending",
"created_at":1,"expires_at":2,"email_sent":true}`
)

func TestAdminOrganizationMembersAndInvitations(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, method, path, query string
		status                    int
		reply                     string
		body                      map[string]any
		call                      func(*AdminClient) (string, error)
		want                      string
	}{
		{"ListMembers", "GET", "/members", "cursor=c&limit=2", 200, `{"items":[` + memberJSON + `]}`, nil,
			func(a *AdminClient) (string, error) {
				page, err := a.ListMembers(ctx, "o1", ListOptions{Limit: 2, Cursor: "c"})
				if err != nil {
					return "", err
				}
				return page.Items[0].UserId.String(), nil
			}, testMemberID},
		{"AddMember", "POST", "/members", "", 201, memberJSON, map[string]any{"user_id": testMemberID, "role": "member"},
			func(a *AdminClient) (string, error) {
				m, err := a.AddMember(ctx, "o1", AddMemberRequest{UserId: testMemberID, Role: "member"})
				if err != nil {
					return "", err
				}
				return m.UserId.String(), nil
			}, testMemberID},
		{"UpdateMember", "PATCH", "/members/u1", "", 200, memberJSON, map[string]any{"role": "member"},
			func(a *AdminClient) (string, error) {
				m, err := a.UpdateMember(ctx, "o1", "u1", UpdateMemberRequest{Role: "member"})
				if err != nil {
					return "", err
				}
				return string(m.Role), nil
			}, "member"},
		{"RemoveMember", "DELETE", "/members/u1", "", 204, "", nil,
			func(a *AdminClient) (string, error) { return "", a.RemoveMember(ctx, "o1", "u1") }, ""},
		{"ListInvitations", "GET", "/invitations", "cursor=c&limit=2", 200, `{"items":[` + invitationJSON + `]}`, nil,
			func(a *AdminClient) (string, error) {
				page, err := a.ListInvitations(ctx, "o1", ListOptions{Limit: 2, Cursor: "c"})
				if err != nil {
					return "", err
				}
				return page.Items[0].Email, nil
			}, "bob@example.com"},
		{"CreateInvitation", "POST", "/invitations", "", 201, invitationJSON,
			map[string]any{"email": "bob@example.com", "role": "admin"},
			func(a *AdminClient) (string, error) {
				i, err := a.CreateInvitation(ctx, "o1", CreateInvitationRequest{Email: "bob@example.com", Role: "admin"})
				if err != nil {
					return "", err
				}
				return i.Id.String(), nil
			}, testInvitationID},
		{"RevokeInvitation", "DELETE", "/invitations/" + testInvitationID, "", 204, "", nil,
			func(a *AdminClient) (string, error) {
				return "", a.RevokeInvitation(ctx, "o1", testInvitationID)
			}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got orgCall
			srv := orgServer(t, tc.status, tc.reply, &got)
			defer srv.Close()
			answer, err := tc.call(newTestAdminClient(srv))
			if err != nil {
				t.Fatal(err)
			}
			assertCall(t, got, tc.method, "/admin/organizations/o1"+tc.path)
			if answer != tc.want || got.query != tc.query || !reflect.DeepEqual(got.body, tc.body) {
				t.Errorf("answer %q, query %q, body %v", answer, got.query, got.body)
			}
		})
	}
}

func TestAdminRemoveTheLastOwnerIsAPIError(t *testing.T) {
	var got orgCall
	srv := orgServer(t, 409, `{"error":"last owner"}`, &got)
	defer srv.Close()

	err := newTestAdminClient(srv).RemoveMember(context.Background(), "o1", "u1")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 409 {
		t.Fatalf("err = %v, want *APIError with status 409", err)
	}
}
