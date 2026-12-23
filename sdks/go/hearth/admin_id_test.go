package hearth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// An id that a URL parser removes or resolves would send the call to another
// route, so every admin method that puts an id in the path refuses it.
func TestAdminRefusesIDsThatChangeTheRoute(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()
	a := reflect.ValueOf(NewClient(srv.URL, "r1").Admin("tok", "11111111-1111-1111-1111-111111111111"))

	checked := 0
	for i := range a.NumMethod() {
		name, m := a.Type().Method(i).Name, a.Method(i)
		if m.Type().NumIn() < 2 || m.Type().In(1).Kind() != reflect.String {
			continue
		}
		var ids []int
		for j := 1; j < m.Type().NumIn(); j++ {
			// AddMemberRole sends the role name in the body.
			if m.Type().In(j).Kind() == reflect.String && (name != "AddMemberRole" || j != 3) {
				ids = append(ids, j)
			}
		}
		for _, bad := range ids {
			checked++
			for _, id := range []string{"", ".", ".."} {
				args := []reflect.Value{reflect.ValueOf(context.Background())}
				for j := 1; j < m.Type().NumIn(); j++ {
					arg := reflect.New(m.Type().In(j)).Elem()
					if arg.Kind() == reflect.String {
						arg.SetString("id-1")
						if j == bad {
							arg.SetString(id)
						}
					}
					args = append(args, arg)
				}
				out := m.Call(args)
				err, _ := out[len(out)-1].Interface().(error)
				var config *ConfigurationError
				if !errors.As(err, &config) {
					t.Errorf("%s with %q as argument %d: got %v, want *ConfigurationError", name, id, bad, err)
				}
			}
		}
	}
	if checked < 20 {
		t.Errorf("only %d id arguments checked", checked)
	}
	if calls != 0 {
		t.Errorf("%d requests were sent", calls)
	}
}

func TestAdminKeepsAnIDWithASlashInItsSegment(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.EscapedPath()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	if err := NewClient(srv.URL, "r1").Admin("tok", "11111111-1111-1111-1111-111111111111").DeleteUser(context.Background(), "../roles/r"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "/admin/users/..%2F") {
		t.Fatalf("path = %s", got)
	}
}
