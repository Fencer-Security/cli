package cmd

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestWhoamiTable(t *testing.T) {
	setupActionTest(t)

	srv, recs := newRecordingServer(t, func(r *http.Request) (int, string) {
		if r.URL.Path == "/api/v1/org/acme/me/" {
			return 200, currentUserJSON
		}
		return 404, `{"detail":"not found"}`
	})

	rootCmd.SetArgs([]string{"whoami", "--org", "acme", "--base-url", srv.URL})
	out := captureStdout(func() {
		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("execute: %v", err)
		}
	})

	for _, want := range []string{
		"email        me@acme.dev",
		"name         Me",
		"role         admin",
		"scope        member",
		"organization acme",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if len(*recs) != 1 {
		t.Fatalf("expected 1 request, got %d: %+v", len(*recs), *recs)
	}
	if (*recs)[0].Method != "GET" || (*recs)[0].Path != "/api/v1/org/acme/me/" {
		t.Errorf("unexpected request: %+v", (*recs)[0])
	}
}

func TestWhoamiJSON(t *testing.T) {
	setupActionTest(t)

	srv, _ := newRecordingServer(t, func(r *http.Request) (int, string) {
		if r.URL.Path == "/api/v1/org/acme/me/" {
			return 200, currentUserJSON
		}
		return 404, `{"detail":"not found"}`
	})

	rootCmd.SetArgs([]string{"whoami", "--org", "acme", "--base-url", srv.URL, "--output", "json"})
	out := captureStdout(func() {
		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("execute: %v", err)
		}
	})

	var info whoamiInfo
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		t.Fatalf("json: %v\n%s", err, out)
	}
	if info.ID != 77 || info.Email != "me@acme.dev" || info.Role != "admin" || info.Scope != "member" {
		t.Errorf("unexpected payload: %+v", info)
	}
	if info.Organization != "acme" {
		t.Errorf("organization: got %q", info.Organization)
	}
	if info.BaseURL != srv.URL {
		t.Errorf("base_url: got %q, want %q", info.BaseURL, srv.URL)
	}
}

func TestWhoamiStaffBlankRole(t *testing.T) {
	setupActionTest(t)

	srv, _ := newRecordingServer(t, func(r *http.Request) (int, string) {
		if r.URL.Path == "/api/v1/org/acme/me/" {
			return 200, `{"id":1,"email":"eng@acme.dev","display_name":"Eng","role":"","scope":"staff"}`
		}
		return 404, `{"detail":"not found"}`
	})

	rootCmd.SetArgs([]string{"whoami", "--org", "acme", "--base-url", srv.URL})
	out := captureStdout(func() {
		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("execute: %v", err)
		}
	})

	if !strings.Contains(out, "role         —") {
		t.Errorf("expected dash for blank role:\n%s", out)
	}
	if !strings.Contains(out, "scope        staff") {
		t.Errorf("expected staff scope:\n%s", out)
	}
}

func TestWhoamiRequiresOrg(t *testing.T) {
	setupActionTest(t)

	rootCmd.SetArgs([]string{"whoami"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error when org slug missing")
	}
	if !strings.Contains(err.Error(), "organization slug is required") {
		t.Errorf("unexpected error: %v", err)
	}
}
