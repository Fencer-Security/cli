package operations

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"fencer/cli/api"
)

func TestTasksList(t *testing.T) {
	var gotPath, gotQuery string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"count":1,"next":null,"previous":null,"results":[{"id":7,"title":"Rotate keys","status":"open","priority":90,"priority_level":"urgent","source_key":"cluster:leaked-keys","vulnerability_count":2}]}`)
	}))
	defer server.Close()

	page, err := TasksList.Execute(context.Background(), api.New(server.URL, server.Client()), TasksListInput{
		OrganizationInput: OrganizationInput{OrganizationSlug: "acme"},
		PageInput:         PageInput{Page: 2, PageSize: 25},
	})
	if err != nil {
		t.Fatalf("execute tasks.list: %v", err)
	}
	if gotPath != "/api/v1/org/acme/tasks/" {
		t.Fatalf("path = %q", gotPath)
	}
	if !strings.Contains(gotQuery, "page=2") || !strings.Contains(gotQuery, "page_size=25") {
		t.Fatalf("query = %q", gotQuery)
	}
	if len(page.Results) != 1 || page.Results[0].SourceKey != "cluster:leaked-keys" || page.Results[0].VulnerabilityCount != 2 {
		t.Fatalf("unexpected results: %+v", page.Results)
	}
}

func TestTasksGet(t *testing.T) {
	var gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"id":7,"title":"Upgrade lodash","status":"open","priority":90,"priority_level":"urgent","source_key":"lodash","vulnerability_count":2,"description":"Two services pin an old lodash.","instructions":"Bump and redeploy.","vulnerability_slugs":["vuln-a","vuln-b"]}`)
	}))
	defer server.Close()

	task, err := TasksGet.Execute(context.Background(), api.New(server.URL, server.Client()), TasksGetInput{
		OrganizationInput: OrganizationInput{OrganizationSlug: "acme"},
		SourceKey:         "lodash",
	})
	if err != nil {
		t.Fatalf("execute tasks.get: %v", err)
	}
	if gotPath != "/api/v1/org/acme/tasks/lodash/" {
		t.Fatalf("path = %q", gotPath)
	}
	if task.Instructions != "Bump and redeploy." || task.Title != "Upgrade lodash" {
		t.Fatalf("unexpected task: %+v", task)
	}
	if strings.Join(task.VulnerabilitySlugs, ",") != "vuln-a,vuln-b" {
		t.Fatalf("slugs = %v", task.VulnerabilitySlugs)
	}
}

func TestTasksGetDefaultsMissingSlugsToEmpty(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"id":7,"title":"T","source_key":"k"}`)
	}))
	defer server.Close()

	task, err := TasksGet.Execute(context.Background(), api.New(server.URL, server.Client()), TasksGetInput{
		OrganizationInput: OrganizationInput{OrganizationSlug: "acme"},
		SourceKey:         "k",
	})
	if err != nil {
		t.Fatalf("execute tasks.get: %v", err)
	}
	if task.VulnerabilitySlugs == nil || len(task.VulnerabilitySlugs) != 0 {
		t.Fatalf("slugs = %#v", task.VulnerabilitySlugs)
	}
}

func TestTasksGetRequiresSourceKey(t *testing.T) {
	_, err := TasksGet.Execute(context.Background(), api.New("http://example.invalid", http.DefaultClient), TasksGetInput{
		OrganizationInput: OrganizationInput{OrganizationSlug: "acme"},
	})
	if err == nil {
		t.Fatal("expected missing source_key error")
	}
}
