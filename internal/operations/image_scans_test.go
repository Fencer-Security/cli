package operations

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fencer/cli/api"
)

const scanPath = "/api/v1/org/acme/scans/SCAN-1/"

func gateServer(t *testing.T, scans []string, findings string) *httptest.Server {
	t.Helper()
	var polls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == scanPath:
			i := min(int(polls.Add(1))-1, len(scans)-1)
			_, _ = fmt.Fprint(w, scans[i])
		case strings.HasPrefix(r.URL.Path, scanPath+"vulnerability"):
			for _, want := range []string{"resolved=false", "severity=0", "severity=1"} {
				if !strings.Contains(r.URL.RawQuery, want) {
					t.Errorf("findings query %q missing %q", r.URL.RawQuery, want)
				}
			}
			if strings.Contains(r.URL.RawQuery, "severity=2") {
				t.Errorf("findings query %q asks for medium", r.URL.RawQuery)
			}
			_, _ = fmt.Fprint(w, findings)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func runGate(t *testing.T, server *httptest.Server, timeout time.Duration) ImageScanGateResult {
	t.Helper()
	got, err := AwaitImageScanGate(context.Background(), api.New(server.URL, server.Client()), ImageScanGateInput{
		OrganizationInput: OrganizationInput{OrganizationSlug: "acme"},
		Scan:              "SCAN-1",
		FailOn:            "high",
		Timeout:           timeout,
		PollInterval:      time.Millisecond,
	})
	if err != nil {
		t.Fatalf("gate: %v", err)
	}
	return got
}

const (
	running  = `{"slug":"SCAN-1","status":"running"}`
	finished = `{"slug":"SCAN-1","status":"finished","image_platform":"linux/arm64","has_warnings":false,"warning_details":[]}`
	noFinds  = `{"count":0,"next":null,"previous":null,"results":[]}`
)

func TestImageScanGatePassesACleanScanAfterWaiting(t *testing.T) {
	got := runGate(t, gateServer(t, []string{running, running, finished}, noFinds), time.Minute)

	if got.Result != GatePass || got.Status != "finished" || got.Platform != "linux/arm64" {
		t.Fatalf("got %+v", got)
	}
}

func TestImageScanGateRetriesTransientErrors(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == scanPath && calls.Add(1) <= 2 {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = fmt.Fprint(w, `{"detail":"bad gateway"}`)
			return
		}
		if r.URL.Path == scanPath {
			_, _ = fmt.Fprint(w, finished)
			return
		}
		_, _ = fmt.Fprint(w, noFinds)
	}))
	t.Cleanup(server.Close)

	got := runGate(t, server, time.Minute)

	if got.Result != GatePass || calls.Load() != 3 {
		t.Fatalf("got %+v after %d calls", got, calls.Load())
	}
}

func TestImageScanGateDoesNotRetryAClientError(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"detail":"forbidden"}`)
	}))
	t.Cleanup(server.Close)

	got := runGate(t, server, time.Minute)

	if got.Result != GateError || calls.Load() != 1 {
		t.Fatalf("got %+v after %d calls", got, calls.Load())
	}
}

func TestImageScanGateFailsOnFindingsButNotOnIgnoredOnes(t *testing.T) {
	findings := `{"count":2,"next":null,"previous":null,"results":[
		{"slug":"VULN-1","severity":0,"ignored":false},
		{"slug":"VULN-2","severity":1,"ignored":true}]}`

	got := runGate(t, gateServer(t, []string{finished}, findings), time.Minute)

	if got.Result != GateFail || len(got.Blocking) != 1 || got.Blocking[0].Slug != "VULN-1" {
		t.Fatalf("got %+v", got)
	}
	if len(got.Ignored) != 1 || got.Ignored[0].Slug != "VULN-2" {
		t.Fatalf("ignored = %+v", got.Ignored)
	}
}

func TestImageScanGateIgnoredFindingsAloneStillPass(t *testing.T) {
	findings := `{"count":1,"next":null,"previous":null,"results":[{"slug":"VULN-2","severity":0,"ignored":true}]}`

	got := runGate(t, gateServer(t, []string{finished}, findings), time.Minute)

	if got.Result != GatePass {
		t.Fatalf("got %+v", got)
	}
}

func TestImageScanGateNeverPassesAnIncompleteOrUnfinishedScan(t *testing.T) {
	cases := map[string]string{
		"pull denied":     `{"slug":"SCAN-1","status":"finished","has_warnings":true,"warning_details":[{"reason":"Pull access was denied","suggestion":null}]}`,
		"unknown warning": `{"slug":"SCAN-1","status":"finished","has_warnings":true,"warning_details":[]}`,
		"failed":          `{"slug":"SCAN-1","status":"failed","failed_reason":"The image was not found"}`,
		"cancelled":       `{"slug":"SCAN-1","status":"cancelled"}`,
		"skipped":         `{"slug":"SCAN-1","status":"skipped"}`,
		"timed out":       `{"slug":"SCAN-1","status":"timed_out"}`,
		"crashed":         `{"slug":"SCAN-1","status":"crashed"}`,
	}
	for name, scan := range cases {
		t.Run(name, func(t *testing.T) {
			got := runGate(t, gateServer(t, []string{scan}, noFinds), time.Minute)

			if got.Result != GateError || got.Reason == "" {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestImageScanGateTimesOut(t *testing.T) {
	got := runGate(t, gateServer(t, []string{running}, noFinds), 20*time.Millisecond)

	if got.Result != GateError || !strings.Contains(got.Reason, "timed out") || got.Status != "running" {
		t.Fatalf("got %+v", got)
	}
}

func TestImageScanGateRejectsAnUnknownThreshold(t *testing.T) {
	_, err := AwaitImageScanGate(context.Background(), api.New("http://example.invalid", http.DefaultClient), ImageScanGateInput{
		OrganizationInput: OrganizationInput{OrganizationSlug: "acme"},
		Scan:              "SCAN-1",
		FailOn:            "severe",
		Timeout:           time.Second,
	})
	if err == nil {
		t.Fatal("expected an error")
	}
}

func TestScansScanImageSendsTheImageAndCIRun(t *testing.T) {
	var body map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/org/acme/ci-image-scans/" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprint(w, `{"scan":"SCAN-1","artifact":"ARES-1","artifact_name":"ghcr.io/acme/app","image":"ghcr.io/acme/app@sha256:ab","tag":"","digest":"sha256:ab","status":"queued","results_url":"https://app.fencer.dev/a/acme/scan/SCAN-1"}`)
	}))
	defer server.Close()

	got, err := ScansScanImage.Execute(context.Background(), api.New(server.URL, server.Client()), ScansScanImageInput{
		OrganizationInput: OrganizationInput{OrganizationSlug: "acme"},
		Image:             "ghcr.io/acme/app@sha256:ab",
		Platform:          "linux/arm64",
		CI:                CIContext{Provider: "github", Commit: "abc"},
	})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if got.Scan != "SCAN-1" || got.Digest != "sha256:ab" || got.ResultsURL == "" {
		t.Fatalf("got %+v", got)
	}
	ci, _ := body["ci"].(map[string]any)
	if body["image"] != "ghcr.io/acme/app@sha256:ab" || body["platform"] != "linux/arm64" || ci["commit"] != "abc" || ci["provider"] != "github" {
		t.Fatalf("body = %v", body)
	}
	if _, sent := body["artifact"]; sent {
		t.Fatalf("empty artifact was sent: %v", body)
	}
}

func TestScansScanImageRequiresAnImage(t *testing.T) {
	_, err := ScansScanImage.Execute(context.Background(), api.New("http://example.invalid", http.DefaultClient), ScansScanImageInput{
		OrganizationInput: OrganizationInput{OrganizationSlug: "acme"},
	})
	if err == nil {
		t.Fatal("expected an error")
	}
}

func TestScansScanImageRetriesARateLimitButNotAServerError(t *testing.T) {
	createRetryInterval = time.Millisecond
	t.Cleanup(func() { createRetryInterval = 10 * time.Second })
	for name, tc := range map[string]struct {
		status    int
		wantCalls int32
	}{
		"rate limited": {http.StatusTooManyRequests, 3},
		"server error": {http.StatusBadGateway, 1},
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if calls.Add(1) < 3 {
					w.WriteHeader(tc.status)
					_, _ = fmt.Fprint(w, `{"detail":"no"}`)
					return
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = fmt.Fprint(w, `{"scan":"SCAN-1"}`)
			}))
			t.Cleanup(server.Close)

			_, _ = ScansScanImage.Execute(context.Background(), api.New(server.URL, server.Client()), ScansScanImageInput{
				OrganizationInput: OrganizationInput{OrganizationSlug: "acme"},
				Image:             "ghcr.io/acme/app@sha256:ab",
			})

			if calls.Load() != tc.wantCalls {
				t.Fatalf("calls = %d, want %d", calls.Load(), tc.wantCalls)
			}
		})
	}
}
