package httpresp

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func response(status int, contentType string) *http.Response {
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	return &http.Response{StatusCode: status, Header: h}
}

func TestDecodeJSONReportsStatusContentTypeAndBody(t *testing.T) {
	body := []byte("<html><title>Just a moment...</title></html>")
	var dest map[string]any
	err := DecodeJSON("failed to decode response", response(200, "text/html; charset=UTF-8"), body, &dest)

	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("err = %T %v, want *Error", err, err)
	}
	msg := err.Error()
	for _, want := range []string{
		"failed to decode response: API returned HTTP 200 with non-JSON body (text/html; charset=UTF-8)",
		"Just a moment...",
		"proxy, firewall or WAF",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not contain %q", msg, want)
		}
	}
	if e.Err == nil {
		t.Error("Err is nil, want the JSON syntax error")
	}
}

func TestDecodeJSONSucceeds(t *testing.T) {
	var dest struct{ A int }
	if err := DecodeJSON("op", response(200, "application/json"), []byte(`{"A":1}`), &dest); err != nil {
		t.Fatal(err)
	}
	if dest.A != 1 {
		t.Fatalf("A = %d", dest.A)
	}
}

func TestNewNonJSONErrorBody(t *testing.T) {
	err := New("API error", response(403, "text/html"), []byte("<h1>Forbidden</h1>"))
	want := "API error: API returned HTTP 403 with non-JSON body (text/html): <h1>Forbidden</h1>"
	if !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("error = %q, want prefix %q", err.Error(), want)
	}
}

func TestNewPlainTextHasNoWAFHint(t *testing.T) {
	err := New("API error", response(502, ""), []byte("Bad Gateway"))
	want := "API error: API returned HTTP 502 with non-JSON body (no content type): Bad Gateway"
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err.Error(), want)
	}
}

func TestNewEmptyBody(t *testing.T) {
	err := New("revocation failed", response(500, ""), nil)
	want := "revocation failed: API returned HTTP 500 (no content type)"
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err.Error(), want)
	}
}

func TestSnippetTruncatesOnRuneBoundary(t *testing.T) {
	body := []byte(strings.Repeat("a", MaxSnippet-1) + "é" + strings.Repeat("b", 100))
	got := Snippet(body)
	if !strings.HasPrefix(got, strings.Repeat("a", MaxSnippet-1)+"...") {
		t.Fatalf("snippet = %q", got)
	}
	if !strings.HasSuffix(got, "(613 bytes total)") {
		t.Fatalf("snippet = %q", got)
	}
}
