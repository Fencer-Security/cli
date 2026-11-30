// Package httpresp builds readable errors from HTTP responses that are not
// what the CLI expected, such as an HTML page from a proxy or WAF.
package httpresp

import (
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"
)

// MaxSnippet is the maximum number of body bytes included in an error.
const MaxSnippet = 512

// Error describes a response the CLI could not use. Err is the underlying
// decode error, if any.
type Error struct {
	Op          string
	StatusCode  int
	ContentType string
	Snippet     string
	NonJSON     bool
	Err         error
}

func (e *Error) Error() string {
	var b strings.Builder
	if e.Op != "" {
		b.WriteString(e.Op)
		b.WriteString(": ")
	}
	ct := e.ContentType
	if ct == "" {
		ct = "no content type"
	}
	if e.NonJSON {
		fmt.Fprintf(&b, "API returned HTTP %d with non-JSON body (%s)", e.StatusCode, ct)
	} else {
		fmt.Fprintf(&b, "API returned HTTP %d (%s)", e.StatusCode, ct)
	}
	if e.Snippet != "" {
		fmt.Fprintf(&b, ": %s", e.Snippet)
	}
	if isHTML(e.ContentType) {
		b.WriteString("\nThe response is an HTML page, not the Fencer API. A proxy, firewall or WAF may be blocking the request; check that it allows traffic to the Fencer API.")
	}
	return b.String()
}

func (e *Error) Unwrap() error { return e.Err }

// New returns an Error for resp with a snippet of body.
func New(op string, resp *http.Response, body []byte) *Error {
	return &Error{
		Op:          op,
		StatusCode:  resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Snippet:     Snippet(body),
		NonJSON:     len(body) > 0 && !json.Valid(body),
	}
}

// DecodeJSON unmarshals body into dest. When body is not valid JSON, the
// error names the status code, the content type and the start of the body.
func DecodeJSON(op string, resp *http.Response, body []byte, dest any) error {
	if err := json.Unmarshal(body, dest); err != nil {
		e := New(op, resp, body)
		e.NonJSON = true
		e.Err = err
		return e
	}
	return nil
}

// Snippet returns the trimmed body, cut to MaxSnippet bytes on a rune boundary.
func Snippet(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) <= MaxSnippet {
		return s
	}
	cut := MaxSnippet
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return fmt.Sprintf("%s... (%d bytes total)", s[:cut], len(body))
}

func isHTML(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && (mt == "text/html" || mt == "application/xhtml+xml")
}
