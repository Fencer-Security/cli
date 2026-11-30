package cmd

import (
	"fmt"
	"strings"
	"testing"

	"fencer/cli/internal/operations"
)

const esc = string(rune(27))

func TestSanitizeTerminalDropsControlCharacters(t *testing.T) {
	got := sanitizeTerminal("actor" + esc + "[2K\nnext\tcol" + string(rune(0x9b)) + "31m")

	if want := "actor[2K next col31m"; got != want {
		t.Fatalf("sanitizeTerminal = %q, want %q", got, want)
	}
}

func TestDetectionDetailTableStripsEscapeSequences(t *testing.T) {
	detection := operations.DetectionDetail{
		Slug:            "DET-1",
		Title:           "title" + esc + "[31m",
		Description:     "why" + esc + "[2J",
		Recommendations: []string{"do" + esc + "[1A it"},
		Evidence:        []operations.DetectionEvidence{{Key: "ACTOR", Values: []string{"evil" + esc + "[2K\nrow"}}},
		Events:          []operations.DetectionEvent{{ID: "evt" + esc + "[0m", Timestamp: "2026-09-16T18:00:00Z"}},
	}

	out := captureStdout(func() { printDetectionDetail(detection) })

	if strings.Contains(out, esc) {
		t.Fatalf("output carries an escape character: %q", out)
	}
	if !strings.Contains(out, "evil[2K row") {
		t.Fatalf("evidence value was not flattened onto one line: %q", out)
	}
}

func TestDetectionDetailTableCapsEvents(t *testing.T) {
	detection := operations.DetectionDetail{Slug: "DET-1"}
	for i := range maxEventRows + 5 {
		detection.Events = append(detection.Events, operations.DetectionEvent{ID: fmt.Sprintf("evt-%02d", i)})
	}

	out := captureStdout(func() { printDetectionDetail(detection) })

	if !strings.Contains(out, "… and 5 more (use --output json)") {
		t.Fatalf("missing overflow line: %q", out)
	}
	if strings.Contains(out, fmt.Sprintf("evt-%02d", maxEventRows)) {
		t.Fatalf("rendered an event past the cap: %q", out)
	}
}
