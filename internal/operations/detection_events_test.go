package operations

import (
	"encoding/json"
	"reflect"
	"testing"
)

func decodeExtraDetails(t *testing.T, raw string) any {
	t.Helper()
	var value any
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		t.Fatalf("decode extra_details: %v", err)
	}
	return value
}

func TestDetectionEventsFromSerializedIDs(t *testing.T) {
	// Snowflake stores IDS as r.value:IDS::VARCHAR, so it arrives as a string.
	extra := decodeExtraDetails(t, `{"rule_results":[{"REPO":"Fencer-Security/app","DATETIME":"2026-09-16T18:00:00Z","IDS":"[{\"_ID\":\"sha256=7d30\",\"_DATETIME\":\"2026-09-16T18:56:05Z\"}]"}]}`)

	got := detectionEvents(extra)

	want := []DetectionEvent{{ID: "sha256=7d30", Timestamp: "2026-09-16T18:56:05Z"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %+v, want %+v", got, want)
	}
}

func TestDetectionEventsFromArrayIDs(t *testing.T) {
	extra := decodeExtraDetails(t, `{"rule_results":[{"IDS":[{"_ID":"evt-1","_DATETIME":"2026-09-16T18:00:00Z"}]}]}`)

	got := detectionEvents(extra)

	want := []DetectionEvent{{ID: "evt-1", Timestamp: "2026-09-16T18:00:00Z"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %+v, want %+v", got, want)
	}
}

func TestDetectionEventsReadsLowercaseKeys(t *testing.T) {
	// Hand-written SQL rules emit lowercase _id/_datetime; Sigma-converted
	// rules emit uppercase.
	extra := decodeExtraDetails(t, `{"rule_results":[{"IDS":[{"_id":"evt-1","_datetime":"2026-09-16T18:00:00Z"}]}]}`)

	got := detectionEvents(extra)

	want := []DetectionEvent{{ID: "evt-1", Timestamp: "2026-09-16T18:00:00Z"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %+v, want %+v", got, want)
	}
}

func TestDetectionEventsSortNewestFirstAcrossRuleResults(t *testing.T) {
	extra := decodeExtraDetails(t, `{"rule_results":[
		{"IDS":[{"_ID":"old","_DATETIME":"2026-09-01T00:00:00Z"}]},
		{"IDS":[{"_ID":"new","_DATETIME":"2026-09-16T00:00:00Z"},{"_ID":"mid","_DATETIME":"2026-09-08T00:00:00Z"}]}
	]}`)

	got := detectionEvents(extra)

	want := []DetectionEvent{
		{ID: "new", Timestamp: "2026-09-16T00:00:00Z"},
		{ID: "mid", Timestamp: "2026-09-08T00:00:00Z"},
		{ID: "old", Timestamp: "2026-09-01T00:00:00Z"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %+v, want %+v", got, want)
	}
}

func TestDetectionEventsSortAcrossTimestampFormats(t *testing.T) {
	extra := decodeExtraDetails(t, `{"rule_results":[
		{"DATETIME":"2026-09-16 19:00:00.000"},
		{"IDS":[{"_ID":"iso","_DATETIME":"2026-09-16T18:56:05Z"}]},
		{"IDS":[{"_ID":"offset","_DATETIME":"2026-09-16T21:30:00+02:00"}]}
	]}`)

	got := detectionEvents(extra)

	want := []DetectionEvent{
		{ID: "offset", Timestamp: "2026-09-16T21:30:00+02:00"},
		{Timestamp: "2026-09-16 19:00:00.000"},
		{ID: "iso", Timestamp: "2026-09-16T18:56:05Z"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %+v, want %+v", got, want)
	}
}

func TestDetectionEvidenceSkipsEmptyValues(t *testing.T) {
	extra := decodeExtraDetails(t, `{"rule_results":[{"ACTOR":null,"REPO":""},{"ACTOR":"hyperNURb","REPO":null}]}`)

	got := detectionEvidence(extra)

	want := []DetectionEvidence{{Key: "ACTOR", Values: []string{"hyperNURb"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("evidence = %+v, want %+v", got, want)
	}
}

func TestDetectionEventsFallBackToRuleResultDatetime(t *testing.T) {
	extra := decodeExtraDetails(t, `{"rule_results":[{"DATETIME":"2026-09-16T18:00:00Z","IDS":[{"_ID":"evt-1"}]},{"DATETIME":"2026-09-15T18:00:00Z"}]}`)

	got := detectionEvents(extra)

	want := []DetectionEvent{
		{ID: "evt-1", Timestamp: "2026-09-16T18:00:00Z"},
		{Timestamp: "2026-09-15T18:00:00Z"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %+v, want %+v", got, want)
	}
}

func TestDetectionEventsTolerateMissingAndMalformedDetails(t *testing.T) {
	tests := []struct {
		name  string
		extra any
	}{
		{"nil", nil},
		{"empty object", decodeExtraDetails(t, `{}`)},
		{"not an object", decodeExtraDetails(t, `"nope"`)},
		{"rule_results not a list", decodeExtraDetails(t, `{"rule_results":"nope"}`)},
		{"rule_results entries not objects", decodeExtraDetails(t, `{"rule_results":["nope",7]}`)},
		{"IDS is unparsable JSON", decodeExtraDetails(t, `{"rule_results":[{"IDS":"[not json"}]}`)},
		{"IDS is an empty string", decodeExtraDetails(t, `{"rule_results":[{"IDS":""}]}`)},
		{"IDS entries not objects", decodeExtraDetails(t, `{"rule_results":[{"IDS":[1,2]}]}`)},
		{"IDS records carry no id or time", decodeExtraDetails(t, `{"rule_results":[{"IDS":[{"OTHER":"x"}]}]}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := detectionEvents(tt.extra); len(got) != 0 {
				t.Fatalf("events = %+v, want none", got)
			}
			if got := detectionEvidence(tt.extra); len(got) != 0 {
				t.Fatalf("evidence = %+v, want none", got)
			}
		})
	}
}

func TestDetectionEventsFromSingleRuleResult(t *testing.T) {
	extra := decodeExtraDetails(t, `{"rule_result":{"IDS":[{"_ID":"evt-1","_DATETIME":"2026-09-16T18:00:00Z"}]}}`)

	got := detectionEvents(extra)

	want := []DetectionEvent{{ID: "evt-1", Timestamp: "2026-09-16T18:00:00Z"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %+v, want %+v", got, want)
	}
}

func TestDetectionEventsFromFlatExtraDetails(t *testing.T) {
	extra := decodeExtraDetails(t, `{"rule_evaluated_at":"2026-09-16T19:00:00Z","IDS":[{"_ID":"evt-1","_DATETIME":"2026-09-16T18:00:00Z"}]}`)

	got := detectionEvents(extra)

	want := []DetectionEvent{{ID: "evt-1", Timestamp: "2026-09-16T18:00:00Z"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("events = %+v, want %+v", got, want)
	}
}

func TestDetectionEvidenceCollapsesDistinctValues(t *testing.T) {
	extra := decodeExtraDetails(t, `{"rule_results":[
		{"REPO":"Fencer-Security/app","ACTOR":"hyperNURb","GROUPING_KEY":"g","IDS":[{"_ID":"a"}]},
		{"REPO":"Fencer-Security/app","ACTOR":"someone-else","DATETIME":"2026-09-16T18:00:00Z"}
	]}`)

	got := detectionEvidence(extra)

	want := []DetectionEvidence{
		{Key: "ACTOR", Values: []string{"hyperNURb", "someone-else"}},
		{Key: "REPO", Values: []string{"Fencer-Security/app"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("evidence = %+v, want %+v", got, want)
	}
}

func TestDetectionEvidenceRendersNonStringValues(t *testing.T) {
	extra := decodeExtraDetails(t, `{"rule_results":[{"COUNT":3,"RATIO":1.5,"FORCED":true,"NESTED":{"a":1},"LIST":["x"],"MISSING":null}]}`)

	got := detectionEvidence(extra)

	want := []DetectionEvidence{
		{Key: "COUNT", Values: []string{"3"}},
		{Key: "FORCED", Values: []string{"true"}},
		{Key: "LIST", Values: []string{`["x"]`}},
		{Key: "NESTED", Values: []string{`{"a":1}`}},
		{Key: "RATIO", Values: []string{"1.5"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("evidence = %+v, want %+v", got, want)
	}
}

func TestStringListReadsRecommendations(t *testing.T) {
	tests := []struct {
		name  string
		value any
		want  []string
	}{
		{"strings", []any{"first", "second"}, []string{"first", "second"}},
		{"not a list", "nope", nil},
		{"nil", nil, nil},
		{"drops empties", []any{"", "kept"}, []string{"kept"}},
		{"renders non-strings", []any{float64(2)}, []string{"2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := stringList(tt.value); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("stringList = %+v, want %+v", got, tt.want)
			}
		})
	}
}
