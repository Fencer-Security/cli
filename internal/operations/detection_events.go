package operations

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"
)

// excludedEvidenceKeys are the rule_result keys that are either rendered
// elsewhere on the detection or are correlation bookkeeping rather than
// evidence. Mirrors EXCLUDED_KEYS in
// assets/javascript/features/detection-detail/sections/ConciseDetailsSection.tsx.
var excludedEvidenceKeys = map[string]bool{
	"IDS":                      true,
	"DATETIME":                 true,
	"ACTOR_KEY":                true,
	"GROUPING_KEY":             true,
	"TEMPORAL_KEY":             true,
	"DATA_SOURCE_ACTOR_KEY":    true,
	"DATA_SOURCE_GROUPING_KEY": true,
	"DATA_SOURCE_TEMPORAL_KEY": true,
}

// DetectionEvent is one source event behind a detection.
type DetectionEvent struct {
	ID        string `json:"id,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
}

// DetectionEvidence is one evaluated attribute, with every distinct value it
// took across the events in the detection group.
type DetectionEvidence struct {
	Key    string   `json:"key"`
	Values []string `json:"values"`
}

// normalizeRuleResults flattens Detection.extra_details into the evaluated event
// rows. The field holds a list of rule_results, a single rule_result, or a flat
// dict, depending on which executor wrote it.
func normalizeRuleResults(extraDetails any) []map[string]any {
	details, ok := extraDetails.(map[string]any)
	if !ok {
		return nil
	}
	if results, ok := details["rule_results"].([]any); ok {
		return objectsIn(results)
	}
	if result, ok := details["rule_result"].(map[string]any); ok {
		return []map[string]any{result}
	}
	rest := map[string]any{}
	for key, value := range details {
		switch key {
		case "rule_results", "rule_result", "rule_evaluated_at":
			continue
		}
		rest[key] = value
	}
	if len(rest) == 0 {
		return nil
	}
	return []map[string]any{rest}
}

// detectionEvents lists the source events behind a detection, newest first.
func detectionEvents(extraDetails any) []DetectionEvent {
	var events []DetectionEvent
	for _, entry := range normalizeRuleResults(extraDetails) {
		fallback := fieldString(entry, "DATETIME")
		ids := parseEventIDs(entry["IDS"])
		if len(ids) == 0 {
			if fallback != "" {
				events = append(events, DetectionEvent{Timestamp: fallback})
			}
			continue
		}
		for _, record := range ids {
			event := DetectionEvent{
				ID:        fieldString(record, "_ID"),
				Timestamp: fieldString(record, "_DATETIME"),
			}
			if event.Timestamp == "" {
				event.Timestamp = fallback
			}
			if event.ID == "" && event.Timestamp == "" {
				continue
			}
			events = append(events, event)
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		left, leftOK := parseEventTime(events[i].Timestamp)
		right, rightOK := parseEventTime(events[j].Timestamp)
		if leftOK && rightOK {
			return left.After(right)
		}
		return events[i].Timestamp > events[j].Timestamp
	})
	return events
}

// eventTimeLayouts are the shapes a timestamp takes: ISO 8601 from the source
// event, and the space-separated form Snowflake renders a TIMESTAMP as.
var eventTimeLayouts = []string{
	time.RFC3339Nano,
	"2006-01-02 15:04:05.999999999Z07:00",
	"2006-01-02 15:04:05.999999999",
	"2006-01-02T15:04:05.999999999",
}

func parseEventTime(value string) (time.Time, bool) {
	for _, layout := range eventTimeLayouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed, true
		}
	}
	return time.Time{}, false
}

// detectionEvidence collapses the evaluated event rows into one entry per
// attribute, carrying its distinct values across the group.
func detectionEvidence(extraDetails any) []DetectionEvidence {
	var keys []string
	values := map[string][]string{}
	seen := map[string]map[string]bool{}
	for _, entry := range normalizeRuleResults(extraDetails) {
		for _, key := range sortedKeys(entry) {
			if excludedEvidenceKeys[strings.ToUpper(key)] {
				continue
			}
			if seen[key] == nil {
				seen[key] = map[string]bool{}
				keys = append(keys, key)
			}
			value := displayValue(entry[key])
			if value == "" || seen[key][value] {
				continue
			}
			seen[key][value] = true
			values[key] = append(values[key], value)
		}
	}
	var evidence []DetectionEvidence
	for _, key := range keys {
		if len(values[key]) == 0 {
			continue
		}
		evidence = append(evidence, DetectionEvidence{Key: key, Values: values[key]})
	}
	return evidence
}

// parseEventIDs reads a rule_result's IDS field. Snowflake stores it as a
// serialized array, so it arrives as a JSON string as often as a real list.
func parseEventIDs(value any) []map[string]any {
	switch typed := value.(type) {
	case []any:
		return objectsIn(typed)
	case map[string]any:
		return []map[string]any{typed}
	case string:
		if typed == "" {
			return nil
		}
		var decoded any
		if err := json.Unmarshal([]byte(typed), &decoded); err != nil {
			return nil
		}
		return parseEventIDs(decoded)
	default:
		return nil
	}
}

func objectsIn(values []any) []map[string]any {
	var objects []map[string]any
	for _, value := range values {
		if object, ok := value.(map[string]any); ok {
			objects = append(objects, object)
		}
	}
	return objects
}

// fieldString reads a key case-insensitively: Sigma-converted rules emit
// uppercase _ID/_DATETIME, hand-written SQL rules emit lowercase.
func fieldString(entry map[string]any, key string) string {
	if value, ok := entry[key]; ok {
		rendered, _ := scalarString(value)
		return rendered
	}
	for candidate, value := range entry {
		if strings.EqualFold(candidate, key) {
			rendered, _ := scalarString(value)
			return rendered
		}
	}
	return ""
}

// scalarString renders a JSON scalar, and ignores objects and arrays.
func scalarString(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case bool:
		return strconv.FormatBool(typed), true
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64), true
	default:
		return "", false
	}
}

// displayValue renders any JSON value, compacting objects and arrays.
func displayValue(value any) string {
	if value == nil {
		return ""
	}
	if rendered, ok := scalarString(value); ok {
		return rendered
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func sortedKeys(entry map[string]any) []string {
	keys := make([]string, 0, len(entry))
	for key := range entry {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
