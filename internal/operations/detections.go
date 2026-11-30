package operations

import (
	"context"
	"fmt"
	"net/url"

	"fencer/cli/api"
	"fencer/cli/api/schema"
)

type Detection struct {
	Slug            string `json:"slug"`
	Title           string `json:"title"`
	Severity        int    `json:"severity"`
	Status          string `json:"status"`
	Confidence      int    `json:"confidence"`
	ConfidenceLabel string `json:"confidence_label"`
	AssigneeEmail   string `json:"assignee_email"`
	AssigneeName    string `json:"assignee_name"`
}

func detectionFromAPI(d api.Detection) Detection {
	return Detection{
		Slug:            d.Slug,
		Title:           d.Title,
		Severity:        d.Severity,
		Status:          d.Status,
		Confidence:      d.Confidence,
		ConfidenceLabel: d.ConfidenceLabel,
		AssigneeEmail:   d.AssigneeEmail,
		AssigneeName:    d.AssigneeName,
	}
}

type DetectionsListInput struct {
	OrganizationInput
	PageInput
	Asset       []string         `json:"asset,omitempty" jsonschema:"filter by asset slug(s)"`
	Status      string           `json:"status,omitempty" jsonschema:"filter by detection status"`
	Severity    []string         `json:"severity,omitempty" jsonschema:"severity filter(s): critical|high|medium|low|info or 0-4"`
	Assignee    []string         `json:"assignee,omitempty" jsonschema:"filter by assignee email(s) or me"`
	HasAssignee *bool            `json:"has_assignee,omitempty" jsonschema:"true = assigned, false = unassigned"`
	Query       string           `json:"q,omitempty" jsonschema:"text search across slug, title, description, asset name"`
	DetectedAt  string           `json:"detected_at,omitempty" jsonschema:"relative time window: 24h|7d|30d|90d|365d"`
	OrderBy     DetectionOrderBy `json:"order_by,omitempty"`
}

var DetectionsList = Register(Operation[DetectionsListInput, Page[Detection]]{
	Name:        "detections.list",
	Description: "List SIEM detections for an organization, with optional filters. Read-only.",
	Safety:      SafetyReadOnly,
	Idempotent:  true,
	Scopes:      []string{ScopeAPIRead},
	run: func(_ context.Context, client *api.Client, input DetectionsListInput) (Page[Detection], error) {
		org, err := input.require()
		if err != nil {
			return Page[Detection]{}, err
		}
		filters, err := input.filters(client, org)
		if err != nil {
			return Page[Detection]{}, err
		}
		opts, err := listOptions(input.PageInput, filters)
		if err != nil {
			return Page[Detection]{}, err
		}
		result, err := client.GetDetections(org, opts)
		if err != nil {
			return Page[Detection]{}, err
		}
		return pageFromAPI(result, detectionFromAPI), nil
	},
})

func (input DetectionsListInput) filters(client *api.Client, org string) (url.Values, error) {
	q := url.Values{}
	if err := addSeverityFilters(q, input.Severity); err != nil {
		return nil, err
	}
	addEach(q, "asset", input.Asset)
	if err := addAssigneeFilters(client, org, q, input.Assignee); err != nil {
		return nil, err
	}
	setIf(q, "status", input.Status)
	setBoolPtr(q, "has_assignee", input.HasAssignee)
	setIf(q, "q", input.Query)
	setIf(q, "detected_at", input.DetectedAt)
	if err := ValidateOrderBy[schema.DetectionsListParamsOrderBy](string(input.OrderBy)); err != nil {
		return nil, err
	}
	setIf(q, "order_by", string(input.OrderBy))
	return q, nil
}

// DetectionDetail is the triage view of a detection: the whole retrieve payload
// plus the source events and evaluated attributes decoded out of ExtraDetails.
type DetectionDetail struct {
	Slug                     string              `json:"slug"`
	UID                      string              `json:"uid"`
	EventID                  string              `json:"event_id"`
	Title                    string              `json:"title"`
	Description              string              `json:"description"`
	Severity                 int                 `json:"severity"`
	Status                   string              `json:"status"`
	Confidence               int                 `json:"confidence"`
	ConfidenceLabel          string              `json:"confidence_label"`
	DetectionRule            string              `json:"detection_rule"`
	DetectionRuleDisplayName string              `json:"detection_rule_display_name"`
	AssetName                string              `json:"asset_name"`
	AssetType                string              `json:"asset_type"`
	AssetStagedName          string              `json:"asset_staged_name"`
	AssigneeEmail            string              `json:"assignee_email"`
	AssigneeName             string              `json:"assignee_name"`
	DetectedAt               string              `json:"detected_at"`
	GroupingKey              string              `json:"grouping_key"`
	ActorKey                 string              `json:"actor_key"`
	TemporalKey              string              `json:"temporal_key"`
	LinearIssueKey           string              `json:"linear_issue_key"`
	JiraIssueKey             string              `json:"jira_issue_key"`
	Recommendations          []string            `json:"recommendations"`
	Events                   []DetectionEvent    `json:"events"`
	Evidence                 []DetectionEvidence `json:"evidence"`
	ExtraDetails             any                 `json:"extra_details"`
}

func detectionDetailFromAPI(d api.DetectionDetail) DetectionDetail {
	return DetectionDetail{
		Slug:                     d.Slug,
		UID:                      d.UID,
		EventID:                  d.EventID,
		Title:                    d.Title,
		Description:              d.Description,
		Severity:                 d.Severity,
		Status:                   d.Status,
		Confidence:               d.Confidence,
		ConfidenceLabel:          d.ConfidenceLabel,
		DetectionRule:            d.DetectionRule,
		DetectionRuleDisplayName: d.DetectionRuleDisplayName,
		AssetName:                d.AssetName,
		AssetType:                d.AssetType,
		AssetStagedName:          d.AssetStagedName,
		AssigneeEmail:            d.AssigneeEmail,
		AssigneeName:             d.AssigneeName,
		DetectedAt:               d.DetectedAt,
		GroupingKey:              d.GroupingKey,
		ActorKey:                 d.ActorKey,
		TemporalKey:              d.TemporalKey,
		LinearIssueKey:           d.LinearIssueKey,
		JiraIssueKey:             d.JiraIssueKey,
		Recommendations:          stringList(d.Recommendations),
		Events:                   detectionEvents(d.ExtraDetails),
		Evidence:                 detectionEvidence(d.ExtraDetails),
		ExtraDetails:             d.ExtraDetails,
	}
}

// Summary narrows a detail back to the list projection, for the mutation
// outputs that report on a detection rather than render it.
func (d DetectionDetail) Summary() Detection {
	return Detection{
		Slug:          d.Slug,
		Title:         d.Title,
		Severity:      d.Severity,
		Status:        d.Status,
		AssigneeEmail: d.AssigneeEmail,
		AssigneeName:  d.AssigneeName,
	}
}

// stringList reads the recommendations JSON field, which the model only
// promises is a list.
func stringList(value any) []string {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range items {
		if rendered := displayValue(item); rendered != "" {
			out = append(out, rendered)
		}
	}
	return out
}

type DetectionsGetInput struct {
	OrganizationInput
	Slug string `json:"slug" jsonschema:"detection slug, e.g. DET-9C4"`
}

var DetectionsGet = Register(Operation[DetectionsGetInput, DetectionDetail]{
	Name:        "detections.get",
	Description: "Get a single SIEM detection by its slug, including the rule, the evaluated evidence, and the source event IDs. Read-only.",
	Safety:      SafetyReadOnly,
	Idempotent:  true,
	Scopes:      []string{ScopeAPIRead},
	run: func(_ context.Context, client *api.Client, input DetectionsGetInput) (DetectionDetail, error) {
		org, err := input.require()
		if err != nil {
			return DetectionDetail{}, err
		}
		if input.Slug == "" {
			return DetectionDetail{}, fmt.Errorf("slug is required")
		}
		detection, err := client.GetDetection(org, input.Slug)
		if err != nil {
			return DetectionDetail{}, err
		}
		return detectionDetailFromAPI(*detection), nil
	},
})
