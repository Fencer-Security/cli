package cmd

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"fencer/cli/api"
	"fencer/cli/internal/operations"
)

var detectionCmd = &cobra.Command{
	Use:   "detection",
	Short: "Manage detections",
}

var detectionListCmd = &cobra.Command{
	Use:         "list",
	Short:       "List detections",
	Annotations: map[string]string{operationAnnotation: operations.DetectionsList.Name},
	RunE:        runDetectionList,
}

var detectionGetCmd = &cobra.Command{
	Use:         "get <slug>",
	Short:       "Get a detection by slug",
	Args:        cobra.ExactArgs(1),
	Annotations: map[string]string{operationAnnotation: operations.DetectionsGet.Name},
	RunE:        runDetectionGet,
}

var (
	detectionSeverity    []string
	detectionStatus      string
	detectionAsset       []string
	detectionAssignee    []string
	detectionHasAssignee optionalBool
	detectionQuery       string
	detectionDetectedAt  string
	detectionOrderBy     string
)

func init() {
	rootCmd.AddCommand(detectionCmd)
	detectionCmd.AddCommand(detectionListCmd)
	detectionCmd.AddCommand(detectionGetCmd)

	addPaginationFlags(detectionListCmd)
	f := detectionListCmd.Flags()
	f.StringSliceVar(&detectionSeverity, "severity", nil, "Filter by severity (repeatable): critical|high|medium|low|info")
	f.StringVar(&detectionStatus, "status", "", "Filter by status")
	f.StringSliceVar(&detectionAsset, "asset", nil, "Filter by asset slug (repeatable): e.g. ARES-AJ3")
	f.StringSliceVar(&detectionAssignee, "assignee", nil, "Filter by assignee (repeatable): email or \"me\"")
	addOptionalBool(detectionListCmd, &detectionHasAssignee, "has-assignee", "Filter for assigned detections (use --has-assignee=false for unassigned)")
	f.StringVar(&detectionQuery, "q", "", "Text search across slug, title, description, asset name")
	f.StringVar(&detectionDetectedAt, "detected-at", "", "Relative time window: 24h|7d|30d|90d|365d")
	f.StringVar(&detectionOrderBy, "order-by", "", "Sort order. One of: "+operations.DetectionOrderByHelp+". Prefix with '-' for descending.")
}

func runDetectionList(cmd *cobra.Command, args []string) error {
	slug, err := resolveOrgSlug()
	if err != nil {
		return err
	}

	client, err := newAPIClient()
	if err != nil {
		return err
	}

	page, err := operations.DetectionsList.Execute(cmd.Context(), client, operations.DetectionsListInput{
		OrganizationInput: operations.OrganizationInput{OrganizationSlug: slug},
		PageInput:         operations.PageInput{Page: pageFlag, PageSize: pageSizeFlag},
		Asset:             detectionAsset,
		Status:            detectionStatus,
		Severity:          detectionSeverity,
		Assignee:          detectionAssignee,
		HasAssignee:       detectionHasAssignee.Ptr(),
		Query:             detectionQuery,
		DetectedAt:        detectionDetectedAt,
		OrderBy:           operations.DetectionOrderBy(detectionOrderBy),
	})
	if err != nil {
		return err
	}

	if outputFormat == "json" {
		return outputJSON(page)
	}

	rows := make([][]string, len(page.Results))
	for i, d := range page.Results {
		rows[i] = []string{d.Slug, d.Title, api.SeverityName(d.Severity), d.Status, formatAssignee(d.AssigneeEmail)}
	}
	printTable([]string{"SLUG", "TITLE", "SEVERITY", "STATUS", "ASSIGNEE"}, rows)
	printOperationPaginationFooter(page.Pagination)
	return nil
}

func runDetectionGet(cmd *cobra.Command, args []string) error {
	slug, err := resolveOrgSlug()
	if err != nil {
		return err
	}

	client, err := newAPIClient()
	if err != nil {
		return err
	}

	detection, err := operations.DetectionsGet.Execute(cmd.Context(), client, operations.DetectionsGetInput{
		OrganizationInput: operations.OrganizationInput{OrganizationSlug: slug},
		Slug:              args[0],
	})
	if err != nil {
		return err
	}

	if outputFormat == "json" {
		return outputJSON(detection)
	}

	printDetectionDetail(detection)
	return nil
}

// maxEventRows caps the Events table; --output json carries the full list.
const maxEventRows = 20

func printDetectionDetail(detection operations.DetectionDetail) {
	rows := [][]string{
		{"Slug", detection.Slug},
		{"Title", detection.Title},
		{"Severity", api.SeverityName(detection.Severity)},
		{"Status", detection.Status},
		{"Confidence", formatConfidence(detection.Confidence, detection.ConfidenceLabel)},
		{"Rule", formatDetectionRule(detection)},
		{"Asset", orDash(formatAsset(detection.AssetType, detectionAssetName(detection)))},
		{"Detected at", orDash(detection.DetectedAt)},
		{"Assignee", formatAssignee(detection.AssigneeEmail)},
	}
	rows = appendIfSet(rows, "Actor key", detection.ActorKey)
	rows = appendIfSet(rows, "Grouping key", detection.GroupingKey)
	rows = appendIfSet(rows, "Temporal key", detection.TemporalKey)
	rows = appendIfSet(rows, "Linear issue", detection.LinearIssueKey)
	rows = appendIfSet(rows, "Jira issue", detection.JiraIssueKey)
	printTable([]string{"FIELD", "VALUE"}, rows)

	if detection.Description != "" {
		fmt.Printf("\nDescription\n%s\n", sanitizeTerminal(detection.Description))
	}

	if len(detection.Recommendations) > 0 {
		fmt.Println("\nRecommendations")
		for i, recommendation := range detection.Recommendations {
			fmt.Printf("%d. %s\n", i+1, sanitizeTerminal(recommendation))
		}
	}

	if len(detection.Evidence) > 0 {
		fmt.Println("\nEvidence")
		evidence := make([][]string, len(detection.Evidence))
		for i, item := range detection.Evidence {
			evidence[i] = []string{item.Key, strings.Join(item.Values, ", ")}
		}
		printTable([]string{"FIELD", "VALUE"}, evidence)
	}

	if len(detection.Events) > 0 {
		fmt.Println("\nEvents")
		shown := detection.Events[:min(len(detection.Events), maxEventRows)]
		events := make([][]string, len(shown))
		for i, event := range shown {
			events[i] = []string{orDash(event.ID), orDash(event.Timestamp)}
		}
		printTable([]string{"EVENT ID", "EVENT TIME"}, events)
		if hidden := len(detection.Events) - len(shown); hidden > 0 {
			fmt.Printf("… and %d more (use --output json)\n", hidden)
		}
	}
}

// formatDetectionRule renders the rule as "id (display name)" when the two differ.
func formatDetectionRule(detection operations.DetectionDetail) string {
	if detection.DetectionRuleDisplayName == "" || detection.DetectionRuleDisplayName == detection.DetectionRule {
		return detection.DetectionRule
	}
	return fmt.Sprintf("%s (%s)", detection.DetectionRule, detection.DetectionRuleDisplayName)
}

// formatConfidence renders the score with its label, e.g. "85 (High)".
func formatConfidence(score int, label string) string {
	if label == "" {
		return strconv.Itoa(score)
	}
	return fmt.Sprintf("%d (%s)", score, label)
}

// detectionAssetName falls back to the staged asset, which is what a detection
// carries before its asset is promoted into the inventory.
func detectionAssetName(detection operations.DetectionDetail) string {
	if detection.AssetName != "" {
		return detection.AssetName
	}
	return detection.AssetStagedName
}

func appendIfSet(rows [][]string, label, value string) [][]string {
	if value == "" {
		return rows
	}
	return append(rows, []string{label, value})
}

func orDash(value string) string {
	if value == "" {
		return "—"
	}
	return value
}
