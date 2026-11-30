package operations

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"fencer/cli/api"
	"fencer/cli/api/schema"
)

type CIContext struct {
	Provider   string `json:"provider,omitempty" jsonschema:"CI provider, e.g. github"`
	RunURL     string `json:"run_url,omitempty" jsonschema:"link to the CI run"`
	Commit     string `json:"commit,omitempty" jsonschema:"commit SHA the image was built from"`
	Ref        string `json:"ref,omitempty" jsonschema:"branch or tag ref the CI run built"`
	Repository string `json:"repository,omitempty" jsonschema:"source repository, e.g. acme/app"`
}

type ScansScanImageInput struct {
	OrganizationInput
	Image    string    `json:"image" jsonschema:"container image: name@sha256:<digest> scans exactly that image; name:tag is resolved to the digest it points to now"`
	Artifact string    `json:"artifact,omitempty" jsonschema:"artifact slug, only needed when several artifacts share the image name"`
	Platform string    `json:"platform,omitempty" jsonschema:"os/arch to scan, e.g. linux/arm64; scanned exactly, with no fallback"`
	CI       CIContext `json:"ci,omitempty" jsonschema:"CI run to record on the scan"`
}

type ImageScan struct {
	Scan         string `json:"scan"`
	Artifact     string `json:"artifact"`
	ArtifactName string `json:"artifact_name"`
	Image        string `json:"image"`
	Tag          string `json:"tag"`
	Digest       string `json:"digest"`
	Platform     string `json:"platform"`
	Status       string `json:"status"`
	ResultsURL   string `json:"results_url"`
}

func optional(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

var ScansScanImage = Register(Operation[ScansScanImageInput, ImageScan]{
	Name: "scans.scan_image",
	Description: "Scan one container image digest from an already discovered registry repository, " +
		"e.g. an image a CI build just pushed. Returns the scan slug to wait on.",
	Safety:     SafetyMutating,
	Idempotent: false,
	Scopes:     []string{ScopeAPIWrite},
	run: func(ctx context.Context, client *api.Client, input ScansScanImageInput) (ImageScan, error) {
		org, err := input.require()
		if err != nil {
			return ImageScan{}, err
		}
		if input.Image == "" {
			return ImageScan{}, fmt.Errorf("image is required")
		}
		body := schema.CiImageScanWrite{
			Image:    input.Image,
			Artifact: optional(input.Artifact),
			Platform: optional(input.Platform),
			Ci: &schema.CiImageScanContext{
				Provider:   optional(input.CI.Provider),
				RunUrl:     optional(input.CI.RunURL),
				Commit:     optional(input.CI.Commit),
				Ref:        optional(input.CI.Ref),
				Repository: optional(input.CI.Repository),
			},
		}
		resp, err := retryRateLimited(ctx, createRetryInterval, func() (*api.CIImageScan, error) {
			return client.ScheduleCIImageScan(org, body)
		})
		if err != nil {
			return ImageScan{}, err
		}
		return ImageScan(*resp), nil
	},
})

const (
	GatePass  = "pass"
	GateFail  = "fail"
	GateError = "error"
)

var activeScanStatuses = []string{"queued", "running", "pending_approval"}

type ImageScanGateInput struct {
	OrganizationInput
	Scan         string
	FailOn       string
	Timeout      time.Duration
	PollInterval time.Duration
}

type ImageScanGateResult struct {
	Result   string                  `json:"result"`
	Reason   string                  `json:"reason,omitempty"`
	Status   string                  `json:"status"`
	Platform string                  `json:"platform"`
	FailOn   string                  `json:"fail_on"`
	Blocking []VulnerabilitySnapshot `json:"blocking"`
	Ignored  []VulnerabilitySnapshot `json:"ignored"`
}

// AwaitImageScanGate waits for one scan to finish and judges it against a severity threshold. Only a
// scan that finished without warnings can pass: any other ending, or running out of time, is an error.
// Findings ignored in Fencer are reported but never fail the gate.
func AwaitImageScanGate(ctx context.Context, client *api.Client, input ImageScanGateInput) (ImageScanGateResult, error) {
	result := ImageScanGateResult{Result: GateError, FailOn: input.FailOn}
	org, err := input.require()
	if err != nil {
		return result, err
	}
	severities, err := severitiesAtOrAbove(input.FailOn)
	if err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, input.Timeout)
	defer cancel()

	scan, err := waitForScan(ctx, client, org, input.Scan, input.PollInterval)
	if scan != nil {
		result.Status = scan.Status
		result.Platform = scan.ImagePlatform
	}
	if err != nil {
		result.Reason = err.Error()
		return result, nil
	}
	if scan.Status != "finished" {
		result.Reason = strings.TrimSpace(fmt.Sprintf("scan ended with status %s. %s", scan.Status, scan.FailedReason))
		return result, nil
	}
	if scan.HasWarnings || len(scan.WarningDetails) > 0 {
		result.Reason = "scan results are incomplete"
		if len(scan.WarningDetails) > 0 {
			result.Reason += ": " + scan.WarningDetails[0].Reason
		}
		return result, nil
	}

	notResolved := false
	findings, err := retryTransient(ctx, input.PollInterval, func() ([]VulnerabilitySnapshot, error) {
		return collectAllPages(func(page, pageSize int) (Page[VulnerabilitySnapshot], error) {
			return ScansListVulnerabilities.Execute(ctx, client, ScansListVulnerabilitiesInput{
				OrganizationInput: input.OrganizationInput,
				PageInput:         PageInput{Page: page, PageSize: pageSize},
				Slug:              input.Scan,
				Resolved:          &notResolved,
				Severity:          severities,
			})
		})
	})
	if err != nil {
		result.Reason = "could not read scan findings: " + err.Error()
		return result, nil
	}
	result.Blocking = []VulnerabilitySnapshot{}
	result.Ignored = []VulnerabilitySnapshot{}
	for _, finding := range findings {
		if finding.Ignored {
			result.Ignored = append(result.Ignored, finding)
		} else {
			result.Blocking = append(result.Blocking, finding)
		}
	}
	if len(result.Blocking) > 0 {
		result.Result = GateFail
		result.Reason = fmt.Sprintf("%d finding(s) at or above %s", len(result.Blocking), input.FailOn)
		return result, nil
	}
	result.Result = GatePass
	return result, nil
}

func waitForScan(ctx context.Context, client *api.Client, org, slug string, interval time.Duration) (*api.ScanDetail, error) {
	var scan *api.ScanDetail
	for {
		latest, err := retryTransient(ctx, interval, func() (*api.ScanDetail, error) {
			return client.GetScan(org, slug)
		})
		if err != nil {
			return scan, err
		}
		scan = latest
		if !slices.Contains(activeScanStatuses, scan.Status) {
			return scan, nil
		}
		select {
		case <-ctx.Done():
			return scan, fmt.Errorf("timed out waiting for scan %s (still %s)", slug, scan.Status)
		case <-time.After(interval):
		}
	}
}

// retryTransient retries fn while it fails with a network error, a 5xx or a 429, until ctx is done.
func retryTransient[T any](ctx context.Context, interval time.Duration, fn func() (T, error)) (T, error) {
	for {
		value, err := fn()
		if err == nil || !isTransient(err) {
			return value, err
		}
		select {
		case <-ctx.Done():
			return value, fmt.Errorf("timed out retrying after: %w", err)
		case <-time.After(interval):
		}
	}
}

var createRetryInterval = 10 * time.Second

const createRetries = 6

// retryRateLimited retries a request the API refused with 429 and so never acted on. Other failures,
// including a 5xx that may have queued a scan, are returned as they are.
func retryRateLimited[T any](ctx context.Context, interval time.Duration, fn func() (T, error)) (T, error) {
	var status *api.StatusError
	for attempt := 1; ; attempt++ {
		value, err := fn()
		if err == nil || attempt == createRetries || !errors.As(err, &status) || status.StatusCode != 429 {
			return value, err
		}
		select {
		case <-ctx.Done():
			return value, err
		case <-time.After(interval):
		}
	}
}

func isTransient(err error) bool {
	var status *api.StatusError
	if errors.As(err, &status) {
		return status.StatusCode >= 500 || status.StatusCode == 429
	}
	var network *url.Error
	return errors.As(err, &network)
}

func severitiesAtOrAbove(name string) ([]string, error) {
	code, err := SeverityCode(name)
	if err != nil {
		return nil, err
	}
	var codes []string
	for c := '0'; c <= rune(code[0]); c++ {
		codes = append(codes, string(c))
	}
	return codes, nil
}
