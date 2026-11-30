package cmd

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"fencer/cli/api"
	"fencer/cli/internal/operations"
)

var scanImageCmd = &cobra.Command{
	Use:   "image <image>",
	Short: "Scan a container image digest and gate on its findings (for CI)",
	Long: `Scan one container image from a registry Fencer is connected to, wait for the scan, and exit
non-zero unless it finished cleanly with no findings at or above --fail-on: exit code 1 when findings
fail the gate, 2 on any other failure (access, plan, unknown image, or an incomplete scan).

Pass name@sha256:<digest> to scan exactly the image your build pushed; name:tag is resolved to the
digest the tag points to when the scan is queued, which may already be another build's push.
--platform scans exactly that os/arch. The repository must already be discovered in
Fencer. Findings ignored in Fencer are listed but never fail the gate. A failed, cancelled, skipped
or timed-out scan, or one with incomplete results (e.g. a denied pull), always fails.

On GitHub Actions the run URL, commit, ref and repository are recorded on the scan automatically.`,
	Example: `  fencer scan image 123456789012.dkr.ecr.us-east-1.amazonaws.com/app@sha256:... --fail-on high
  fencer scan image ghcr.io/acme/app:pr-42 --timeout 20m --output json`,
	Args:        cobra.ExactArgs(1),
	Annotations: map[string]string{operationAnnotation: operations.ScansScanImage.Name},
	RunE:        runScanImage,
}

var (
	scanImageArtifact     string
	scanImagePlatform     string
	scanImageFailOn       string
	scanImageTimeout      time.Duration
	scanImagePollInterval time.Duration
	scanImageNoWait       bool
	scanImageCI           operations.CIContext
)

func init() {
	scanCmd.AddCommand(scanImageCmd)
	f := scanImageCmd.Flags()
	f.StringVar(&scanImageArtifact, "artifact", "", "Artifact slug, when several artifacts share the image name")
	f.StringVar(&scanImagePlatform, "platform", "", "os/arch to scan, e.g. linux/arm64 (default: the artifact's platform, with fallbacks)")
	f.StringVar(&scanImageFailOn, "fail-on", "high", "Fail on findings at or above: critical|high|medium|low|info")
	f.DurationVar(&scanImageTimeout, "timeout", 30*time.Minute, "How long to wait for the scan")
	f.DurationVar(&scanImagePollInterval, "poll-interval", 10*time.Second, "How often to check the scan")
	f.BoolVar(&scanImageNoWait, "no-wait", false, "Queue the scan and exit without waiting or gating")
	f.StringVar(&scanImageCI.RunURL, "ci-run-url", "", "CI run URL to record (default: from GitHub Actions)")
	f.StringVar(&scanImageCI.Commit, "commit", "", "Commit SHA to record (default: $GITHUB_SHA)")
	f.StringVar(&scanImageCI.Ref, "ref", "", "Git ref to record (default: $GITHUB_REF)")
	f.StringVar(&scanImageCI.Repository, "ci-repository", "", "Source repository to record (default: $GITHUB_REPOSITORY)")
}

func ciContextFromEnv(flags operations.CIContext) operations.CIContext {
	ci := flags
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		ci.Provider = "github"
		if ci.RunURL == "" && os.Getenv("GITHUB_RUN_ID") != "" {
			ci.RunURL = fmt.Sprintf("%s/%s/actions/runs/%s",
				os.Getenv("GITHUB_SERVER_URL"), os.Getenv("GITHUB_REPOSITORY"), os.Getenv("GITHUB_RUN_ID"))
		}
		ci.Commit = firstNonEmpty(ci.Commit, os.Getenv("GITHUB_SHA"))
		ci.Ref = firstNonEmpty(ci.Ref, os.Getenv("GITHUB_REF"))
		ci.Repository = firstNonEmpty(ci.Repository, os.Getenv("GITHUB_REPOSITORY"))
	}
	return ci
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

type imageScanSummary struct {
	Scan operations.ImageScan           `json:"scan"`
	Gate operations.ImageScanGateResult `json:"gate"`
}

func runScanImage(cmd *cobra.Command, args []string) error {
	err := scanImageAndGate(cmd, args)
	var gate *gateError
	if err == nil || errors.As(err, &gate) {
		return err
	}
	return &setupError{err}
}

// setupError is a failure before the gate could judge a scan: it exits 2, like a gate error.
type setupError struct {
	err error
}

func (e *setupError) Error() string { return e.err.Error() }

func (e *setupError) Unwrap() error { return e.err }

func (e *setupError) ExitCode() int { return 2 }

func scanImageAndGate(cmd *cobra.Command, args []string) error {
	slug, err := resolveOrgSlug()
	if err != nil {
		return err
	}
	if _, err := operations.SeverityCode(scanImageFailOn); err != nil {
		return err
	}
	client, err := newAPIClient()
	if err != nil {
		return err
	}
	org := operations.OrganizationInput{OrganizationSlug: slug}
	if !strings.Contains(args[0], "@") {
		fmt.Fprintln(os.Stderr, "Warning: no digest given; the tag is resolved when the scan is queued and may not be the image this build pushed. Pass name@sha256:<digest> to scan it exactly.")
	}

	scan, err := operations.ScansScanImage.Execute(cmd.Context(), client, operations.ScansScanImageInput{
		OrganizationInput: org,
		Image:             args[0],
		Artifact:          scanImageArtifact,
		Platform:          scanImagePlatform,
		CI:                ciContextFromEnv(scanImageCI),
	})
	if err != nil {
		return err
	}
	if scanImageNoWait {
		if outputFormat == "json" {
			return outputJSON(scan)
		}
		fmt.Printf("Queued scan %s of %s\n%s\n", scan.Scan, scan.Image, scan.ResultsURL)
		return nil
	}
	if outputFormat != "json" {
		fmt.Fprintf(os.Stderr, "Scanning %s (scan %s)\n%s\n", scan.Image, scan.Scan, scan.ResultsURL)
	}

	gate, err := operations.AwaitImageScanGate(cmd.Context(), client, operations.ImageScanGateInput{
		OrganizationInput: org,
		Scan:              scan.Scan,
		FailOn:            scanImageFailOn,
		Timeout:           scanImageTimeout,
		PollInterval:      scanImagePollInterval,
	})
	if err != nil {
		return err
	}

	if outputFormat == "json" {
		if err := outputJSON(imageScanSummary{Scan: scan, Gate: gate}); err != nil {
			return err
		}
	} else {
		printImageScanGate(gate)
	}
	if gate.Result != operations.GatePass {
		return &gateError{gate}
	}
	return nil
}

type gateError struct {
	gate operations.ImageScanGateResult
}

func (e *gateError) Error() string {
	return fmt.Sprintf("image scan gate: %s: %s", e.gate.Result, e.gate.Reason)
}

func (e *gateError) ExitCode() int {
	if e.gate.Result == operations.GateFail {
		return 1
	}
	return 2
}

func printImageScanGate(gate operations.ImageScanGateResult) {
	if len(gate.Blocking) > 0 {
		rows := make([][]string, len(gate.Blocking))
		for i, v := range gate.Blocking {
			rows[i] = []string{v.Slug, v.Title, api.SeverityName(v.Severity), v.LocationTitle}
		}
		printTable([]string{"SLUG", "TITLE", "SEVERITY", "LOCATION"}, rows)
	}
	if len(gate.Ignored) > 0 {
		fmt.Printf("%d finding(s) at or above %s are ignored in Fencer and did not fail the gate\n", len(gate.Ignored), gate.FailOn)
	}
	if gate.Platform != "" {
		fmt.Printf("Scanned platform: %s\n", gate.Platform)
	}
	if gate.Result == operations.GatePass {
		fmt.Printf("Passed: no findings at or above %s\n", gate.FailOn)
	}
}
