package cmd

import (
	"errors"
	"testing"

	"fencer/cli/internal/operations"
)

func TestCIContextFromGitHubActions(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_SERVER_URL", "https://github.com")
	t.Setenv("GITHUB_REPOSITORY", "acme/app")
	t.Setenv("GITHUB_RUN_ID", "42")
	t.Setenv("GITHUB_SHA", "abc123")
	t.Setenv("GITHUB_REF", "refs/heads/main")

	got := ciContextFromEnv(operations.CIContext{Commit: "override"})

	want := operations.CIContext{
		Provider:   "github",
		RunURL:     "https://github.com/acme/app/actions/runs/42",
		Commit:     "override",
		Ref:        "refs/heads/main",
		Repository: "acme/app",
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestCIContextOutsideGitHubActionsKeepsFlags(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "")
	t.Setenv("GITHUB_SHA", "abc123")

	got := ciContextFromEnv(operations.CIContext{RunURL: "https://ci.example.com/1"})

	if got != (operations.CIContext{RunURL: "https://ci.example.com/1"}) {
		t.Fatalf("got %+v", got)
	}
}

func TestGateErrorExitCodes(t *testing.T) {
	cases := map[string]int{operations.GateFail: 1, operations.GateError: 2}
	for result, want := range cases {
		err := &gateError{operations.ImageScanGateResult{Result: result, Reason: "x"}}
		if err.ExitCode() != want {
			t.Errorf("%s: exit code %d, want %d", result, err.ExitCode(), want)
		}
	}
}

func TestSetupErrorsExitTwo(t *testing.T) {
	err := &setupError{errors.New("organization slug is required")}

	if err.ExitCode() != 2 || err.Error() != "organization slug is required" {
		t.Fatalf("got %d %q", err.ExitCode(), err.Error())
	}
}
