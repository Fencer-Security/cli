package api

// FixResultGroup is the group fix a vulnerability was fixed in.
type FixResultGroup struct {
	Title           string   `json:"title"`
	Vulnerabilities []string `json:"vulnerabilities"`
}

// FixResultPatchStats is the size of a fix's patch.
type FixResultPatchStats struct {
	Files     int `json:"files"`
	Additions int `json:"additions"`
	Deletions int `json:"deletions"`
}

// FixResult is a vulnerability's latest fix: its status, its pull request or why none opened, its
// summary and the size of its patch. The patch itself is read with GetVulnerabilityFixPatch.
type FixResult struct {
	Attempt              string               `json:"attempt"`
	Status               string               `json:"status"`
	StartedAt            string               `json:"started_at"`
	UpdatedAt            string               `json:"updated_at"`
	Group                *FixResultGroup      `json:"group"`
	Repository           string               `json:"repository"`
	PullRequestState     string               `json:"pull_request_state"`
	PullRequestNumber    *int                 `json:"pull_request_number"`
	PullRequestURL       string               `json:"pull_request_url"`
	NoPullRequestReason  string               `json:"no_pull_request_reason"`
	NoPullRequestMessage string               `json:"no_pull_request_message"`
	Error                string               `json:"error"`
	Summary              string               `json:"summary"`
	PatchStats           *FixResultPatchStats `json:"patch_stats"`
	OutputExpired        bool                 `json:"output_expired"`
	DetailsURL           string               `json:"details_url"`
}
