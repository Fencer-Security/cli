package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"fencer/cli/api"
)

var whoamiCmd = &cobra.Command{
	Use:   "whoami",
	Short: "Show the authenticated user for the current organization",
	Args:  cobra.NoArgs,
	RunE:  runWhoami,
}

func init() {
	rootCmd.AddCommand(whoamiCmd)
}

// whoamiInfo is the JSON payload emitted by `fencer whoami`.
type whoamiInfo struct {
	ID           int    `json:"id"`
	Email        string `json:"email"`
	DisplayName  string `json:"display_name"`
	Role         string `json:"role"`
	Scope        string `json:"scope"`
	Organization string `json:"organization"`
	BaseURL      string `json:"base_url"`
}

// roleOrDash renders the membership role, or "—" for a principal with no
// membership role (Fencer staff), whose grants come from scope instead.
func roleOrDash(role string) string {
	if role == "" {
		return "—"
	}
	return role
}

func runWhoami(cmd *cobra.Command, _ []string) error {
	slug, err := resolveOrgSlug()
	if err != nil {
		return err
	}
	baseURL, err := resolveBaseURL()
	if err != nil {
		return err
	}

	client := api.New(baseURL, newHTTPClient(baseURL))
	user, err := client.GetCurrentUser(slug)
	if err != nil {
		return fmt.Errorf("failed to resolve current user: %w", err)
	}

	info := whoamiInfo{
		ID:           user.ID,
		Email:        user.Email,
		DisplayName:  user.DisplayName,
		Role:         user.Role,
		Scope:        user.Scope,
		Organization: slug,
		BaseURL:      baseURL,
	}

	if outputFormat == "json" {
		return outputJSON(info)
	}

	fmt.Printf("email        %s\n", user.Email)
	fmt.Printf("name         %s\n", user.DisplayName)
	fmt.Printf("role         %s\n", roleOrDash(user.Role))
	fmt.Printf("scope        %s\n", user.Scope)
	fmt.Printf("organization %s\n", slug)
	fmt.Printf("api          %s\n", baseURL)
	return nil
}
