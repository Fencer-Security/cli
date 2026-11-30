package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"fencer/cli/internal/operations"
)

var taskCmd = &cobra.Command{
	Use:   "task",
	Short: "Manage agent tasks",
}

var taskListCmd = &cobra.Command{
	Use:         "list",
	Short:       "List agent tasks (all statuses)",
	Annotations: map[string]string{operationAnnotation: operations.TasksList.Name},
	RunE:        runTaskList,
}

var taskGetCmd = &cobra.Command{
	Use:         "get <source-key>",
	Short:       "Get an agent task by source key, with its suggested steps and linked vulnerabilities",
	Args:        cobra.ExactArgs(1),
	Annotations: map[string]string{operationAnnotation: operations.TasksGet.Name},
	RunE:        runTaskGet,
}

func init() {
	rootCmd.AddCommand(taskCmd)
	taskCmd.AddCommand(taskListCmd)
	taskCmd.AddCommand(taskGetCmd)

	addPaginationFlags(taskListCmd)
}

func runTaskList(cmd *cobra.Command, _ []string) error {
	org, err := resolveOrgSlug()
	if err != nil {
		return err
	}
	client, err := newAPIClient()
	if err != nil {
		return err
	}

	page, err := operations.TasksList.Execute(cmd.Context(), client, operations.TasksListInput{
		OrganizationInput: operations.OrganizationInput{OrganizationSlug: org},
		PageInput:         operations.PageInput{Page: pageFlag, PageSize: pageSizeFlag},
	})
	if err != nil {
		return err
	}

	if outputFormat == "json" {
		return outputJSON(page)
	}

	rows := make([][]string, len(page.Results))
	for i, t := range page.Results {
		rows[i] = []string{t.SourceKey, t.Title, t.Status, t.PriorityLevel, fmt.Sprintf("%d", t.VulnerabilityCount)}
	}
	printTable([]string{"SOURCE-KEY", "TITLE", "STATUS", "PRIORITY", "VULNS"}, rows)
	printOperationPaginationFooter(page.Pagination)
	return nil
}

func runTaskGet(cmd *cobra.Command, args []string) error {
	org, err := resolveOrgSlug()
	if err != nil {
		return err
	}
	client, err := newAPIClient()
	if err != nil {
		return err
	}

	task, err := operations.TasksGet.Execute(cmd.Context(), client, operations.TasksGetInput{
		OrganizationInput: operations.OrganizationInput{OrganizationSlug: org},
		SourceKey:         args[0],
	})
	if err != nil {
		return err
	}

	if outputFormat == "json" {
		return outputJSON(task)
	}

	printTable([]string{"FIELD", "VALUE"}, [][]string{
		{"Source key", task.SourceKey},
		{"Title", task.Title},
		{"Status", task.Status},
		{"Priority", task.PriorityLevel},
		{"Vulns", strings.Join(task.VulnerabilitySlugs, ", ")},
	})
	for _, section := range []struct{ heading, body string }{
		{"Description", task.Description},
		{"Suggested steps", task.Instructions},
	} {
		if section.body != "" {
			fmt.Printf("\n%s\n%s\n", section.heading, sanitizeTerminal(section.body))
		}
	}
	return nil
}
