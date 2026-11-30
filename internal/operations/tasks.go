package operations

import (
	"context"
	"fmt"
	"net/url"

	"fencer/cli/api"
)

// TasksListInput lists the organization's unassigned, org-level agent tasks so a re-run can reconcile
// against what it already maintains instead of duplicating it. Tasks a person owns are excluded — they
// are that person's work, not the coordinator's to recreate or reassign.
type TasksListInput struct {
	OrganizationInput
	PageInput
}

// TaskListItem is the projection of a task from the list endpoint. SourceKey is the key a re-run
// reuses to update a task in place.
type TaskListItem struct {
	ID                 int    `json:"id"`
	Title              string `json:"title"`
	Status             string `json:"status"`
	Priority           int    `json:"priority"`
	PriorityLevel      string `json:"priority_level"`
	SourceKey          string `json:"source_key"`
	VulnerabilityCount int    `json:"vulnerability_count"`
}

func taskFromAPI(t api.Task) TaskListItem {
	return TaskListItem{
		ID:                 t.ID,
		Title:              t.Title,
		Status:             t.Status,
		Priority:           t.Priority,
		PriorityLevel:      t.PriorityLevel,
		SourceKey:          t.SourceKey,
		VulnerabilityCount: t.VulnerabilityCount,
	}
}

// TasksList lists the organization's agent tasks so the coordinator can reconcile on re-run.
var TasksList = Register(Operation[TasksListInput, Page[TaskListItem]]{
	Name:        "tasks.list",
	Description: "List the organization's unassigned, org-level agent tasks (all statuses), so a re-run can reuse a task's source_key or resolve it instead of duplicating. Tasks a person already owns are excluded. Read-only.",
	Safety:      SafetyReadOnly,
	Idempotent:  true,
	Scopes:      []string{ScopeAPIRead},
	run: func(_ context.Context, client *api.Client, input TasksListInput) (Page[TaskListItem], error) {
		org, err := input.require()
		if err != nil {
			return Page[TaskListItem]{}, err
		}
		// Only the unassigned org-level backlog is the coordinator's to maintain; a person's assigned
		// work (including the assigned-vulnerability projections) is theirs, not the coordinator's.
		opts, err := listOptions(input.PageInput, url.Values{"assignee": {"none"}})
		if err != nil {
			return Page[TaskListItem]{}, err
		}
		result, err := client.ListTasks(org, opts)
		if err != nil {
			return Page[TaskListItem]{}, err
		}
		return pageFromAPI(result, taskFromAPI), nil
	},
})

type TasksGetInput struct {
	OrganizationInput
	SourceKey string `json:"source_key" jsonschema:"the task's source_key, as tasks.list returns it"`
}

// TaskDetail is what the agent needs to work a task. Instructions carries the coordinator's condensed
// fix; per-vulnerability detail stays behind vulnerabilities.get.
type TaskDetail struct {
	TaskListItem
	Description        string   `json:"description"`
	Instructions       string   `json:"instructions"`
	VulnerabilitySlugs []string `json:"vulnerability_slugs"`
}

// TasksGet lets the agent pull a task's details on demand instead of receiving them in its
// length-limited opening prompt.
var TasksGet = Register(Operation[TasksGetInput, TaskDetail]{
	Name:        "tasks.get",
	Description: "Get a single agent task by its source_key: description, suggested steps, and the slugs of its linked vulnerabilities (fetch each with vulnerabilities.get). Read-only.",
	Safety:      SafetyReadOnly,
	Idempotent:  true,
	Scopes:      []string{ScopeAPIRead},
	run: func(_ context.Context, client *api.Client, input TasksGetInput) (TaskDetail, error) {
		org, err := input.require()
		if err != nil {
			return TaskDetail{}, err
		}
		if input.SourceKey == "" {
			return TaskDetail{}, fmt.Errorf("source_key is required")
		}
		task, err := client.GetTask(org, input.SourceKey)
		if err != nil {
			return TaskDetail{}, err
		}
		slugs := task.VulnerabilitySlugs
		if slugs == nil {
			slugs = []string{}
		}
		return TaskDetail{
			TaskListItem:       taskFromAPI(task.Task),
			Description:        task.Description,
			Instructions:       task.Instructions,
			VulnerabilitySlugs: slugs,
		}, nil
	},
})
