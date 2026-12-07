// Copyright 2022 Allstar Authors

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package action

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"actionlint.kjanat.dev"
	"github.com/gobwas/glob"
	"github.com/google/go-github/v84/github"

	"github.com/ossf/allstar/internal/testutil"
	"github.com/ossf/allstar/pkg/config"
)

func TestListWorkflowsRealCanceledRequest(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	workflows, err := listWorkflowsReal(ctx, github.NewClient(nil), "owner", "repo")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context cancellation, got %v", err)
	}
	if workflows != nil {
		t.Errorf("expected no workflows, got %v", workflows)
	}
}

func TestSortableRules(t *testing.T) {
	t.Parallel()

	makeRule := func(method, priority string, priorityInt int) *internalRule {
		return &internalRule{
			Rule: &Rule{
				Method:   method,
				Priority: priority,
			},
			priorityInt: priorityInt,
		}
	}

	t.Run("higher priority sorts before lower priority regardless of method", func(t *testing.T) {
		t.Parallel()

		// Start with the high-priority deny rule already first.
		// The buggy Less() will incorrectly move the low-priority allow
		// rule ahead of it because it returns true when Method != "deny",
		// ignoring that priorityInt is worse (higher number).
		rules := sortableRules{
			makeRule("deny", "high", 1),
			makeRule("allow", "low", 3),
		}
		sort.Sort(rules)

		if len(rules) != 2 {
			t.Fatalf("expected 2 rules after sort, got %d", len(rules))
		}
		if rules[0].priorityInt != 1 || rules[1].priorityInt != 3 {
			t.Errorf("expected order [high(1), low(3)], got [%s(%d), %s(%d)]",
				rules[0].Priority, rules[0].priorityInt,
				rules[1].Priority, rules[1].priorityInt)
		}
	})

	t.Run("priority ordering preserved across mixed methods", func(t *testing.T) {
		t.Parallel()

		// Three rules at different priorities with mixed methods.
		// The buggy Less() can reorder these incorrectly because a
		// low-priority non-deny rule claims to be "less than" a
		// higher-priority deny rule.
		rules := sortableRules{
			makeRule("deny", "high", 1),
			makeRule("allow", "low", 3),
			makeRule("require", "medium", 2),
		}
		sort.Sort(rules)

		for i := 1; i < len(rules); i++ {
			if rules[i].priorityInt < rules[i-1].priorityInt {
				t.Errorf("priority ordering violated at index %d: %s(%d) came after %s(%d)",
					i, rules[i].Priority, rules[i].priorityInt,
					rules[i-1].Priority, rules[i-1].priorityInt)
			}
		}
	})
}

//nolint:paralleltest // Replaces package-level workflow and configuration mocks.
func TestCheck(t *testing.T) {
	createWorkflowRun := func(sha string, complete bool, passing *bool) *github.WorkflowRun {
		status := "completed"
		if !complete {
			status = "queued"
		}
		conc := "failure"
		if passing == nil {
			conc = ""
		} else if *passing {
			conc = "success"
		}
		return &github.WorkflowRun{
			HeadSHA:    &sha,
			Status:     &status,
			Conclusion: &conc,
		}
	}

	boolptr := func(b bool) *bool {
		return &b
	}

	strptr := func(s string) *string {
		return &s
	}

	denyAll := &Rule{
		Name:   "Deny default",
		Method: "deny",
	}

	requireGoAction := &Rule{
		Name:   "Require mandatory Go Actions",
		Method: "require",
		Actions: []*ActionSelector{
			{
				Name:    "ossf/go-action",
				Version: "commit-ref-1",
			},
		},
		RequireAll: true,
	}

	tests := []actionCheckTest{
		{
			Name: "Deny all, has Action",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							denyAll,
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "basic.yaml",
				},
			},
			ExpectPass:    false,
			ExpectMessage: []string{"denied by deny rule \"Deny default\""},
		},
		{
			Name: "Deny all, no Action",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							denyAll,
						},
					},
				},
			},
			Workflows:  []testingWorkflowMetadata{},
			ExpectPass: true,
		},
		{
			Name: "Deny all, no Action (but Workflow present)",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							denyAll,
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "actionless.yaml",
				},
			},
			ExpectPass: true,
		},
		{
			Name: "Deny all, Action present",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							denyAll,
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "basic.yaml",
				},
			},
			ExpectPass: false,
		},
		{
			Name: "Deny container image, pinned by digest",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:   "Deny images",
								Method: "deny",
								Actions: []*ActionSelector{
									{
										Name: "docker://*",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "docker-image-digest.yaml",
				},
			},
			ExpectPass:    false,
			ExpectMessage: []string{"denied by deny rule \"Deny images\""},
		},
		{
			Name: "Deny container image, tagged",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:   "Deny images",
								Method: "deny",
								Actions: []*ActionSelector{
									{
										Name: "docker://*",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "docker-image-tag.yaml",
				},
			},
			ExpectPass:    false,
			ExpectMessage: []string{"denied by deny rule \"Deny images\""},
		},
		{
			Name: "Deny some, repo match",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Repos: []*RepoSelector{
							{
								Name: "*",
							},
						},
						Rules: []*Rule{
							{
								Name:   "Deny some",
								Method: "deny",
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "basic.yaml",
				},
			},
			ExpectPass:    false,
			ExpectMessage: []string{"denied by deny rule \"Deny some\""},
		},
		{
			Name: "Deny some, repo no match due to exclusion",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Repos: []*RepoSelector{
							{
								Name: "*",
								Exclude: []*RepoSelector{
									{
										Name: "t*srepo",
									},
								},
							},
						},
						Rules: []*Rule{
							{
								Name:   "Deny some",
								Method: "deny",
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "basic.yaml",
				},
			},
			ExpectPass: true,
		},
		{
			Name: "Allowlist new versions, new version",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:   "Allowlist trusted Actions",
								Method: "allow",
								Actions: []*ActionSelector{
									{
										Name: "actions/*",
									},
									{
										Name:    "gradle/wrapper-validation-action",
										Version: ">= 1",
									},
								},
							},
							denyAll,
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "gradle-wrapper-validate.yaml",
				},
			},
			ExpectPass: true,
		},
		{
			Name: "Allowlist new versions, old version",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:   "Allowlist trusted Actions",
								Method: "allow",
								Actions: []*ActionSelector{
									{
										Name: "actions/*",
									},
									{
										Name:    "gradle/wrapper-validation-action",
										Version: ">= 2",
									},
								},
							},
							denyAll,
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "gradle-wrapper-validate.yaml",
				},
			},
			ExpectPass: false,
			ExpectMessage: []string{
				"does not meet version requirement \">= 2\" for allow rule \"Allowlist",
				"denied by deny rule \"Deny default\"",
			},
		},
		{
			Name: "Allowlist new versions, new version and old version",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Name: "RG1",
						Rules: []*Rule{
							{
								Name:   "Allowlist trusted Actions",
								Method: "allow",
								Actions: []*ActionSelector{
									{
										Name: "actions/*",
									},
									{
										Name:    "gradle/wrapper-validation-action",
										Version: ">= 1.0.4",
									},
								},
							},
							denyAll,
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "gradle-wrapper-validate.yaml",
				},
				{
					File: "gradle-wrapper-validate-outdated.yaml",
				},
			},
			ExpectPass: false,
			ExpectMessage: []string{
				`version v1.0.3 hit deny rule "Deny default"`,
				`does not meet version requirement ">= 1.0.4" * (member of rule group "RG1")`,
				`denied by deny rule "Deny default" (member of rule group "RG1")`,
			},
		},
		{
			Name: "Require new version, new version",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:   "Require Gradle Wrapper validation",
								Method: "require",
								Actions: []*ActionSelector{
									{
										Name:    "gradle/wrapper-validation-action",
										Version: ">= 1.0.4",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "gradle-wrapper-validate.yaml",
				},
			},
			ExpectPass: true,
		},
		{
			Name: "Require new version, old version",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:   "Require Gradle Wrapper validation",
								Method: "require",
								Actions: []*ActionSelector{
									{
										Name:    "gradle/wrapper-validation-action",
										Version: ">= 2",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "gradle-wrapper-validate.yaml",
				},
			},
			ExpectPass: false,
			ExpectMessage: []string{
				"Require rule \"Require Gradle * not satisfied",
				"0 / 1 requisites met",
				"Update *\"gradle/wrapper-val*\" to version satisfying \">= 2\"",
			},
		},
		{
			Name: "Require multiple, all present",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:       "Required Actions",
								Method:     "require",
								RequireAll: true,
								Actions: []*ActionSelector{
									{
										Name: "gradle/wrapper-validation-action",
									},
									{
										Name: "ossf/go-action",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "gradle-wrapper-validate.yaml",
				},
				{
					File: "go-workflow.yaml",
				},
			},
			ExpectPass: true,
		},
		{
			Name: "Require multiple, one present",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:       "Required Actions",
								Method:     "require",
								RequireAll: true,
								Actions: []*ActionSelector{
									{
										Name: "gradle/wrapper-validation-action",
									},
									{
										Name: "ossf/go-action",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "gradle-wrapper-validate.yaml",
				},
			},
			ExpectPass: false,
			ExpectMessage: []string{
				`1 / 2 requisites met`,
				`Add Action "ossf/go-action"`,
			},
		},
		{
			Name: "Require passing, passing on latest",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:     "Require Gradle Wrapper validation",
								Method:   "require",
								MustPass: true,
								Actions: []*ActionSelector{
									{
										Name:    "gradle/wrapper-validation-action",
										Version: ">= 1.0.4",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "gradle-wrapper-validate.yaml",
					Runs: []*github.WorkflowRun{
						createWorkflowRun("sha-latest", true, boolptr(true)),
					},
				},
			},
			LatestCommitHash: "sha-latest",
			ExpectPass:       true,
		},
		{
			Name: "Require passing, commit hash lookup fails",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:     "Require Gradle Wrapper validation",
								Method:   "require",
								MustPass: true,
								Actions: []*ActionSelector{
									{
										Name:    "gradle/wrapper-validation-action",
										Version: ">= 1.0.4",
									},
								},
							},
							{
								Name:   "Require CodeQL",
								Method: "require",
								Actions: []*ActionSelector{
									{
										Name: "github/codeql-action/analyze",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "gradle-wrapper-validate.yaml",
					Runs: []*github.WorkflowRun{
						createWorkflowRun("sha-latest", true, boolptr(true)),
					},
				},
			},
			LatestCommitHashErr: errors.New("Git Repository is empty"),
			ExpectMessage:       []string{"Require CodeQL"},
			ExpectPass:          false,
		},
		{
			Name: "Require passing, commit hash fetched once for several rules",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:     "Require Gradle Wrapper validation",
								Method:   "require",
								MustPass: true,
								Actions: []*ActionSelector{
									{
										Name:    "gradle/wrapper-validation-action",
										Version: ">= 1.0.4",
									},
								},
							},
							{
								Name:     "Require Gradle Wrapper validation again",
								Method:   "require",
								MustPass: true,
								Actions: []*ActionSelector{
									{
										Name:    "gradle/wrapper-validation-action",
										Version: ">= 1.0.4",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "gradle-wrapper-validate.yaml",
					Runs: []*github.WorkflowRun{
						createWorkflowRun("sha-latest", true, boolptr(true)),
					},
				},
			},
			LatestCommitHash: "sha-latest",
			ExpectHashCalls:  1,
			ExpectPass:       true,
		},
		{
			Name: "Require passing, pending on latest",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:     "Require Gradle Wrapper validation",
								Method:   "require",
								MustPass: true,
								Actions: []*ActionSelector{
									{
										Name:    "gradle/wrapper-validation-action",
										Version: ">= 1.0.4",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "gradle-wrapper-validate.yaml",
					Runs: []*github.WorkflowRun{
						createWorkflowRun("sha-latest", false, nil),
					},
				},
			},
			LatestCommitHash: "sha-latest",
			ExpectPass:       true,
		},
		{
			Name: "Require passing, passing only on old commit",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:     "Require Gradle Wrapper validation",
								Method:   "require",
								MustPass: true,
								Actions: []*ActionSelector{
									{
										Name:    "gradle/wrapper-validation-action",
										Version: ">= 1.0.4",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "gradle-wrapper-validate.yaml",
					Runs: []*github.WorkflowRun{
						createWorkflowRun("sha-old", true, boolptr(true)),
					},
				},
			},
			LatestCommitHash: "sha-latest",
			ExpectPass:       false,
			ExpectMessage: []string{
				`Require rule "Require * not satisfied`,
				`0 / 1 requisites met`,
				`Fix non-passing Action "gradle/wrapper*" in workflow "GW Validate`,
			},
		},
		{
			Name: "Require passing, failing on current commit",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:     "Require Gradle Wrapper validation",
								Method:   "require",
								MustPass: true,
								Actions: []*ActionSelector{
									{
										Name:    "gradle/wrapper-validation-action",
										Version: ">= 1.0.4",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "gradle-wrapper-validate.yaml",
					Runs: []*github.WorkflowRun{
						createWorkflowRun("sha-latest", true, boolptr(false)),
					},
				},
			},
			LatestCommitHash: "sha-latest",
			ExpectPass:       false,
			ExpectMessage: []string{
				"Require rule \"Require * not satisfied",
				"0 / 1 requisites met",
				"Fix non-passing * \"gradle/wrapper*\"",
			},
		},
		{
			Name: "Require, not present",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:   "Require Gradle Wrapper validation",
								Method: "require",
								Actions: []*ActionSelector{
									{
										Name:    "gradle/wrapper-validation-action",
										Version: ">= 1.0.4",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "basic.yaml",
				},
			},
			LatestCommitHash: "sha-latest",
			ExpectPass:       false,
			ExpectMessage: []string{
				"Require rule \"Require * not satisfied",
				"0 / 1 requisites met",
				"Add Action \"gradle/wrapper*\" with version satisfying \">= 1.0.4\"",
			},
		},
		{
			Name: "Require for lang, present",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Name: "Go repos",
						Repos: []*RepoSelector{
							{
								Language: []string{"go"},
							},
						},
						Rules: []*Rule{
							requireGoAction,
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "go-workflow.yaml",
				},
			},
			Langs: map[string]int{
				"go": 1000,
			},
			ExpectPass:    true,
			ExpectMessage: []string{},
		},
		{
			Name: "Require for lang, missing",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Name: "Go repos",
						Repos: []*RepoSelector{
							{
								Language: []string{"go"},
							},
						},
						Rules: []*Rule{
							requireGoAction,
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "basic.yaml",
				},
			},
			Langs: map[string]int{
				"go": 1000,
			},
			ExpectPass: false,
			ExpectMessage: []string{
				`Require rule "Require mandatory Go Actions* (member of rule group "Go repos* not satisfied`,
				`Add Action "ossf/go-action" with version satisfying "commit-ref-1"`,
			},
		},
		{
			Name: "Require for another lang, missing",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Name: "Go repos",
						Repos: []*RepoSelector{
							{
								Language: []string{"go"},
							},
						},
						Rules: []*Rule{
							requireGoAction,
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "basic.yaml",
				},
			},
			Langs: map[string]int{
				"ts": 1000,
			},
			ExpectPass: true,
		},
		{
			Name: "Require for non-top but significant lang, missing",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Name: "Go repos",
						Repos: []*RepoSelector{
							{
								Language: []string{"go"},
							},
						},
						Rules: []*Rule{
							requireGoAction,
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "basic.yaml",
				},
			},
			Langs: map[string]int{
				"c":  7000,
				"go": 5000,
			},
			ExpectPass: false,
		},
		{
			Name: "Require for insignificant lang, missing",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Name: "Go repos",
						Repos: []*RepoSelector{
							{
								Language: []string{"go"},
							},
						},
						Rules: []*Rule{
							requireGoAction,
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "basic.yaml",
				},
			},
			Langs: map[string]int{
				"c":  7000,
				"go": 60,
			},
			ExpectPass: true,
		},
		{
			Name: "Require Action with semver constraint, but it is commit-pinned in repo",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Name: "All repos",
						Rules: []*Rule{
							{
								Name:   "Require some action",
								Method: "require",
								Actions: []*ActionSelector{
									{
										Name:    "ossf/test-action",
										Version: ">= v1.0.0",
									},
								},
							},
						},
					},
				},
			},
			Tags: map[string][]*github.RepositoryTag{
				"ossf/test-action": {
					{
						Name: strptr("v1.2.0"),
						Commit: &github.Commit{
							SHA: strptr("696c241da8ea301b3f1d2343c45c1e4aa38f90c7"),
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "version-pinned.yaml",
				},
			},
			ExpectPass: true,
		},
		{
			Name: "Require Action with semver constraint, and old version is commit-pinned in repo",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Name: "All repos",
						Rules: []*Rule{
							{
								Name:   "Require some action",
								Method: "require",
								Actions: []*ActionSelector{
									{
										Name:    "ossf/test-action",
										Version: ">= v1.0.0",
									},
								},
							},
						},
					},
				},
			},
			Tags: map[string][]*github.RepositoryTag{
				"ossf/test-action": {
					{
						Name: strptr("v0.9.0"),
						Commit: &github.Commit{
							SHA: strptr("696c241da8ea301b3f1d2343c45c1e4aa38f90c7"),
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "version-pinned.yaml",
				},
			},
			ExpectPass: false,
			ExpectMessage: []string{
				`Update Action \"ossf/test-action\" to * ">= v1.0.0"`,
			},
		},
		{
			Name: "Deny higher priority than allow",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:     "Allow all",
								Method:   "allow",
								Priority: "medium",
							},
							{
								Name:     "Deny all",
								Method:   "deny",
								Priority: "high",
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "basic.yaml",
				},
			},
			ExpectPass:    false,
			ExpectMessage: []string{"denied by deny rule \"Deny all\""},
		},
		{
			Name: "Critical deny overrides low allow, deny rule listed first",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							// Deny is listed first in config. The buggy
							// Less() will incorrectly swap the low-priority
							// allow ahead of this critical deny.
							{
								Name:     "Critical deny",
								Method:   "deny",
								Priority: "critical",
							},
							{
								Name:     "Low allow",
								Method:   "allow",
								Priority: "low",
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "basic.yaml",
				},
			},
			ExpectPass:    false,
			ExpectMessage: []string{"denied by deny rule \"Critical deny\""},
		},
		{
			Name: "High deny in first group overrides low allow in second group",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Name: "Security",
						Rules: []*Rule{
							{
								Name:     "Deny untrusted",
								Method:   "deny",
								Priority: "high",
							},
						},
					},
					{
						Name: "Convenience",
						Rules: []*Rule{
							{
								Name:     "Allow known",
								Method:   "allow",
								Priority: "low",
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "basic.yaml",
				},
			},
			ExpectPass:    false,
			ExpectMessage: []string{"denied by deny rule \"Deny untrusted\""},
		},
		{
			Name: "Deny same priority as allow",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:     "Allow all",
								Method:   "allow",
								Priority: "high",
							},
							{
								Name:     "Deny all",
								Method:   "deny",
								Priority: "high",
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "basic.yaml",
				},
			},
			ExpectPass: true,
		},
		{
			Name: "Deny lower priority than allow",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:     "Allow all",
								Method:   "allow",
								Priority: "high",
							},
							{
								Name:     "Deny all",
								Method:   "deny",
								Priority: "low",
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "basic.yaml",
				},
			},
			ExpectPass: true,
		},
		{
			Name: "Invalid workflow present",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:     "Allow all",
								Method:   "allow",
								Priority: "high",
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "invalid.yaml",
				},
			},
			ExpectPass: true,
		},
		{
			Name: "Invalid workflow present along with workflow with denied Action",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:   "Deny ossf/test-action",
								Method: "deny",
								Actions: []*ActionSelector{
									{
										Name: "ossf/test-action",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "invalid.yaml",
				},
				{
					File: "version-pinned.yaml",
				},
			},
			ExpectPass: false,
		},
		{
			Name: "Required Action present in workflow without correct \"on\" values",
			Org: OrgConfig{
				Action: "issue",
				Groups: []*RuleGroup{
					{
						Rules: []*Rule{
							{
								Name:   "Require ossf/required-action",
								Method: "require",
								Actions: []*ActionSelector{
									{
										Name: "ossf/required-action",
									},
								},
							},
						},
					},
				},
			},
			Workflows: []testingWorkflowMetadata{
				{
					File: "no-on.yaml",
				},
			},
			ExpectPass: false,
			ExpectMessage: []string{
				`Enable workflow "Test Workflow 2" containing Action "oss* to run on pull_request and push.`,
			},
		},
	}

	a := NewAction()

	for _, test := range tests {
		t.Run(test.Name, func(t *testing.T) {
			hashCalls := setupActionCheck(t, &test)

			res, err := a.Check(context.Background(), nil, "thisorg", "thisrepo")
			// Check result
			if err != nil {
				t.Errorf("Error: %e", err)
			}

			if res.Pass != test.ExpectPass {
				t.Errorf("Expect pass = %t, got pass = %t", test.ExpectPass, res.Pass)
				t.Logf("NotifyText:\n%s", res.NotifyText)
			}

			if test.ExpectHashCalls != 0 && *hashCalls != test.ExpectHashCalls {
				t.Errorf("Expect getLatestCommitHash calls = %d, got %d",
					test.ExpectHashCalls, *hashCalls)
			}

			if !res.Pass {
				checkFailedRules(t, testutil.RequireType[details](t, res.Details).FailedRules)
			}

			for _, message := range test.ExpectMessage {
				comp, err := glob.Compile("*" + message + "*")
				if err != nil {
					t.Errorf("failed to parse ExpectMessage glob: %s", err.Error())
				}
				if !comp.Match(res.NotifyText) {
					t.Errorf("\"%s\" does not contain \"%s\"", res.NotifyText, message)
				}
			}
		})
	}
}

type testingWorkflowMetadata struct {
	// File is the actual filename of the workflow to load.
	// Will be loaded from test_workflows/ directory.
	File string

	Runs []*github.WorkflowRun
}

func loadTestWorkflows(t *testing.T, workflows []testingWorkflowMetadata) ([]*workflowMetadata, error) {
	t.Helper()
	var wfs []*workflowMetadata
	for _, w := range workflows {
		d, err := os.ReadFile(filepath.Join("test_workflows", w.File))
		if err != nil {
			return nil, fmt.Errorf("failed to open test workflow file: %w", err)
		}
		workflow, errs := actionlint.Parse(d)
		if len(errs) > 0 {
			for _, er := range errs {
				t.Logf("parse err on %s: %s", w.File, er.Error())
			}
		}
		if workflow == nil {
			t.Logf("nil workflow")
			continue
		}
		wfs = append(wfs, &workflowMetadata{
			filename: w.File,
			workflow: workflow,
		})
	}
	return wfs, nil
}

func checkFailedRules(t *testing.T, rules []*Rule) {
	t.Helper()
	if rules == nil {
		t.Errorf("FailedRules nil")
	}
	for i, r := range rules {
		if r == nil {
			t.Errorf("nil Rule in FailedRules")
		}
		for i2, r2 := range rules {
			if i != i2 && r == r2 {
				t.Errorf("duplicate Rule in FailedRules")
			}
		}
	}
}

type actionCheckTest struct {
	Name string

	Org OrgConfig

	// Workflows is a map of filenames to workflowMetadata structs.
	// Filename: just filename eg. "my_workflow.yaml"
	Workflows []testingWorkflowMetadata

	LatestCommitHash string

	// LatestCommitHashErr is returned by the getLatestCommitHash stub
	// instead of LatestCommitHash when set.
	LatestCommitHashErr error

	// ExpectHashCalls, when non-zero, is the number of times
	// getLatestCommitHash is expected to be called.
	ExpectHashCalls int

	Langs map[string]int

	// Tags is a map of "owner/repo" to []*github.RepositoryTag
	Tags map[string][]*github.RepositoryTag

	ExpectMessage []string
	ExpectPass    bool
}

func setupActionCheck(t *testing.T, test *actionCheckTest) *int {
	t.Helper()
	// Override external functions

	configFetchConfig = func(ctx context.Context, c *github.Client, owner, repo, path string,
		ol config.ConfigLevel, out interface{},
	) error {
		if ol == config.OrgLevel {
			oc := testutil.RequireType[*OrgConfig](t, out)
			*oc = test.Org
		}
		return nil
	}

	listWorkflows = func(ctx context.Context, c *github.Client, owner, repo string) (
		[]*workflowMetadata, error,
	) {
		return loadTestWorkflows(t, test.Workflows)
	}

	listLanguages = func(ctx context.Context, c *github.Client, owner, repo string) (map[string]int, error) {
		return test.Langs, nil
	}

	listWorkflowRunsByFilename = func(ctx context.Context, c *github.Client, owner, repo,
		workflowFilename string,
	) ([]*github.WorkflowRun, error) {
		for _, wf := range test.Workflows {
			if wf.File == workflowFilename {
				return wf.Runs, nil
			}
		}
		return nil, fmt.Errorf("could not find testWorkflowMetadata for filename %s", workflowFilename)
	}

	hashCalls := 0
	getLatestCommitHash = func(ctx context.Context, c *github.Client, owner, repo string) (string, error) {
		hashCalls++
		if test.LatestCommitHashErr != nil {
			return "", test.LatestCommitHashErr
		}
		return test.LatestCommitHash, nil
	}

	listTags = func(ctx context.Context, c *github.Client, owner, repo string) ([]*github.RepositoryTag, error) {
		ownerRepo := fmt.Sprintf("%s/%s", owner, repo)
		var tags []*github.RepositoryTag
		var ok bool
		if tags, ok = test.Tags[ownerRepo]; !ok {
			t.Fatalf("tried to find tags for \"%s\", they were not specified in test", ownerRepo)
		}
		return tags, nil
	}
	return &hashCalls
}

func TestListWorkflowRunsByFilenameReal(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "success", status: http.StatusOK, body: `{"workflow_runs":[{"id":123}]}`},
		{name: "API failure", status: http.StatusInternalServerError, body: `{"message":"unavailable"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				if _, err := w.Write([]byte(tt.body)); err != nil {
					t.Errorf("Failed to write test response: %v", err)
				}
			}))
			defer server.Close()
			client := github.NewClient(server.Client())
			baseURL, err := url.Parse(server.URL + "/")
			if err != nil {
				t.Fatal(err)
			}
			client.BaseURL = baseURL
			runs, err := listWorkflowRunsByFilenameReal(t.Context(), client, "owner", "repo", "ci.yaml")
			if tt.status != http.StatusOK {
				var apiErr *github.ErrorResponse
				if !errors.As(err, &apiErr) || apiErr.Response.StatusCode != tt.status {
					t.Fatalf("error = %v, want wrapped GitHub API error with status %d", err, tt.status)
				}
				if !strings.Contains(err.Error(), "ci.yaml") || runs != nil {
					t.Errorf("runs = %v, error = %v; want nil runs and workflow error context", runs, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("successful response returned an error: %v", err)
			}
			if len(runs) != 1 || runs[0].GetID() != 123 {
				t.Errorf("workflow runs = %v, want run 123", runs)
			}
		})
	}
}

func TestActionSelectorVersionMatching(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		selector    string
		version     string
		wantMatch   bool
		wantVersion bool
	}{
		{name: "no version restriction", version: "main", wantMatch: true, wantVersion: true},
		{name: "matching branch", selector: "main", version: "main", wantMatch: true, wantVersion: true},
		{name: "different branch", selector: "main", version: "develop"},
		{name: "matching commit", selector: "commit-sha", version: "commit-sha", wantMatch: true, wantVersion: true},
		{name: "different commit", selector: "commit-sha", version: "other-sha"},
		{name: "satisfied constraint", selector: ">= 2", version: "v2.1.0", wantMatch: true, wantVersion: true},
		{name: "unsatisfied constraint", selector: ">= 2", version: "v1.0.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			selector := &ActionSelector{Name: "owner/action", Version: tt.selector}
			metadata := &actionMetadata{name: "owner/action", version: tt.version}
			match, name, version, err := selector.match(t.Context(), nil, metadata, newGlobCache(), newSemverCache())
			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}
			if match != tt.wantMatch || !name || version != tt.wantVersion {
				t.Errorf("match = %t, name = %t, version = %t; want %t, true, %t",
					match, name, version, tt.wantMatch, tt.wantVersion)
			}
		})
	}
}

func TestParseUses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		uses        string
		wantName    string
		wantVersion string
		wantOK      bool
	}{
		{name: "action", uses: "actions/checkout@v4", wantName: "actions/checkout", wantVersion: "v4", wantOK: true},
		{
			name: "action subdirectory", uses: "ossf/repo/action@main",
			wantName: "ossf/repo/action", wantVersion: "main", wantOK: true,
		},
		{name: "local action", uses: "./.github/actions/build"},
		{
			name: "image with tag", uses: "docker://ghcr.io/ossf/image:1.0.0",
			wantName: "docker://ghcr.io/ossf/image", wantVersion: "1.0.0", wantOK: true,
		},
		{
			name: "image with digest", uses: "docker://ghcr.io/ossf/image@sha256:abc",
			wantName: "docker://ghcr.io/ossf/image", wantVersion: "sha256:abc", wantOK: true,
		},
		{
			name: "image without tag", uses: "docker://alpine",
			wantName: "docker://alpine", wantVersion: "latest", wantOK: true,
		},
		{
			name: "registry port is not a tag", uses: "docker://localhost:5000/ossf/image",
			wantName: "docker://localhost:5000/ossf/image", wantVersion: "latest", wantOK: true,
		},
		{
			name: "registry port with tag", uses: "docker://localhost:5000/ossf/image:1.0.0",
			wantName: "docker://localhost:5000/ossf/image", wantVersion: "1.0.0", wantOK: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			name, version, ok := parseUses(tt.uses)
			if name != tt.wantName || version != tt.wantVersion || ok != tt.wantOK {
				t.Errorf("parseUses(%q) = (%q, %q, %t); want (%q, %q, %t)",
					tt.uses, name, version, ok, tt.wantName, tt.wantVersion, tt.wantOK)
			}
		})
	}
}
