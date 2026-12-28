// Copyright 2026 Allstar Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package action

import (
	"context"
	"testing"

	"actionlint.kjanat.dev"
	"github.com/google/go-github/v84/github"
)

func TestEvaluateRequireRuleContinuesPastCloseMismatch(t *testing.T) {
	c := github.NewClient(nil)
	rule := &internalRule{
		Rule: &Rule{
			Method: ruleMethodRequire,
			Actions: []*ActionSelector{
				{
					Name:    "github/codeql-action/analyze",
					Version: ">=3.0.0",
				},
			},
		},
	}
	requiredEvents := []actionlint.Event{
		&actionlint.WebhookEvent{Hook: &actionlint.String{Value: "push"}},
		&actionlint.WebhookEvent{Hook: &actionlint.String{Value: "pull_request"}},
	}
	actions := []*actionMetadata{
		{
			name:             "github/codeql-action/analyze",
			version:          "v2.0.0",
			workflowName:     "legacy.yml",
			workflowFilename: "legacy.yml",
			workflowOn:       requiredEvents,
		},
		{
			name:             "github/codeql-action/analyze",
			version:          "v3.2.0",
			workflowName:     "codeql.yml",
			workflowFilename: "codeql.yml",
			workflowOn:       requiredEvents,
		},
	}

	res, err := evaluateRequireRule(
		context.Background(), c, "owner", "repo", rule, actions, "deadbeef",
		newGlobCache(), newSemverCache(),
	)
	if err != nil {
		t.Fatalf("evaluateRequireRule returned unexpected error: %v", err)
	}
	if res.numberSatisfied != 1 || res.numberRequired != 1 {
		t.Fatalf("expected 1/1 satisfied when later action matches, got %d/%d (fixes=%v)",
			res.numberSatisfied, res.numberRequired, res.fixes)
	}
	if len(res.fixes) != 0 {
		t.Fatalf("expected no suggested fixes when satisfied, got %v", res.fixes)
	}

	// Preserve the first close-match fix suggestion when no later action matches.
	onlyOld := actions[:1]
	resOld, err := evaluateRequireRule(
		context.Background(), c, "owner", "repo", rule, onlyOld, "deadbeef",
		newGlobCache(), newSemverCache(),
	)
	if err != nil {
		t.Fatalf("evaluateRequireRule (onlyOld) returned unexpected error: %v", err)
	}
	if resOld.numberSatisfied != 0 || len(resOld.fixes) != 1 {
		t.Fatalf("expected 0/1 satisfied with 1 fix suggestion, got %d/%d fixes=%v",
			resOld.numberSatisfied, resOld.numberRequired, resOld.fixes)
	}
	if resOld.fixes[0].fixMethod != requireRuleEvaluationFixMethodUpdate {
		t.Fatalf("expected update fix method, got %v", resOld.fixes[0].fixMethod)
	}
}
