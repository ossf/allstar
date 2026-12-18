// Copyright 2026 Allstar Authors

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package branch

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-github/v84/github"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/ossf/allstar/pkg/config"
)

func TestConfigSources(t *testing.T) {
	t.Parallel()
	tests := []struct {
		Name    string
		Org     OrgConfig
		OrgRepo RepoConfig
		Repo    RepoConfig
		Exp     []configSource
	}{
		{
			Name: "OrgOnly",
			Org:  OrgConfig{ApprovalCount: 2},
			Exp:  nil,
		},
		{
			Name:    "OrgRepoOverride",
			OrgRepo: RepoConfig{ApprovalCount: github.Ptr(3), BlockForce: github.Ptr(false)},
			Exp: []configSource{
				{Level: "orgRepoLevel", Settings: []string{"approvalCount", "blockForce"}},
			},
		},
		{
			Name: "RepoOverride",
			Repo: RepoConfig{
				EnforceOnAdmins:     github.Ptr(false),
				RequireStatusChecks: []StatusCheck{},
			},
			Exp: []configSource{
				{Level: "repoLevel", Settings: []string{"enforceOnAdmins", "requireStatusChecks"}},
			},
		},
		{
			Name:    "BothLevels",
			OrgRepo: RepoConfig{Action: github.Ptr("issue")},
			Repo:    RepoConfig{ApprovalCount: github.Ptr(0), EnforceBranches: []string{"release"}},
			Exp: []configSource{
				{Level: "orgRepoLevel", Settings: []string{"action"}},
				{Level: "repoLevel", Settings: []string{"enforceBranches", "approvalCount"}},
			},
		},
		{
			Name: "RepoOverrideDisabled",
			Org: OrgConfig{
				OptConfig: config.OrgOptConfig{DisableRepoOverride: true},
			},
			Repo: RepoConfig{
				EnforceBranches:      []string{"release"},
				RequireSignedCommits: github.Ptr(false),
			},
			Exp: []configSource{
				{
					Level:    "repoLevel",
					Settings: []string{"enforceBranches", "requireSignedCommits"},
					Ignored:  []string{"requireSignedCommits"},
				},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.Name, func(t *testing.T) {
			t.Parallel()
			got := configSources(&test.Org, &test.OrgRepo, &test.Repo)
			if diff := cmp.Diff(test.Exp, got); diff != "" {
				t.Errorf("Unexpected results. (-want +got):\n%s", diff)
			}
		})
	}
}

//nolint:paralleltest // Replaces the global logger.
func TestLogConfig(t *testing.T) {
	var buf bytes.Buffer
	saved := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = saved })

	oc := &OrgConfig{
		Action:          "log",
		EnforceDefault:  true,
		RequireApproval: true,
		ApprovalCount:   1,
		BlockForce:      true,
		EnforceOnAdmins: true,
	}
	orc := &RepoConfig{}
	rc := &RepoConfig{ApprovalCount: github.Ptr(2), EnforceOnAdmins: github.Ptr(false)}
	mc := mergeConfig(oc, orc, rc, "thisrepo")
	logConfig("thisorg", "thisrepo", oc, orc, rc, mc)

	var entry struct {
		Org           string         `json:"org"`
		Repo          string         `json:"repo"`
		Area          string         `json:"area"`
		ConfigSources []configSource `json:"configSources"`
		FinalConfig   map[string]any `json:"finalConfig"`
		Message       string         `json:"message"`
	}
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("Unexpected log output %q: %v", buf.String(), err)
	}
	if entry.Org != "thisorg" || entry.Repo != "thisrepo" || entry.Area != polName {
		t.Errorf("Unexpected org, repo or area: %q, %q, %q", entry.Org, entry.Repo, entry.Area)
	}
	if entry.Message != "Branch protection configuration" {
		t.Errorf("Unexpected message: %q", entry.Message)
	}
	expSources := []configSource{
		{Level: "repoLevel", Settings: []string{"approvalCount", "enforceOnAdmins"}},
	}
	if diff := cmp.Diff(expSources, entry.ConfigSources); diff != "" {
		t.Errorf("Unexpected configSources. (-want +got):\n%s", diff)
	}
	if got := entry.FinalConfig["approvalCount"]; got != float64(2) {
		t.Errorf("Unexpected finalConfig.approvalCount: %v", got)
	}
	if got := entry.FinalConfig["enforceOnAdmins"]; got != false {
		t.Errorf("Unexpected finalConfig.enforceOnAdmins: %v", got)
	}
	if got := entry.FinalConfig["blockForce"]; got != true {
		t.Errorf("Unexpected finalConfig.blockForce: %v", got)
	}
}
