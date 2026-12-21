// Copyright 2021 Allstar Authors

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package enforce is a central engine to Allstar that contains various
// enforcement logic.
package enforce

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/google/go-github/v84/github"
	"github.com/rs/zerolog/log"
	"golang.org/x/sync/errgroup"

	"github.com/ossf/allstar/pkg/config"
	"github.com/ossf/allstar/pkg/config/operator"
	"github.com/ossf/allstar/pkg/ghclients"
	"github.com/ossf/allstar/pkg/issue"
	"github.com/ossf/allstar/pkg/policies"
	"github.com/ossf/allstar/pkg/policydef"
	"github.com/ossf/allstar/pkg/scorecard"
)

type (
	EnforceRepoResults = map[string]bool
	EnforceAllResults  = map[string]map[string]int
)

var (
	doNothingOnOptOut       = operator.DoNothingOnOptOut
	policiesGetPolicies     = policies.GetPolicies
	issueEnsure             = issue.Ensure
	issueClose              = issue.Close
	configIsBotEnabled      = config.IsBotEnabled
	getAppInstallations     = getAppInstallationsReal
	getAppInstallationRepos = getAppInstallationReposReal
	runPolicies             = runPoliciesReal
	deleteInstallation      = deleteInstallationReal
	listInstallations       = listInstallationsReal
)

// EnforceAll iterates through all available installations and repos Allstar
// has access to and runs policies on those repos. It is meant to be a
// reconciliation job to check repos which a webhook event may have been lost.
//
// TBD: determine if this should remain exported, or if it will only be called
// from EnforceJob.
func EnforceAll(ctx context.Context, ghc ghclients.GhClientsInterface,
	specificPolicyArg, specificRepoArg string,
) (EnforceAllResults, error) {
	// Validate the requested policy once up front so an unknown name fails
	// before any installation or repo API calls are made.
	if _, err := selectPolicies(specificPolicyArg); err != nil {
		return nil, err
	}
	var repoCount int
	enforceAllResults := make(EnforceAllResults)
	ac, err := ghc.Get(0)
	if err != nil {
		return nil, fmt.Errorf("getting app client: %w", err)
	}
	insts, err := getAppInstallations(ctx, ac)
	if err != nil {
		return nil, err
	}

	log.Info().
		Str("area", "bot").
		Int("count", len(insts)).
		Msg("Enforcing policies on installations.")

	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(operator.NumWorkers)
	var mu sync.Mutex

	for _, i := range insts {
		if ctx.Err() != nil {
			break
		}
		if i.SuspendedAt != nil {
			log.Info().
				Str("area", "bot").
				Int64("instId", i.GetID()).
				Str("instTarget", i.GetAccount().GetLogin()).
				Msg("Installation is suspended, skipping.")
			continue
		}
		ic, err := ghc.Get(i.GetID())
		if err != nil {
			log.Error().
				Err(err).
				Int64("instId", i.GetID()).
				Str("instTarget", i.GetAccount().GetLogin()).
				Msg("Unexpected error getting installation client.")
			return nil, fmt.Errorf("getting client for installation %d: %w", i.GetID(), err)
		}
		iid := i.GetID()

		g.Go(func() error {
			repos, _, err := getAppInstallationRepos(ctx, ic)

			repos = filterInstallationRepos(repos, specificRepoArg)

			// Skip this installation on any listing error, including errors without
			// an HTTP response, so other installations can still be enforced.
			if err != nil {
				log.Error().
					Err(err).
					Msg("Unexpected error listing installation repos.")
				return nil
			}

			log.Info().
				Str("area", "bot").
				Int64("id", iid).
				Int("count", len(repos)).
				Msg("Enforcing policies on repos of installation.")

			instResults, err := runPoliciesOnInstRepos(ctx, repos, ic, specificPolicyArg)

			mu.Lock()
			repoCount += len(repos)
			for policyName, results := range instResults {
				if enforceAllResults[policyName] == nil {
					enforceAllResults[policyName] = make(map[string]int)
				}
				enforceAllResults[policyName]["totalFailed"] += results["totalFailed"]
			}
			ghc.Free(iid)
			mu.Unlock()

			if err != nil {
				log.Error().
					Err(err).
					Msg("Unexpected error running policies.")
				return nil
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return enforceAllResults, fmt.Errorf("waiting for installation enforcement: %w", err)
	}
	log.Info().
		Str("area", "bot").
		Int("count", repoCount).
		Interface("results", enforceAllResults).
		Msg("EnforceAll complete.")
	return enforceAllResults, nil
}

func runPoliciesOnInstRepos(ctx context.Context, repos []*github.Repository,
	ghclient *github.Client, specificPolicyArg string) (
	EnforceAllResults, error,
) {
	instResults := make(EnforceAllResults)
	var repoLoopErrs []error
	var owner string
	for _, r := range repos {
		enabled := configIsBotEnabled(ctx, ghclient, *r.Owner.Login, *r.Name)
		enforceResults, err := runPolicies(ctx, ghclient, *r.Owner.Login, *r.Name, enabled, specificPolicyArg)
		if err != nil {
			log.Error().
				Err(err).
				Str("org", *r.Owner.Login).
				Str("repo", *r.Name).
				Msg("Error running policies for repo; recording and continuing.")
			repoLoopErrs = append(repoLoopErrs, err)
			continue
		}
		if owner == "" {
			owner = *r.Owner.Login
		}
		for policyName, passed := range enforceResults {
			if !passed {
				if instResults[policyName] == nil {
					instResults[policyName] = make(map[string]int)
				}
				instResults[policyName]["totalFailed"] += 1
			}
		}
	}
	config.ClearInstLoc(owner)
	if len(repoLoopErrs) == 1 {
		return instResults, repoLoopErrs[0]
	}
	if len(repoLoopErrs) > 1 {
		return instResults, fmt.Errorf("encountered errors running policies on %d repos: %w",
			len(repoLoopErrs), errors.Join(repoLoopErrs...))
	}
	return instResults, nil
}

func listInstallationsReal(ctx context.Context, ac *github.Client) ([]*github.Installation, error) {
	var insts []*github.Installation
	opts := &github.ListOptions{
		PerPage: 100,
	}
	var err error
	for {
		is, resp, err := ac.Apps.ListInstallations(ctx, opts)
		if err != nil {
			return nil, fmt.Errorf("listing app installations: %w", err)
		}

		insts = append(insts, is...)

		if resp.NextPage == 0 {
			break
		}

		opts.Page = resp.NextPage
	}

	return insts, err
}

func getAppInstallationsReal(ctx context.Context, ac *github.Client) ([]*github.Installation, error) {
	is, err := listInstallations(ctx, ac)
	if err != nil {
		return nil, err
	}

	if len(operator.AllowedOrganizations) == 0 ||
		(len(operator.AllowedOrganizations) == 1 && operator.AllowedOrganizations[0] == "") {
		return is, nil
	}

	var insts []*github.Installation
	for _, i := range is {
		var m bool
		for _, ao := range operator.AllowedOrganizations {
			// Account.Login holds the name of the GitHub Organization
			// that Allstar is installed on
			if i.Account != nil && ao == i.Account.GetLogin() {
				m = true
			}
		}
		if !m {
			resp, err := deleteInstallation(ctx, ac, i.GetID())
			if err != nil || resp.StatusCode != http.StatusOK {
				log.Error().
					Err(err).
					Str("area", "bot").
					Str("account", i.Account.GetLogin()).
					Int64("id", i.GetID()).
					Msg("couldn't disable allstar on disallowed repo")
			}

			continue
		}
		insts = append(insts, i)
	}

	return insts, nil
}

func deleteInstallationReal(ctx context.Context, ic *github.Client, instID int64) (*github.Response, error) {
	resp, err := ic.Apps.DeleteInstallation(ctx, instID)
	if err != nil {
		return resp, fmt.Errorf("deleting installation %d: %w", instID, err)
	}
	return resp, nil
}

func getAppInstallationReposReal(ctx context.Context, ic *github.Client) ([]*github.Repository,
	*github.Response, error,
) {
	var repos []*github.Repository
	opt := &github.ListOptions{
		PerPage: 100,
	}
	var err error
	var resp *github.Response
	for {
		var rs *github.ListRepositories
		rs, resp, err = ic.Apps.ListRepos(ctx, opt)
		if err != nil {
			break
		}
		repos = append(repos, rs.Repositories...)
		if resp.NextPage == 0 {
			break
		}
		opt.Page = resp.NextPage
	}
	if err != nil {
		return repos, resp, fmt.Errorf("listing installation repositories: %w", err)
	}
	return repos, resp, nil
}

// EnforceJob is a reconciliation job that enforces policies on all repos every
// d duration. It runs forever until the context is done.
func EnforceJob(ctx context.Context, ghc *ghclients.GHClients, d time.Duration,
	specificPolicyArg, specificRepoArg string,
) error {
	for {
		_, err := EnforceAll(ctx, ghc, specificPolicyArg, specificRepoArg)
		if err != nil {
			log.Error().
				Err(err).
				Msg("Unexpected error enforcing policies.")
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("enforcement job canceled: %w", ctx.Err())
		case <-time.After(d):
		}
	}
}

var errUnknownPolicy = errors.New("unknown policy")

func selectPolicies(specificPolicyArg string) ([]policydef.Policy, error) {
	ps := policiesGetPolicies()
	if specificPolicyArg == "" {
		return ps, nil
	}
	var found policydef.Policy
	for _, p := range ps {
		if p.Name() == specificPolicyArg {
			found = p
		}
	}
	if found == nil {
		return nil, fmt.Errorf("%w %q", errUnknownPolicy, specificPolicyArg)
	}
	return []policydef.Policy{found}, nil
}

// runPoliciesReal enforces policies on the provided repo. It is meant to be called
// from either jobs, webhooks, or delayed checks. TODO: implement concurrency
// check to only run a single instance per repo at a time.
func runPoliciesReal(ctx context.Context, c *github.Client, owner, repo string, enabled bool,
	specificPolicyArg string,
) (EnforceRepoResults, error) {
	enforceResults := make(EnforceRepoResults)
	ps, err := selectPolicies(specificPolicyArg)
	if err != nil {
		return nil, err
	}

	defer scorecard.Close(fmt.Sprintf("%s/%s", owner, repo))
	for _, p := range ps {
		repo_enabled, err := p.IsEnabled(ctx, c, owner, repo)
		if err != nil {
			return nil, fmt.Errorf("checking enablement of policy %s for %s/%s: %w", p.Name(), owner, repo, err)
		}
		if (!repo_enabled || !enabled) && doNothingOnOptOut {
			log.Info().
				Str("org", owner).
				Str("repo", repo).
				Str("area", p.Name()).
				Msg("Policy run skipped as repo is not enabled and doNothingOnOptOut is configured.")
			continue
		}

		r, err := p.Check(ctx, c, owner, repo)
		if err != nil {
			return nil, fmt.Errorf("checking policy %s for %s/%s: %w", p.Name(), owner, repo, err)
		}
		log.Info().
			Str("org", owner).
			Str("repo", repo).
			Str("area", p.Name()).
			Bool("result", r.Pass).
			Bool("enabled", r.Enabled).
			Str("notify", r.NotifyText).
			Interface("details", r.Details).
			Msg("Policy run result.")
		if !r.Enabled {
			continue
		}
		a := p.GetAction(ctx, c, owner, repo)
		enforceResults[p.Name()] = r.Pass
		if !r.Pass {
			if err := handlePolicyFailure(ctx, c, owner, repo, p, a, r.NotifyText); err != nil {
				return nil, err
			}
		}

		if r.Pass && (a == "issue" || a == "fix") {
			err := issueClose(ctx, c, owner, repo, p.Name())
			if err != nil {
				return nil, err
			}
		}
	}

	return enforceResults, nil
}

func filterInstallationRepos(repos []*github.Repository, fullName string) []*github.Repository {
	if fullName == "" {
		return repos
	}
	for _, r := range repos {
		if r.GetFullName() == fullName {
			return []*github.Repository{r}
		}
	}
	return make([]*github.Repository, 0)
}

func handlePolicyFailure(ctx context.Context, c *github.Client, owner, repo string,
	p policydef.Policy, a, notifyText string,
) error {
	switch a {
	case "log":
	case "issue":
		err := issueEnsure(ctx, c, owner, repo, p.Name(), notifyText)
		if err != nil {
			return err
		}
	case "email":
		log.Warn().
			Str("org", owner).
			Str("repo", repo).
			Str("area", p.Name()).
			Msg("Email action configured, but not implemented yet.")
	case "fix":
		err := p.Fix(ctx, c, owner, repo)
		if err != nil {
			return fmt.Errorf("fixing policy %s for %s/%s: %w", p.Name(), owner, repo, err)
		}
	default:
		log.Warn().
			Str("org", owner).
			Str("repo", repo).
			Str("area", p.Name()).
			Str("action", a).
			Msg("Unknown action configured.")
	}
	return nil
}
