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

// Package operator contains config to be set by the GitHub App operator
package operator

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog"
)

// AppID should be set to the application ID of the created GitHub App. See:
// https://docs.github.com/en/developers/apps/building-github-apps/authenticating-with-github-apps
// There is no meaningful default: every operator runs their own app, so an
// unset App ID is a configuration error caught by Validate.
const setAppID = 0

var AppID = initialConfig.AppID

// Raw value of the private key for the App. See:
// https://docs.github.com/en/developers/apps/building-github-apps/authenticating-with-github-apps
var PrivateKey = initialConfig.PrivateKey

// KeySecret should be set to the name of a secret containing a private key for
// the App. See:
// https://docs.github.com/en/developers/apps/building-github-apps/authenticating-with-github-apps
// The secret is retrieved with gocloud.dev/runtimevar, unless it is set to the
// literal "direct", in which case the key is read from the
// ALLSTAR_PRIVATE_KEY environment variable (falling back to PRIVATE_KEY). 
// "direct" is the default because it is the only backend
// that works without the operator first provisioning external infrastructure.
const setKeySecret = "direct"

var KeySecret = initialConfig.KeySecret

// GitHubEnterpriseUrl allows to configure the usage a GitHub enterprise instance.
var GitHubEnterpriseUrl = initialConfig.GitHubEnterpriseUrl

// OrgConfigRepo is the name of the expected org-level repo to contain config.
const OrgConfigRepo = ".allstar"

// OrgConfigDir is the name of the expected directory in the org-level .github
// repo.
const OrgConfigDir = "allstar"

// RepoConfigDir is the name of the expected directory in each repo to contain
// repo-level config.
const RepoConfigDir = ".allstar"

// AppConfigFile is the name of the expected file in org or repo level config.
const AppConfigFile = "allstar.yaml"

// DoNothingOnOptOut is a configuration flag indicating if allstar should do
// nothing and skip the corresponding checks when a repository is opted out.
// Can be configured with environment variable ALLSTAR_DO_NOTHING_ON_OPT_OUT
// (falling back to DO_NOTHING_ON_OPT_OUT), where
// the value should be a string equivalent of a bool, as accepted by
// strconv.ParseBool.
const setDoNothingOnOptOut = false

var DoNothingOnOptOut = initialConfig.DoNothingOnOptOut

// LogLevel is a configuration flag indicating the minimum logging level that
// allstar should use when emitting logs. Can be configured with the environment
// variable ALLSTAR_LOG_LEVEL, which must be one of the following strings:
// panic ; fatal ; error ; warn ; info ; debug ; trace
// If an unparsable string is provided, then allstar will automatically default
// to info level.
const setLogLevel = zerolog.InfoLevel

var LogLevel = initialConfig.LogLevel

// GitHubIssueLabel is the label used to tag, search, and identify GitHub
// Issues created by the bot.
const GitHubIssueLabel = "allstar"

// GitHubIssueFooter is added to the end of GitHub issues.
const GitHubIssueFooter = `This issue will auto resolve when the policy is in compliance.

Issue created by Allstar. See https://github.com/ossf/allstar/ for more information. For ` +
	`questions specific to the repository, please contact the owner or maintainer.`

// AllowedOrganizations is the set of GitHub repositories on which this Allstar instance
// is allowed to be installed. This allows a public GitHub app to be shared between GitHub
// organizations and repos while restricting installation of the app.
var AllowedOrganizations = initialConfig.AllowedOrganizations

// NoticePingDuration is the duration (in hours) to wait between pinging notice actions,
// such as updating a GitHub issue.
const setNoticePingDurationHrs = (24 * time.Hour)

var NoticePingDuration = initialConfig.NoticePingDuration

// NumWorkers is the number of concurrent organizations/installations the
// Allstar binary will scan concurrently.
const setNumWorkers = 5

var NumWorkers = initialConfig.NumWorkers

// Load operator settings before dependent packages copy their values.
var initialConfig = readConfig(os.Getenv)

type operatorConfig struct {
	AppID                int64
	PrivateKey           string
	KeySecret            string
	GitHubEnterpriseUrl  string
	DoNothingOnOptOut    bool
	LogLevel             zerolog.Level
	AllowedOrganizations []string
	NoticePingDuration   time.Duration
	NumWorkers           int
}

// getenvWithFallback returns the value of preferred when non-empty,
// otherwise falling back to legacy for backward compatibility.
func getenvWithFallback(getenv func(string) string, preferred, legacy string) string {
	if value := getenv(preferred); value != "" {
		return value
	}
	return getenv(legacy)
}

func readConfig(getenv func(string) string) operatorConfig {
	var cfg operatorConfig
	appIDs := getenvWithFallback(getenv, "ALLSTAR_APP_ID", "APP_ID")
	appID, err := strconv.ParseInt(appIDs, 10, 64)
	if err == nil {
		cfg.AppID = appID
	} else {
		cfg.AppID = setAppID
	}

	cfg.PrivateKey = getenvWithFallback(getenv, "ALLSTAR_PRIVATE_KEY", "PRIVATE_KEY")

	keySecret := getenvWithFallback(getenv, "ALLSTAR_KEY_SECRET", "KEY_SECRET")
	if keySecret != "" {
		cfg.KeySecret = keySecret
	} else {
		cfg.KeySecret = setKeySecret
	}

	cfg.GitHubEnterpriseUrl = getenv("ALLSTAR_GHE_URL")

	doNothingOnOptOutStr := getenvWithFallback(
		getenv, "ALLSTAR_DO_NOTHING_ON_OPT_OUT", "DO_NOTHING_ON_OPT_OUT",
	)
	doNothingOnOptOut, err := strconv.ParseBool(doNothingOnOptOutStr)
	if err == nil {
		cfg.DoNothingOnOptOut = doNothingOnOptOut
	} else {
		cfg.DoNothingOnOptOut = setDoNothingOnOptOut
	}

	logLevelStr := getenv("ALLSTAR_LOG_LEVEL")
	logLevel, err := zerolog.ParseLevel(logLevelStr)
	if err != nil || logLevel == zerolog.NoLevel {
		cfg.LogLevel = setLogLevel
	} else {
		cfg.LogLevel = logLevel
	}
	zerolog.SetGlobalLevel(cfg.LogLevel)

	noticePingDurationRaw := getenvWithFallback(
		getenv, "ALLSTAR_NOTICE_PING_DURATION_HOURS", "NOTICE_PING_DURATION_HOURS",
	)
	noticePingDuration, err := strconv.ParseInt(noticePingDurationRaw, 10, 64)
	if err == nil {
		cfg.NoticePingDuration = (time.Duration(noticePingDuration) * time.Hour)
	} else {
		cfg.NoticePingDuration = setNoticePingDurationHrs
	}

	allowedOrgs := getenvWithFallback(
		getenv, "ALLSTAR_GITHUB_ALLOWED_ORGS", "GITHUB_ALLOWED_ORGS",
	)
	cfg.AllowedOrganizations = strings.Split(allowedOrgs, ",")

	nws := getenv("ALLSTAR_NUM_WORKERS")
	nw, err := strconv.Atoi(nws)
	if err == nil {
		cfg.NumWorkers = nw
	} else {
		cfg.NumWorkers = setNumWorkers
	}
	return cfg
}

// docsURL points at the instructions for creating and configuring a GitHub App
// to run Allstar as. Error messages reference it because a misconfigured
// operator is almost always someone part-way through that document.
const docsURL = "https://github.com/ossf/allstar/blob/main/operator.md"

var (
	errNoGitHubApp  = errors.New("no GitHub App configured")
	errNoPrivateKey = errors.New("no private key available")
)

// Validate reports whether the operator configuration is usable, returning an
// error naming the environment variable to set if it is not. Allstar has no
// usable defaults for the GitHub App identity: every operator runs their own
// app, so failing at startup is preferable to authenticating as nothing and
// reporting confusing GitHub API errors on every repository.
func Validate() error {
	if AppID == 0 {
		return fmt.Errorf(
			"%w: set ALLSTAR_APP_ID to the application ID of "+
				"the GitHub App Allstar should authenticate as; see %s",
			errNoGitHubApp, docsURL)
	}
	if KeySecret == "direct" && PrivateKey == "" {
		return fmt.Errorf(
			"%w: ALLSTAR_KEY_SECRET is %q, so the App private "+
				"key must be supplied in ALLSTAR_PRIVATE_KEY; alternatively set "+
				"ALLSTAR_KEY_SECRET to a gocloud.dev runtimevar URL for your secret "+
				"store; see %s",
			errNoPrivateKey, KeySecret, docsURL)
	}
	return nil
}
