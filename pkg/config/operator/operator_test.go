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

// Package operator contains config to be set by the GitHub App operator
package operator

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/rs/zerolog"
)

// TestDefaults pins the built-in defaults. Allstar previously shipped with the
// OpenSSF-operated instance's App ID and Secret Manager path baked in; those
// are gone, so an operator who configures nothing must get an unusable config
// that Validate rejects, not someone else's app.
func TestDefaults(t *testing.T) {
	t.Parallel()

	if setAppID != 0 {
		t.Errorf("setAppID default = %d, want 0 (no app configured)", setAppID)
	}
	if setKeySecret != "direct" {
		t.Errorf("setKeySecret default = %q, want %q", setKeySecret, "direct")
	}
}

//nolint:paralleltest // Mutates operator configuration globals.
func TestValidate(t *testing.T) {
	tests := []struct {
		Name       string
		AppID      int64
		KeySecret  string
		PrivateKey string
		WantErr    bool
		// WantErrContains is the env var name the message must name, so the
		// operator knows what to set.
		WantErrContains []string
	}{
		{
			Name:            "NothingConfigured",
			AppID:           0,
			KeySecret:       "direct",
			WantErr:         true,
			WantErrContains: []string{"ALLSTAR_APP_ID"},
		},
		{
			Name:            "MissingAppID",
			AppID:           0,
			KeySecret:       "awssecretsmanager://allstar-private-key",
			WantErr:         true,
			WantErrContains: []string{"ALLSTAR_APP_ID"},
		},
		{
			Name:            "DirectWithoutPrivateKey",
			AppID:           123,
			KeySecret:       "direct",
			WantErr:         true,
			WantErrContains: []string{"ALLSTAR_KEY_SECRET", "ALLSTAR_PRIVATE_KEY"},
		},
		{
			Name:       "DirectWithPrivateKey",
			AppID:      123,
			KeySecret:  "direct",
			PrivateKey: "fake-private-key",
			WantErr:    false,
		},
		{
			Name:      "RuntimevarSecret",
			AppID:     123,
			KeySecret: "awssecretsmanager://allstar-private-key",
			WantErr:   false,
		},
		{
			Name:      "GCPRuntimevarSecretStillSupported",
			AppID:     123,
			KeySecret: "gcpsecretmanager://projects/my-project/secrets/allstar-private-key?decoder=bytes",
			WantErr:   false,
		},
	}
	for _, test := range tests {
		t.Run(test.Name, func(t *testing.T) {
			AppID = test.AppID
			KeySecret = test.KeySecret
			PrivateKey = test.PrivateKey

			err := Validate()
			if test.WantErr {
				if err == nil {
					t.Fatal("Validate() = nil, want error")
				}
				for _, want := range test.WantErrContains {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("Validate() error = %q, want it to name %q",
							err.Error(), want)
					}
				}
				return
			}
			if err != nil {
				t.Errorf("Validate() = %v, want nil", err)
			}
		})
	}
}

func TestInitialConfigEnvironment(t *testing.T) {
	t.Parallel()

	if os.Getenv("ALLSTAR_TEST_OPERATOR_STARTUP") == "1" {
		want := operatorConfig{
			AppID:                123,
			PrivateKey:           "test-private-key",
			KeySecret:            "direct",
			GitHubEnterpriseUrl:  "https://github.example.test",
			DoNothingOnOptOut:    true,
			LogLevel:             zerolog.DebugLevel,
			AllowedOrganizations: []string{"org-a", "org-b"},
			NoticePingDuration:   12 * time.Hour,
			NumWorkers:           3,
		}
		got := operatorConfig{
			AppID:                AppID,
			PrivateKey:           PrivateKey,
			KeySecret:            KeySecret,
			GitHubEnterpriseUrl:  GitHubEnterpriseUrl,
			DoNothingOnOptOut:    DoNothingOnOptOut,
			LogLevel:             LogLevel,
			AllowedOrganizations: AllowedOrganizations,
			NoticePingDuration:   NoticePingDuration,
			NumWorkers:           NumWorkers,
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("Unexpected startup configuration. (-want +got):\n%s", diff)
		}
		if got := zerolog.GlobalLevel(); got != zerolog.DebugLevel {
			t.Errorf("Global log level = %v, want debug", got)
		}
		return
	}

	// A new process is required to exercise package initialization from the environment.
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestInitialConfigEnvironment$")
	cmd.Env = append(os.Environ(),
		"ALLSTAR_TEST_OPERATOR_STARTUP=1",
		"ALLSTAR_APP_ID=123",
		"ALLSTAR_PRIVATE_KEY=test-private-key",
		"ALLSTAR_KEY_SECRET=direct",
		"ALLSTAR_GHE_URL=https://github.example.test",
		"ALLSTAR_DO_NOTHING_ON_OPT_OUT=true",
		"ALLSTAR_LOG_LEVEL=debug",
		"ALLSTAR_GITHUB_ALLOWED_ORGS=org-a,org-b",
		"ALLSTAR_NOTICE_PING_DURATION_HOURS=12",
		"ALLSTAR_NUM_WORKERS=3",
	)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Startup configuration test failed: %v\n%s", err, output)
	}
}

//nolint:paralleltest // Changes zerolog's global log level.
func TestReadConfig(t *testing.T) {
	tests := []struct {
		Name                  string
		AppID                 string
		KeySecret             string
		GitHubEnterpriseUrl   string
		NoticePingDurationHrs string
		PrivateKey            string
		DoNothingOnOptOut     string
		OperatorAllowlist     string
		ExpAppID              int64
		ExpKeySecret          string
		ExpDoNothingOnOptOut  bool
		ExpPrivateKey         string
		ExpNoticePingDuration time.Duration
		ExpOperatorAllowlist  []string
	}{
		{
			Name:                  "NoVars",
			AppID:                 "",
			KeySecret:             "",
			GitHubEnterpriseUrl:   "",
			DoNothingOnOptOut:     "",
			ExpAppID:              setAppID,
			ExpKeySecret:          setKeySecret,
			ExpDoNothingOnOptOut:  setDoNothingOnOptOut,
			ExpNoticePingDuration: (24 * time.Hour),
			ExpOperatorAllowlist:  []string{""},
		},
		{
			Name:                  "SetVars",
			AppID:                 "123",
			KeySecret:             "asdf",
			GitHubEnterpriseUrl:   "https://ghe.example.com",
			DoNothingOnOptOut:     "true",
			ExpAppID:              123,
			ExpKeySecret:          "asdf",
			ExpDoNothingOnOptOut:  true,
			ExpNoticePingDuration: (24 * time.Hour),
			ExpOperatorAllowlist:  []string{""},
		},
		{
			Name:                  "BadInt",
			AppID:                 "notint",
			KeySecret:             "",
			DoNothingOnOptOut:     "",
			ExpAppID:              setAppID,
			ExpKeySecret:          setKeySecret,
			ExpDoNothingOnOptOut:  setDoNothingOnOptOut,
			ExpNoticePingDuration: (24 * time.Hour),
			ExpOperatorAllowlist:  []string{""},
		},
		{
			Name:                  "BadBool",
			AppID:                 "",
			KeySecret:             "",
			DoNothingOnOptOut:     "not-bool",
			ExpAppID:              setAppID,
			ExpKeySecret:          setKeySecret,
			ExpDoNothingOnOptOut:  setDoNothingOnOptOut,
			ExpNoticePingDuration: (24 * time.Hour),
			ExpOperatorAllowlist:  []string{""},
		},
		{
			Name:                  "HasPrivateKey",
			AppID:                 "",
			KeySecret:             "",
			PrivateKey:            "fake-private-key",
			DoNothingOnOptOut:     "",
			ExpAppID:              setAppID,
			ExpKeySecret:          setKeySecret,
			ExpDoNothingOnOptOut:  setDoNothingOnOptOut,
			ExpPrivateKey:         "fake-private-key",
			ExpNoticePingDuration: (24 * time.Hour),
			ExpOperatorAllowlist:  []string{""},
		},
		{
			Name:                  "SetNoticePingDuration",
			AppID:                 "",
			KeySecret:             "",
			DoNothingOnOptOut:     "",
			NoticePingDurationHrs: "48",
			ExpAppID:              setAppID,
			ExpKeySecret:          setKeySecret,
			ExpDoNothingOnOptOut:  setDoNothingOnOptOut,
			ExpNoticePingDuration: (48 * time.Hour),
			ExpOperatorAllowlist:  []string{""},
		},
		{
			Name:                  "HasPrivateKey",
			AppID:                 "",
			KeySecret:             "",
			PrivateKey:            "fake-private-key",
			DoNothingOnOptOut:     "",
			ExpAppID:              setAppID,
			ExpKeySecret:          setKeySecret,
			ExpDoNothingOnOptOut:  setDoNothingOnOptOut,
			ExpPrivateKey:         "fake-private-key",
			ExpNoticePingDuration: (24 * time.Hour),
			ExpOperatorAllowlist:  []string{""},
		},
		{
			Name:                  "EmptyAllowlist",
			AppID:                 "",
			KeySecret:             "",
			DoNothingOnOptOut:     "",
			NoticePingDurationHrs: "",
			ExpAppID:              setAppID,
			ExpKeySecret:          setKeySecret,
			ExpDoNothingOnOptOut:  setDoNothingOnOptOut,
			ExpNoticePingDuration: (24 * time.Hour),
			OperatorAllowlist:     "",
			ExpOperatorAllowlist:  []string{""},
		},
		{
			Name:                  "AllowlistTrailingComma",
			AppID:                 "",
			KeySecret:             "",
			DoNothingOnOptOut:     "",
			NoticePingDurationHrs: "",
			ExpAppID:              setAppID,
			ExpKeySecret:          setKeySecret,
			ExpDoNothingOnOptOut:  setDoNothingOnOptOut,
			ExpNoticePingDuration: (24 * time.Hour),
			OperatorAllowlist:     "org-1,",
			ExpOperatorAllowlist:  []string{"org-1", ""},
		},
		{
			Name:                  "Allowlist",
			AppID:                 "",
			KeySecret:             "",
			DoNothingOnOptOut:     "",
			NoticePingDurationHrs: "",
			ExpAppID:              setAppID,
			ExpKeySecret:          setKeySecret,
			ExpDoNothingOnOptOut:  setDoNothingOnOptOut,
			ExpNoticePingDuration: (24 * time.Hour),
			OperatorAllowlist:     "org-1,org-2,org-3",
			ExpOperatorAllowlist:  []string{"org-1", "org-2", "org-3"},
		},
	}
	for _, test := range tests {
		t.Run(test.Name, func(t *testing.T) {
			env := map[string]string{
				"APP_ID":                     test.AppID,
				"KEY_SECRET":                 test.KeySecret,
				"ALLSTAR_GHE_URL":            test.GitHubEnterpriseUrl,
				"DO_NOTHING_ON_OPT_OUT":      test.DoNothingOnOptOut,
				"NOTICE_PING_DURATION_HOURS": test.NoticePingDurationHrs,
				"PRIVATE_KEY":                test.PrivateKey,
				"GITHUB_ALLOWED_ORGS":        test.OperatorAllowlist,
			}
			getenv := func(in string) string { return env[in] }
			cfg := readConfig(getenv)
			if diff := cmp.Diff(test.ExpAppID, cfg.AppID); diff != "" {
				t.Errorf("Unexpected results. (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(test.ExpKeySecret, cfg.KeySecret); diff != "" {
				t.Errorf("Unexpected results. (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(test.GitHubEnterpriseUrl, cfg.GitHubEnterpriseUrl); diff != "" {
				t.Errorf("Unexpected results. (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(test.ExpDoNothingOnOptOut, cfg.DoNothingOnOptOut); diff != "" {
				t.Errorf("Unexpected results. (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(test.ExpNoticePingDuration, cfg.NoticePingDuration); diff != "" {
				t.Errorf("Unexpected results. (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(test.PrivateKey, cfg.PrivateKey); diff != "" {
				t.Errorf("Unexpected results. (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(test.ExpOperatorAllowlist, cfg.AllowedOrganizations); diff != "" {
				t.Errorf("Unexpected results. (-want +got):\n%s", diff)
			}
		})
	}
}

//nolint:paralleltest // Changes zerolog's global log level.
func TestReadConfigEnvPrecedence(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want operatorConfig
	}{
		{
			name: "PrefixedVarsOnly",
			env: map[string]string{
				"ALLSTAR_APP_ID":                     "456",
				"ALLSTAR_PRIVATE_KEY":                "prefixed-key",
				"ALLSTAR_KEY_SECRET":                 "gcpsecretmanager://prefixed",
				"ALLSTAR_GHE_URL":                    "https://ghe.example.test",
				"ALLSTAR_DO_NOTHING_ON_OPT_OUT":      "true",
				"ALLSTAR_LOG_LEVEL":                  "debug",
				"ALLSTAR_NOTICE_PING_DURATION_HOURS": "12",
				"ALLSTAR_GITHUB_ALLOWED_ORGS":        "org-a,org-b",
				"ALLSTAR_NUM_WORKERS":                "7",
			},
			want: operatorConfig{
				AppID:                456,
				PrivateKey:           "prefixed-key",
				KeySecret:            "gcpsecretmanager://prefixed",
				GitHubEnterpriseUrl:  "https://ghe.example.test",
				DoNothingOnOptOut:    true,
				LogLevel:             zerolog.DebugLevel,
				NoticePingDuration:   12 * time.Hour,
				AllowedOrganizations: []string{"org-a", "org-b"},
				NumWorkers:           7,
			},
		},
		{
			name: "LegacyFallbackWhenPrefixedUnset",
			env: map[string]string{
				"APP_ID":                     "123",
				"PRIVATE_KEY":                "legacy-key",
				"KEY_SECRET":                 "gcpsecretmanager://legacy",
				"DO_NOTHING_ON_OPT_OUT":      "true",
				"NOTICE_PING_DURATION_HOURS": "48",
				"GITHUB_ALLOWED_ORGS":        "legacy-org",
			},
			want: operatorConfig{
				AppID:                123,
				PrivateKey:           "legacy-key",
				KeySecret:            "gcpsecretmanager://legacy",
				DoNothingOnOptOut:    true,
				LogLevel:             setLogLevel,
				NoticePingDuration:   48 * time.Hour,
				AllowedOrganizations: []string{"legacy-org"},
				NumWorkers:           setNumWorkers,
			},
		},
		{
			name: "LegacyFallbackWhenPrefixedEmpty",
			env: map[string]string{
				"ALLSTAR_APP_ID":                     "",
				"APP_ID":                             "123",
				"ALLSTAR_PRIVATE_KEY":                "",
				"PRIVATE_KEY":                        "legacy-key",
				"ALLSTAR_KEY_SECRET":                 "",
				"KEY_SECRET":                         "gcpsecretmanager://legacy",
				"ALLSTAR_DO_NOTHING_ON_OPT_OUT":      "",
				"DO_NOTHING_ON_OPT_OUT":              "true",
				"ALLSTAR_NOTICE_PING_DURATION_HOURS": "",
				"NOTICE_PING_DURATION_HOURS":         "48",
				"ALLSTAR_GITHUB_ALLOWED_ORGS":        "",
				"GITHUB_ALLOWED_ORGS":                "legacy-org",
			},
			want: operatorConfig{
				AppID:                123,
				PrivateKey:           "legacy-key",
				KeySecret:            "gcpsecretmanager://legacy",
				DoNothingOnOptOut:    true,
				LogLevel:             setLogLevel,
				NoticePingDuration:   48 * time.Hour,
				AllowedOrganizations: []string{"legacy-org"},
				NumWorkers:           setNumWorkers,
			},
		},
		{
			name: "PrefixedOverridesLegacy",
			env: map[string]string{
				"ALLSTAR_APP_ID":                     "456",
				"APP_ID":                             "123",
				"ALLSTAR_PRIVATE_KEY":                "prefixed-key",
				"PRIVATE_KEY":                        "legacy-key",
				"ALLSTAR_KEY_SECRET":                 "direct",
				"KEY_SECRET":                         "gcpsecretmanager://legacy",
				"ALLSTAR_DO_NOTHING_ON_OPT_OUT":      "false",
				"DO_NOTHING_ON_OPT_OUT":              "true",
				"ALLSTAR_NOTICE_PING_DURATION_HOURS": "6",
				"NOTICE_PING_DURATION_HOURS":         "48",
				"ALLSTAR_GITHUB_ALLOWED_ORGS":        "new-org",
				"GITHUB_ALLOWED_ORGS":                "legacy-org",
			},
			want: operatorConfig{
				AppID:                456,
				PrivateKey:           "prefixed-key",
				KeySecret:            "direct",
				DoNothingOnOptOut:    false,
				LogLevel:             setLogLevel,
				NoticePingDuration:   6 * time.Hour,
				AllowedOrganizations: []string{"new-org"},
				NumWorkers:           setNumWorkers,
			},
		},
		{
			name: "InvalidPrefixedDoesNotFallbackToLegacy",
			env: map[string]string{
				"ALLSTAR_APP_ID":                     "notint",
				"APP_ID":                             "123",
				"ALLSTAR_DO_NOTHING_ON_OPT_OUT":      "not-bool",
				"DO_NOTHING_ON_OPT_OUT":              "true",
				"ALLSTAR_NOTICE_PING_DURATION_HOURS": "notint",
				"NOTICE_PING_DURATION_HOURS":         "48",
			},
			want: operatorConfig{
				AppID:                setAppID,
				KeySecret:            setKeySecret,
				DoNothingOnOptOut:    setDoNothingOnOptOut,
				LogLevel:             setLogLevel,
				NoticePingDuration:   setNoticePingDurationHrs,
				AllowedOrganizations: []string{""},
				NumWorkers:           setNumWorkers,
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := readConfig(func(key string) string { return test.env[key] })
			if diff := cmp.Diff(test.want, got); diff != "" {
				t.Errorf("Unexpected config. (-want +got):\n%s", diff)
			}
		})
	}
}
