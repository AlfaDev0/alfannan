package scanner

import (
	"fmt"
	"os"
	"strings"

	"alfannan/core"
)

func CheckCIEnv(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	ciEnvVars := []struct {
		vars     []string
		platform string
	}{
		{
			[]string{"GITHUB_ACTIONS", "GITHUB_TOKEN", "GITHUB_WORKFLOW", "GITHUB_REPOSITORY", "GITHUB_RUN_ID", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"},
			"github-actions",
		},
		{
			[]string{"GITLAB_CI", "CI_JOB_TOKEN", "CI_PROJECT_ID", "CI_PIPELINE_ID", "CI_JOB_ID", "CI_REGISTRY_PASSWORD", "CI_DEPLOY_TOKEN"},
			"gitlab-ci",
		},
		{
			[]string{"JENKINS_URL", "JENKINS_HOME", "BUILD_NUMBER", "BUILD_URL", "JOB_NAME", "BRANCH_NAME", "NODE_NAME"},
			"jenkins",
		},
		{
			[]string{"CIRCLECI", "CIRCLECI_TOKEN", "CIRCLE_PROJECT", "CIRCLE_BUILD_NUM", "CIRCLE_BRANCH"},
			"circleci",
		},
		{
			[]string{"TF_BUILD", "BUILD_SOURCESDIRECTORY", "SYSTEM_ACCESSTOKEN", "AGENT_JOBSTATUS"},
			"azure-devops",
		},
		{
			[]string{"TRAVIS_CI", "TRAVIS_TOKEN", "TRAVIS_BUILD_NUMBER", "TRAVIS_BUILD_DIR"},
			"travis-ci",
		},
		{
			[]string{"BITRISE_IO", "BITRISE_TOKEN", "BITRISE_BUILD_NUMBER", "BITRISE_APP_TITLE"},
			"bitrise",
		},
		{
			[]string{"DRONE", "DRONE_TOKEN", "DRONE_BUILD_NUMBER", "DRONE_REPO"},
			"drone-ci",
		},
		{
			[]string{"GOCD", "GO_SERVER_URL", "GO_PIPELINE_NAME", "GO_PIPELINE_COUNTER"},
			"gocd",
		},
		{
			[]string{"TEAMCITY", "TEAMCITY_BUILD_PROPERTIES_FILE", "BUILD_NUMBER"},
			"teamcity",
		},
		{
			[]string{"BUDDY", "BUDDY_EXECUTION_ID", "BUDDY_EXECUTION_URL", "BUDDY_REPO_SLUG"},
			"buddy",
		},
		{
			[]string{"CODESHIP", "CI_NAME", "CI_BUILD_NUMBER", "CI_COMMIT_ID"},
			"codeship",
		},
		{
			[]string{"SEMAPHORE", "SEMAPHORE_PROJECT_NAME", "SEMAPHORE_PIPELINE_ID", "SEMAPHORE_JOB_ID"},
			"semaphore-ci",
		},
		{
			[]string{"WOODPECKER_CI", "WOODPECKER_TOKEN", "WOODPECKER_REPO", "CI"},
			"woodpecker-ci",
		},
		{
			[]string{"CONCOURSE", "ATC_EXTERNAL_URL", "BUILD_ID", "BUILD_NAME"},
			"concourse-ci",
		},
	}

	for _, ci := range ciEnvVars {
		detected := false
		var foundVars []string

		for _, envVar := range ci.vars {
			if val := os.Getenv(envVar); val != "" {
				detected = true
				foundVars = append(foundVars, fmt.Sprintf("%s=%s", envVar, maskSecret(envVar, val)))
			}
		}

		if detected {
			results = append(results, CloudPivotResult{
				Provider:   "ci",
				Service:    ci.platform,
				Detail:     fmt.Sprintf("CI/CD environment detected: %s — env vars: %s", ci.platform, strings.Join(foundVars, ", ")),
				Severity:   "critical",
				Accessible: true,
				Command:    fmt.Sprintf("# CI pipeline vars may include tokens, keys, and credentials for %s", ci.platform),
			})
		}
	}

	if _, hasActions := os.LookupEnv("GITHUB_ACTIONS"); hasActions {
		results = append(results, CloudPivotResult{
			Provider:   "ci",
			Service:    "github-actions-id-token",
			Detail:     "GitHub Actions OIDC token request possible — request token for AWS/GCP/Azure role assumption",
			Severity:   "critical",
			Accessible: true,
			Command:    fmt.Sprintf("curl -s -H 'Authorization: bearer %s' -H 'Accept: application/json; api-version=2.0' %s", os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL")),
		})

		if jwt := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"); jwt != "" {
			results = append(results, CloudPivotResult{
				Provider:   "ci",
				Service:    "github-actions-jwt-exposed",
				Detail:     fmt.Sprintf("GitHub Actions JWT token available for OIDC — length: %d chars", len(jwt)),
				Severity:   "critical",
				Accessible: true,
			})
		}
	}

	if _, hasGitLab := os.LookupEnv("GITLAB_CI"); hasGitLab {
		if token := os.Getenv("CI_JOB_TOKEN"); token != "" {
			results = append(results, CloudPivotResult{
				Provider:   "ci",
				Service:    "gitlab-job-token",
				Detail:     fmt.Sprintf("GitLab CI job token available — token: %s... (len: %d)", token[:min(8, len(token))], len(token)),
				Severity:   "critical",
				Accessible: true,
				Command:    fmt.Sprintf("curl -s --header 'PRIVATE-TOKEN: %s' 'https://gitlab.com/api/v4/projects/%%s/'", token),
			})
		}
	}

	if _, hasJenkins := os.LookupEnv("JENKINS_URL"); hasJenkins {
		results = append(results, CloudPivotResult{
			Provider:   "ci",
			Service:    "jenkins-env",
			Detail:     fmt.Sprintf("Jenkins CI environment detected at %s — check build credentials", os.Getenv("JENKINS_URL")),
			Severity:   "critical",
			Accessible: true,
			Command:    "env | grep -i -E 'pass|secret|token|key|credential'",
		})
	}

	return results
}

type CIPlatformInfo struct {
	Name    string
	Vars    map[string]string
	Token   string
	Secrets []string
}

func EnumerateCIPlatforms() []CIPlatformInfo {
	var platforms []CIPlatformInfo

	checks := map[string]struct {
		detect   string
		tokenVar string
		platform string
	}{
		"github":    {"GITHUB_ACTIONS", "GITHUB_TOKEN", "GitHub Actions"},
		"gitlab":    {"GITLAB_CI", "CI_JOB_TOKEN", "GitLab CI"},
		"jenkins":   {"JENKINS_URL", "JENKINS_TOKEN", "Jenkins"},
		"circleci":  {"CIRCLECI", "CIRCLECI_TOKEN", "CircleCI"},
		"azure":     {"TF_BUILD", "SYSTEM_ACCESSTOKEN", "Azure DevOps"},
		"travis":    {"TRAVIS", "TRAVIS_TOKEN", "Travis CI"},
		"drone":     {"DRONE", "DRONE_TOKEN", "Drone CI"},
		"bitrise":   {"BITRISE", "BITRISE_TOKEN", "Bitrise"},
	}

	for _, check := range checks {
		if _, ok := os.LookupEnv(check.detect); ok {
			info := CIPlatformInfo{
				Name: check.platform,
				Vars: make(map[string]string),
			}

			if val := os.Getenv(check.tokenVar); val != "" {
				info.Token = val[:min(20, len(val))]
			}

			platforms = append(platforms, info)
		}
	}

	return platforms
}



