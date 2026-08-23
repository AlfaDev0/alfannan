package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type GitLeakResult struct {
	URL      string `json:"url"`
	Found    bool   `json:"found"`
	Files    int    `json:"files,omitempty"`
	Branches []string `json:"branches,omitempty"`
	Size     int64  `json:"size,omitempty"`
	Details  string `json:"details,omitempty"`
}

var gitPaths = []string{
	"/.git/HEAD",
	"/.git/config",
	"/.git/refs/heads/master",
	"/.git/refs/heads/main",
	"/.git/index",
	"/.gitignore",
	"/.git/description",
	"/.git/objects/info/packs",
	"/.git/logs/HEAD",
	"/.git/COMMIT_EDITMSG",
	"/.git/packed-refs",
	"/.git/refs/remotes/origin/HEAD",
	"/.git/refs/tags/",
}

var gitBranchPaths = []string{
	"/.git/refs/heads/master",
	"/.git/refs/heads/main",
	"/.git/refs/heads/dev",
	"/.git/refs/heads/development",
	"/.git/refs/heads/staging",
	"/.git/refs/heads/production",
	"/.git/refs/heads/release",
	"/.git/refs/heads/feature",
	"/.git/refs/heads/hotfix",
	"/.git/refs/heads/test",
}

func DetectGitLeak(target string, timeout int) []GitLeakResult {
	var results []GitLeakResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	foundFiles := 0
	var branches []string
	var totalSize int64

	for _, path := range gitPaths {
		url := strings.TrimRight(target, "/") + path

		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		if resp.StatusCode == 200 {
			foundFiles++
			totalSize += resp.ContentLength
		}
		resp.Body.Close()
	}

	for _, path := range gitBranchPaths {
		url := strings.TrimRight(target, "/") + path

		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		if resp.StatusCode == 200 {
			body := make([]byte, 256)
			n, _ := resp.Body.Read(body)
			bodyStr := strings.TrimSpace(string(body[:n]))
			branchName := strings.TrimPrefix(path, "/.git/refs/heads/")
			if bodyStr != "" {
				branches = append(branches, fmt.Sprintf("%s (%s)", branchName, bodyStr))
			} else {
				branches = append(branches, branchName)
			}
		}
		resp.Body.Close()
	}

	if foundFiles > 0 {
		details := fmt.Sprintf("Git repository exposed: %d files accessible", foundFiles)
		if len(branches) > 0 {
			details += fmt.Sprintf(", branches: %s", strings.Join(branches, ", "))
		}

		results = append(results, GitLeakResult{
			URL:      target,
			Found:    true,
			Files:    foundFiles,
			Branches: branches,
			Size:     totalSize,
			Details:  details,
		})
	}

	return results
}
