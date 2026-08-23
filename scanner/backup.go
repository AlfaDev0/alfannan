package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type BackupResult struct {
	URL      string `json:"url"`
	Found    bool   `json:"found"`
	Status   int    `json:"status"`
	Size     int64  `json:"size,omitempty"`
	Type     string `json:"type"`
}

var backupExtensions = []string{
	".bak", ".old", ".backup", ".swp", ".swo", ".save", ".orig",
	".copy", ".tmp", ".temp", ".~", ".1", ".2",
	"~", ".tar.gz", ".zip", ".rar", ".7z",
	".sql", ".sql.gz", ".dump",
}

var backupPatterns = []string{
	"/%s.bak", "/%s.old", "/%s.backup", "/.git/config",
	"/.env", "/.env.bak", "/.env.old", "/.env.backup",
	"/config/%s.bak", "/backup/%s.sql", "/backup/%s.zip",
	"/wp-config.php.bak", "/wp-config.php.old",
	"/configuration.php.bak", "/config.php.bak",
	"/.htaccess.bak", "/.htpasswd",
	"/dump.sql", "/db.sql", "/database.sql",
	"/backup.sql", "/data.sql",
	"/app.%s.bak", "/server.%s.bak",
}

func FindBackupFiles(target string, timeout int) []BackupResult {
	var results []BackupResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	parts := strings.Split(strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://"), "/")
	domain := parts[0]
	baseName := strings.Split(domain, ".")[0]
	if baseName == "" {
		baseName = "backup"
	}

	checked := make(map[string]bool)

	for _, pattern := range backupPatterns {
		var url string
		if strings.Contains(pattern, "%s") {
			url = fmt.Sprintf("%s%s", target, fmt.Sprintf(pattern, baseName))
		} else {
			url = target + pattern
		}

		if checked[url] {
			continue
		}
		checked[url] = true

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
			fileType := "backup"
			if strings.HasSuffix(url, ".sql") || strings.HasSuffix(url, ".sql.gz") || strings.HasSuffix(url, ".dump") {
				fileType = "database_dump"
			} else if strings.Contains(url, ".env") {
				fileType = "env_file"
			} else if strings.Contains(url, ".git") {
				fileType = "git_exposure"
			} else if strings.Contains(url, "wp-config") || strings.Contains(url, "configuration.php") {
				fileType = "config_backup"
			} else if strings.HasSuffix(url, ".zip") || strings.HasSuffix(url, ".tar.gz") {
				fileType = "archive"
			}

			size := resp.ContentLength
			results = append(results, BackupResult{
				URL:    url,
				Found:  true,
				Status: 200,
				Size:   size,
				Type:   fileType,
			})
		}
	}

	return results
}
