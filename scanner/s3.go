package scanner

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type S3Result struct {
	Bucket   string `json:"bucket"`
	URL      string `json:"url"`
	Exists   bool   `json:"exists"`
	Open     bool   `json:"open"`
	Listable bool   `json:"listable"`
	Files    int    `json:"files,omitempty"`
}

type s3ListBucketResult struct {
	XMLName     xml.Name `xml:"ListBucketResult"`
	Contents    []s3Content `xml:"Contents"`
}

type s3Content struct {
	Key  string `xml:"Key"`
	Size int64  `xml:"Size"`
}

var s3RegionURLs = []string{
	"s3.amazonaws.com",
	"s3-us-east-1.amazonaws.com",
	"s3-us-west-1.amazonaws.com",
	"s3-us-west-2.amazonaws.com",
	"s3-eu-west-1.amazonaws.com",
	"s3-eu-central-1.amazonaws.com",
	"s3-ap-southeast-1.amazonaws.com",
	"s3-ap-southeast-2.amazonaws.com",
	"s3-ap-northeast-1.amazonaws.com",
	"s3-sa-east-1.amazonaws.com",
}

func FindS3Buckets(domain string, timeout int) []S3Result {
	var results []S3Result
	seen := map[string]bool{}

	bucketNames := generateBucketNames(domain)

	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 2 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	for _, bucket := range bucketNames {
		if seen[bucket] {
			continue
		}
		seen[bucket] = true

		for _, region := range s3RegionURLs {
			url := fmt.Sprintf("https://%s.%s", bucket, region)

			req, _ := http.NewRequest("GET", url, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")

			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			defer resp.Body.Close()

			if resp.StatusCode == 200 {
				result := S3Result{
					Bucket: bucket,
					URL:    url,
					Exists: true,
				}

				body, _ := io.ReadAll(io.LimitReader(resp.Body, 50000))
				if strings.Contains(string(body), "ListBucketResult") {
					result.Listable = true
					result.Open = true

					var listResult s3ListBucketResult
					if xml.Unmarshal(body, &listResult) == nil {
						result.Files = len(listResult.Contents)
					}
				}
				results = append(results, result)
				break
			} else if resp.StatusCode == 403 {
				result := S3Result{
					Bucket: bucket,
					URL:    url,
					Exists: true,
					Open:   false,
				}

				body, _ := io.ReadAll(io.LimitReader(resp.Body, 2000))
				bodyStr := string(body)
				if !strings.Contains(bodyStr, "AccessDenied") {
					result.Listable = true
				}
				results = append(results, result)
				break
			} else if resp.StatusCode == 301 || resp.StatusCode == 307 {
				results = append(results, S3Result{
					Bucket: bucket,
					URL:    url,
					Exists: true,
				})
				break
			}
		}
	}

	return results
}

func generateBucketNames(domain string) []string {
	domain = strings.TrimPrefix(domain, "www.")
	parts := strings.Split(domain, ".")
	base := parts[0]
	cleanDomain := strings.ReplaceAll(domain, ".", "-")

	names := []string{
		domain,
		cleanDomain,
		base,
		base + "-backup",
		base + "-backups",
		base + "-data",
		base + "-assets",
		base + "-static",
		base + "-media",
		base + "-uploads",
		base + "-files",
		base + "-cdn",
		base + "-prod",
		base + "-production",
		base + "-staging",
		base + "-dev",
		base + "-test",
		base + "-logs",
		base + "-config",
		base + "-db",
		base + "-database",
		base + "-public",
		base + "-private",
		base + "-internal",
		base + "-bucket",
		base + "-s3",
		base + "-storage",
		base + "-backup-data",
		"aws-" + base,
		cleanDomain + "-backup",
		cleanDomain + "-assets",
		cleanDomain + "-static",
		cleanDomain + "-cdn",
		cleanDomain + "-prod",
	}

	return names
}
