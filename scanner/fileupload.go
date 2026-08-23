package scanner

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"time"
)

type FileUploadResult struct {
	URL         string `json:"url"`
	Endpoint    string `json:"endpoint"`
	Param       string `json:"param"`
	ContentType string `json:"content_type"`
	Detected    bool   `json:"detected"`
	Vulnerable  bool   `json:"vulnerable"`
	Evidence    string `json:"evidence,omitempty"`
}

var uploadEndpoints = []string{
	"/upload", "/file/upload", "/api/upload", "/api/file",
	"/profile/avatar", "/profile/photo", "/user/upload",
	"/media/upload", "/attachment", "/attachments",
	"/image/upload", "/images/upload", "/document/upload",
	"/admin/upload", "/admin/file", "/import",
	"/api/v1/upload", "/api/v2/upload",
}

var uploadParams = []string{
	"file", "upload", "image", "photo", "avatar",
	"attachment", "document", "media", "resume",
	"picture", "profile", "data", "content",
}

var uploadPayloads = []struct {
	filename string
	content  string
	ctype    string
}{
	{"test.html", "<html><body><h1>Upload Test</h1><script>alert(1)</script></body></html>", "text/html"},
	{"test.php", "<?php phpinfo(); ?>", "application/x-php"},
	{"test.aspx", "<%@ Page Language=\"C#\" %><%= \"test\" %>", "text/html"},
	{"test.jsp", "<%= \"test\" %>", "text/html"},
	{"test.svg", "<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>", "image/svg+xml"},
	{"test.jpg.php", "GIF89a<?php phpinfo(); ?>", "image/jpeg"},
	{".htaccess", "AddType application/x-httpd-php .txt", "text/plain"},
}

func TestFileUpload(target string, timeout int) []FileUploadResult {
	var results []FileUploadResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, endpoint := range uploadEndpoints {
		uploadURL := strings.TrimRight(target, "/") + endpoint

		for _, param := range uploadParams {
			for _, payload := range uploadPayloads {
				var buf bytes.Buffer
				writer := multipart.NewWriter(&buf)

				fw, err := writer.CreateFormFile(param, payload.filename)
				if err != nil {
					continue
				}
				_, err = io.Copy(fw, strings.NewReader(payload.content))
				if err != nil {
					continue
				}
				writer.Close()

				req, err := http.NewRequest("POST", uploadURL, &buf)
				if err != nil {
					continue
				}
				req.Header.Set("Content-Type", writer.FormDataContentType())
				req.Header.Set("User-Agent", "Mozilla/5.0")

				resp, err := client.Do(req)
				if err != nil {
					continue
				}
				body, _ := io.ReadAll(resp.Body)
				bodyStr := string(body)
				resp.Body.Close()

				if resp.StatusCode == 200 || resp.StatusCode == 201 || resp.StatusCode == 302 {
					vulnerable := false
					evidence := ""

					if resp.StatusCode == 201 {
						vulnerable = true
						evidence = fmt.Sprintf("File uploaded successfully (%s) via %s", payload.filename, param)
					}

					if resp.StatusCode == 200 {
						if strings.Contains(bodyStr, payload.filename) ||
							strings.Contains(bodyStr, "success") ||
							strings.Contains(bodyStr, "uploaded") {
							vulnerable = true
							evidence = fmt.Sprintf("Upload success message for %s via %s", payload.filename, param)
						}
					}

					if resp.StatusCode == 302 {
						loc := resp.Header.Get("Location")
						if strings.Contains(loc, payload.filename) {
							vulnerable = true
							evidence = fmt.Sprintf("File accessible via redirect: %s", loc)
						}
					}

					if vulnerable {
						results = append(results, FileUploadResult{
							URL:         target,
							Endpoint:    endpoint,
							Param:       param,
							ContentType: payload.ctype,
							Detected:    true,
							Vulnerable:  vulnerable,
							Evidence:    evidence,
						})
						break
					}
				}
			}
			if len(results) > 0 {
				break
			}
		}
		if len(results) > 0 {
			break
		}
	}

	return results
}
