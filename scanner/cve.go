package scanner

import (
    "encoding/json"
    "fmt"
    "net/http"
    "net/url"
    "strings"
    "sync"
    "time"

    "alfannan/core"
)

// CVE represents a simplified vulnerability entry
type CVE struct {
    ID        string  `json:"id"`
    Summary   string  `json:"summary"`
    Published string  `json:"published,omitempty"`
    CVSS      float64 `json:"cvss,omitempty"`
    URL       string  `json:"url,omitempty"`
}

type cacheEntry struct {
    expires time.Time
    data    []CVE
}

var (
    cveCache   = make(map[string]cacheEntry)
    cveCacheMu sync.Mutex
    cacheTTL   = 24 * time.Hour
)

// GetVulnerabilities queries NVD for CVEs that match the provided technology name and optional version.
// It returns a slice of CVE entries and caches results for `cacheTTL` to avoid hitting API limits.
func GetVulnerabilities(techName, version string) ([]CVE, error) {
    key := strings.ToLower(strings.TrimSpace(techName + " " + version))
    if key == "" {
        return nil, nil
    }

    cveCacheMu.Lock()
    if e, ok := cveCache[key]; ok {
        if time.Now().Before(e.expires) {
            data := make([]CVE, len(e.data))
            copy(data, e.data)
            cveCacheMu.Unlock()
            return data, nil
        }
    }
    cveCacheMu.Unlock()

    // Use NVD v2 API keyword search. This is free but rate-limited; consider adding an API key in config.
    query := techName
    if version != "" {
        query = fmt.Sprintf("%s %s", techName, version)
    }
    endpoint := "https://services.nvd.nist.gov/rest/json/cves/2.0"
    params := url.Values{}
    params.Set("keywordSearch", query)
    params.Set("resultsPerPage", "20")

    reqURL := endpoint + "?" + params.Encode()

    client := &http.Client{Timeout: timeoutToDuration(core.CFG.Timeout)}
    req, err := http.NewRequest("GET", reqURL, nil)
    if err != nil {
        return nil, err
    }
    // If user configured an API key, include it to increase rate limits
    if v := getNvdAPIKey(); v != "" {
        req.Header.Set("apiKey", v)
    }

    resp, err := client.Do(req)
    if err != nil {
        return nil, err
    }
    defer resp.Body.Close()

    if resp.StatusCode != 200 {
        return nil, fmt.Errorf("nvd: unexpected status %d", resp.StatusCode)
    }

    var payload map[string]interface{}
    if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
        return nil, err
    }

    results := []CVE{}
    if vs, ok := payload["vulnerabilities"].([]interface{}); ok {
        for _, item := range vs {
            m, ok := item.(map[string]interface{})
            if !ok {
                continue
            }
            cveMap, ok := m["cve"].(map[string]interface{})
            if !ok {
                continue
            }
            id, _ := cveMap["id"].(string)

            // description extraction
            summary := ""
            if descs, ok := cveMap["descriptions"].([]interface{}); ok {
                for _, d := range descs {
                    if dm, ok := d.(map[string]interface{}); ok {
                        if lang, _ := dm["lang"].(string); lang == "en" {
                            if val, _ := dm["value"].(string); val != "" {
                                summary = val
                                break
                            }
                        }
                    }
                }
                if summary == "" && len(descs) > 0 {
                    if dm, ok := descs[0].(map[string]interface{}); ok {
                        if val, _ := dm["value"].(string); val != "" {
                            summary = val
                        }
                    }
                }
            }

            // try to extract a CVSS score (best-effort)
            score := 0.0
            if metrics, ok := cveMap["metrics"].(map[string]interface{}); ok {
                // check common fields used by NVD
                for _, field := range []string{"cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
                    if arr, ok := metrics[field].([]interface{}); ok && len(arr) > 0 {
                        if m0, ok := arr[0].(map[string]interface{}); ok {
                            if cvss, ok := m0["cvssData"].(map[string]interface{}); ok {
                                if s, ok := cvss["baseScore"].(float64); ok {
                                    score = s
                                    break
                                }
                            }
                        }
                    }
                }
            }

            url := ""
            if id != "" {
                url = "https://nvd.nist.gov/vuln/detail/" + id
            }

            results = append(results, CVE{
                ID:      id,
                Summary: summary,
                CVSS:    score,
                URL:     url,
            })
        }
    }

    // store in cache
    cveCacheMu.Lock()
    cveCache[key] = cacheEntry{expires: time.Now().Add(cacheTTL), data: results}
    cveCacheMu.Unlock()

    return results, nil
}

func getNvdAPIKey() string {
    return core.CFG.NvdAPIKey
}

// reuse timeoutToDuration from fuzzer.go
