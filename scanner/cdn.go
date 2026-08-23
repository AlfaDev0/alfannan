package scanner

import (
	"alfannan/core"
)

type CDNResult struct {
	Domain      string `json:"domain"`
	CDN         string `json:"cdn,omitempty"`
	OriginIP    string `json:"origin_ip,omitempty"`
	OriginFound bool   `json:"origin_found"`
	Method      string `json:"method,omitempty"`
}

func DiscoverOrigin(domain string, timeout int) *CDNResult {
	r := core.DiscoverOrigin(domain, timeout)
	if r == nil {
		return nil
	}
	return &CDNResult{
		Domain:      r.Domain,
		CDN:         r.CDN,
		OriginIP:    r.OriginIP,
		OriginFound: r.OriginFound,
		Method:      r.Method,
	}
}
