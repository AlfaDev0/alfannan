package scanner

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDetectCloudVulns_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"repositories":["repo1"]}`))
	}))
	defer srv.Close()

	vulns := DetectCloudVulns(srv.URL)
	_ = vulns
}

func TestDetectCloudConfigExposure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.Write([]byte(`AWS_ACCESS_KEY_ID=AKIA123456789`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	vulns := DetectCloudVulns(srv.URL)
	if len(vulns) > 0 {
		t.Logf("Cloud config exposure detected: %d vulns", len(vulns))
	}
}

func TestDetectContainerVulns_Docker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/_catalog" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"repositories":["nginx","redis"]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	vulns := DetectContainerVulns(srv.URL)
	if len(vulns) == 0 {
		t.Error("expected Docker registry listing detection")
	}
}

func TestDetectContainerVulns_Kubernetes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"v1","resources":[]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	vulns := DetectContainerVulns(srv.URL)
	if len(vulns) == 0 {
		t.Error("expected Kubernetes API detection")
	}
}

func TestDetectContainerConfigExposure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/Dockerfile" {
			w.Write([]byte(`FROM ubuntu:22.04\nRUN apt-get update\nCMD ["bash"]`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	vulns := DetectContainerVulns(srv.URL)
	if len(vulns) == 0 {
		t.Error("expected Dockerfile exposure detection")
	}
}

func TestDetectContainerDockerDaemon(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/json" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`[{"Id":"abc123","Names":["/test"],"Image":"nginx"}]`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	vulns := DetectContainerVulns(srv.URL)
	if len(vulns) == 0 {
		t.Error("expected Docker daemon API detection")
	}
}
