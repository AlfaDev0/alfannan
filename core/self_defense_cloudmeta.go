package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
)

type CloudMetaEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	cloudType   string
	region      string
	instanceID  string
	accountID   string
	amiID       string
	privateIP   string
	alerts      int64
}

var GlobalCloudMeta *CloudMetaEngine

func InitCloudMetaEngine() *CloudMetaEngine {
	c := &CloudMetaEngine{stopCh: make(chan struct{})}
	GlobalCloudMeta = c
	return c
}

func (ce *CloudMetaEngine) Start() {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	if ce.running {
		return
	}
	ce.running = true
	ce.detect()
}

func (ce *CloudMetaEngine) detect() {
	if _, err := os.Stat("/sys/hypervisor/uuid"); err == nil {
		data, _ := os.ReadFile("/sys/hypervisor/uuid")
		if strings.HasPrefix(string(data), "ec2") {
			ce.mu.Lock()
			ce.cloudType = "AWS"
			ce.region = "us-east-1"
			ce.mu.Unlock()
			return
		}
	}

	if _, err := os.Stat("/var/log/cloud-init.log"); err == nil {
		data, _ := os.ReadFile("/var/log/cloud-init.log")
		content := string(data)
		if strings.Contains(content, "AWS") {
			ce.cloudType = "AWS"
		} else if strings.Contains(content, "GCE") || strings.Contains(content, "Google") {
			ce.cloudType = "GCP"
		} else if strings.Contains(content, "Azure") {
			ce.cloudType = "Azure"
		}
	}

	if ce.cloudType == "" {
		if _, err := os.Stat("/run/cloud-init"); err == nil {
			ce.cloudType = "Unknown"
		}
	}
}

func (ce *CloudMetaEngine) SetCloud(cloudType, region, instanceID string) {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	ce.cloudType = cloudType
	ce.region = region
	ce.instanceID = instanceID
}

func (ce *CloudMetaEngine) WriteFakeAWSMeta(dir string) {
	os.MkdirAll(dir+"/latest/meta-data", 0755)
	os.MkdirAll(dir+("/latest/dynamic/instance-identity"), 0755)
	os.MkdirAll(dir+("/latest/user-data"), 0755)

	region := fmt.Sprintf("us-east-%d", 1+rand.Intn(2))
	az := region + randString(1)
	instanceID := fmt.Sprintf("i-%08x", rand.Uint32())
	amiID := fmt.Sprintf("ami-%08x", rand.Uint32())
	reservationID := fmt.Sprintf("r-%08x", rand.Uint32())
	localIP := fmt.Sprintf("10.0.%d.%d", rand.Intn(255), 1+rand.Intn(254))
	publicIP := fmt.Sprintf("%d.%d.%d.%d", rand.Intn(223)+1, rand.Intn(256), rand.Intn(256), rand.Intn(256))

	os.WriteFile(dir+"/latest/meta-data/instance-id", []byte(instanceID+"\n"), 0644)
	os.WriteFile(dir+("/latest/meta-data/ami-id"), []byte(amiID+"\n"), 0644)
	os.WriteFile(dir+("/latest/meta-data/instance-type"), []byte("t3.large\n"), 0644)
	os.WriteFile(dir+("/latest/meta-data/local-hostname"), []byte(fmt.Sprintf("ip-%s.%s.compute.internal\n", strings.ReplaceAll(localIP, ".", "-"), region)), 0644)
	os.WriteFile(dir+("/latest/meta-data/local-ipv4"), []byte(localIP+"\n"), 0644)
	os.WriteFile(dir+("/latest/meta-data/public-ipv4"), []byte(publicIP+"\n"), 0644)
	os.WriteFile(dir+("/latest/meta-data/public-hostname"), []byte(fmt.Sprintf("ec2-%s.%s.compute.amazonaws.com\n", strings.ReplaceAll(publicIP, ".", "-"), region)), 0644)
	os.WriteFile(dir+("/latest/meta-data/placement/availability-zone"), []byte(az+"\n"), 0644)
	os.WriteFile(dir+("/latest/meta-data/placement/region"), []byte(region+"\n"), 0644)
	os.WriteFile(dir+("/latest/meta-data/profile"), []byte("default-hvm\n"), 0644)
	os.WriteFile(dir+("/latest/meta-data/reservation-id"), []byte(reservationID+"\n"), 0644)
	os.WriteFile(dir+("/latest/meta-data/security-groups"), []byte("default\n"), 0644)
	os.WriteFile(dir+("/latest/meta-data/iam/security-credentials/"), []byte("alfannan-role\n"), 0644)
	os.WriteFile(dir+("/latest/meta-data/network/interfaces/macs/"), []byte(fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x\n",
		rand.Intn(256), rand.Intn(256), rand.Intn(256), rand.Intn(256), rand.Intn(256), rand.Intn(256))), 0644)

	identity := fmt.Sprintf(`{"instanceId":"%s","imageId":"%s","region":"%s","availabilityZone":"%s"}`,
		instanceID, amiID, region, az)
	os.WriteFile(dir+("/latest/dynamic/instance-identity/document"), []byte(identity+"\n"), 0644)

	os.WriteFile(dir+("/latest/user-data"), []byte("#!/bin/bash\necho 'Alfannan initialized'\n"), 0644)

	ce.mu.Lock()
	ce.cloudType = "AWS"
	ce.region = region
	ce.instanceID = instanceID
	ce.amiID = amiID
	ce.privateIP = localIP
	ce.mu.Unlock()
}

func (ce *CloudMetaEngine) WriteFakeGCPMeta(dir string) {
	os.MkdirAll(dir+("/computeMetadata/v1/instance"), 0755)
	os.MkdirAll(dir+("/computeMetadata/v1/project"), 0755)

	instanceID := fmt.Sprintf("%d", 1000000000000+rand.Int63n(999999999999))
	zone := fmt.Sprintf("us-central1-%c", 'a'+rand.Intn(3))
	projectID := fmt.Sprintf("alfannan-proj-%d", rand.Intn(9999))

	os.WriteFile(dir+("/computeMetadata/v1/instance/id"), []byte(instanceID+"\n"), 0644)
	os.WriteFile(dir+("/computeMetadata/v1/instance/name"), []byte(fmt.Sprintf("alfannan-instance-%d\n", rand.Intn(999))), 0644)
	os.WriteFile(dir+("/computeMetadata/v1/instance/zone"), []byte(fmt.Sprintf("projects/%s/zones/%s\n", projectID, zone)), 0644)
	os.WriteFile(dir+("/computeMetadata/v1/instance/machine-type"), []byte(fmt.Sprintf("projects/%s/machineTypes/n2-standard-4\n", projectID)), 0644)
	os.WriteFile(dir+("/computeMetadata/v1/instance/hostname"), []byte(fmt.Sprintf("alfannan-instance.%s.c.%s.internal\n", zone, projectID)), 0644)
	os.WriteFile(dir+("/computeMetadata/v1/project/project-id"), []byte(projectID+"\n"), 0644)
	os.WriteFile(dir+("/computeMetadata/v1/project/numeric-project-id"), []byte(fmt.Sprintf("%d\n", rand.Intn(99999999))), 0644)
}

func randString(n int) string {
	letters := "abcdefghijklmnopqrstuvwxyz"
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))]
	}
	return string(b)
}

func (ce *CloudMetaEngine) GetStats() map[string]interface{} {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return map[string]interface{}{
		"running":     ce.running,
		"cloud_type":  ce.cloudType,
		"region":      ce.region,
		"instance_id": ce.instanceID,
		"ami_id":      ce.amiID,
		"alerts":      ce.alerts,
	}
}

var _ = fmt.Sprintf
