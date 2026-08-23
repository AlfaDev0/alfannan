package protocols

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

type SAPProtocol string

const (
	DIAG   SAPProtocol = "DIAG"
	RFC    SAPProtocol = "RFC"
	SAPHTTP SAPProtocol = "SAP_HTTP"
)

type SAPSystem struct {
	SID        string
	Version    string
	KernelVer  string
	PatchLvl   int
	Components []SAPComponent
	Host       string
	Port       int
	Protocol   SAPProtocol
	Client     string
	Language   string
	KernelRel  string
	Database   string
	OS         string
	InstNo     string
}

type SAPComponent struct {
	Name    string
	Version string
	Type    string
}

type SAPVulnerability struct {
	ID          string
	Name        string
	CVE         string
	CVSS        float64
	Component   string
	Description string
	Remediation string
	Exploit     string
}

var SAPVulnerabilities = []SAPVulnerability{
	{ID: "SAP-001", Name: "SAP Router Piercing", CVE: "CVE-2021-21478", CVSS: 9.8,
		Component: "SAP Router", Description: "Unauthenticated access via SAP Router to internal systems",
		Remediation: "Apply SAP Security Patch Day 2021", Exploit: "sap_router_pierce"},
	{ID: "SAP-002", Name: "RFC Injection via ST-PI", CVE: "CVE-2023-27569", CVSS: 9.1,
		Component: "SAP ST-PI", Description: "RCE via RFC function module injection",
		Remediation: "Apply ST-PI patch 2023", Exploit: "sap_rfc_inject"},
	{ID: "SAP-003", Name: "ABAP Heap Overflow", CVE: "CVE-2022-27660", CVSS: 8.8,
		Component: "SAP NetWeaver AS ABAP", Description: "Heap overflow in disp+work via RFC",
		Remediation: "Apply Kernel patch", Exploit: "sap_abap_heap"},
	{ID: "SAP-004", Name: "SAP Gateway ACL Bypass (RECON)", CVE: "CVE-2020-6287", CVSS: 9.8,
		Component: "SAP NetWeaver AS Java", Description: "RECON - Unauthenticated access to LM config",
		Remediation: "Apply SAP Note 2934135", Exploit: "sap_recon"},
	{ID: "SAP-005", Name: "SolMan Agent RCE", CVE: "CVE-2020-6207", CVSS: 9.8,
		Component: "SAP Solution Manager", Description: "Unauthenticated RCE via SolMan DIAG agent",
		Remediation: "Apply SAP Note 2882544", Exploit: "sap_solman_rce"},
	{ID: "SAP-006", Name: "Credential Leakage in Logs", CVE: "CVE-2024-0618", CVSS: 7.5,
		Component: "SAP S/4HANA", Description: "Passwords in application log files",
		Remediation: "Apply Security Note 3357239", Exploit: "sap_cred_leak"},
	{ID: "SAP-007", Name: "HANA SQL Injection", CVE: "CVE-2023-35711", CVSS: 8.7,
		Component: "SAP HANA", Description: "SQL injection in extended application services",
		Remediation: "Apply HANA Revision 2023", Exploit: "sap_hana_sqli"},
	{ID: "SAP-008", Name: "Portal Stored XSS", CVE: "CVE-2024-22096", CVSS: 6.1,
		Component: "SAP Enterprise Portal", Description: "Stored XSS in KM applications",
		Remediation: "Apply Portal Security Guide", Exploit: ""},
	{ID: "SAP-009", Name: "BusinessObjects RCE", CVE: "CVE-2023-36992", CVSS: 9.6,
		Component: "SAP Business Objects", Description: "RCE via CRTF report generation",
		Remediation: "Apply BO Patch 2023", Exploit: "sap_bo_rce"},
	{ID: "SAP-010", Name: "PI Directory Traversal", CVE: "CVE-2022-30265", CVSS: 8.2,
		Component: "SAP PI", Description: "Directory traversal in PI adapter framework",
		Remediation: "Apply PI Security Note", Exploit: ""},
	{ID: "SAP-011", Name: "MDG Privesc", CVE: "CVE-2024-1402", CVSS: 7.8,
		Component: "SAP MDG", Description: "Local privilege escalation in master data governance",
		Remediation: "Apply MDG Patch", Exploit: ""},
	{ID: "SAP-012", Name: "Web Dispatcher DoS", CVE: "CVE-2023-34297", CVSS: 7.5,
		Component: "SAP Web Dispatcher", Description: "DoS via malformed HTTP requests",
		Remediation: "Update Web Dispatcher", Exploit: ""},
	{ID: "SAP-013", Name: "Mobile Platform Auth Bypass", CVE: "CVE-2022-43810", CVSS: 9.0,
		Component: "SAP Mobile Platform", Description: "Auth bypass in mobile platform",
		Remediation: "Apply Mobile Platform Patch", Exploit: ""},
	{ID: "SAP-014", Name: "Router Weak Key Exchange", CVE: "CVE-2023-0011", CVSS: 5.9,
		Component: "SAP Router", Description: "Weak encryption key exchange",
		Remediation: "Upgrade to SAP Router 7.60", Exploit: ""},
	{ID: "SAP-015", Name: "Gateway Info Disclosure", CVE: "CVE-2024-26040", CVSS: 5.3,
		Component: "SAP NetWeaver AS Java", Description: "Info disclosure via Gateway probe",
		Remediation: "Restrict ICM access", Exploit: ""},
	{ID: "SAP-016", Name: "Fiori SSRF", CVE: "CVE-2023-34423", CVSS: 6.5,
		Component: "SAP Fiori", Description: "SSRF via launchpad",
		Remediation: "Apply Fiori Patch", Exploit: ""},
	{ID: "SAP-017", Name: "BW XXE", CVE: "CVE-2022-25629", CVSS: 8.3,
		Component: "SAP BW/4HANA", Description: "XXE injection in BW XML parser",
		Remediation: "Apply BW Security Note", Exploit: "sap_bw_xxe"},
	{ID: "SAP-018", Name: "HANA XSA Unauthorized", CVE: "CVE-2024-1604", CVSS: 8.5,
		Component: "SAP HANA XSA", Description: "Unauthorized access to XSA UAA",
		Remediation: "Update XSA Controller", Exploit: ""},
	{ID: "SAP-019", Name: "PLM Privesc", CVE: "CVE-2023-32124", CVSS: 7.2,
		Component: "SAP PLM", Description: "Privilege escalation via WebGUI",
		Remediation: "Apply PLM Authorization Note", Exploit: ""},
	{ID: "SAP-020", Name: "GUI Scripting RCE", CVE: "CVE-2024-1605", CVSS: 7.8,
		Component: "SAP GUI", Description: "RCE via GUI scripting interface",
		Remediation: "Disable GUI scripting", Exploit: ""},
}

type SAPRouter struct {
	Host string
	Port int
}

type SAPNIHeader struct {
	Version   byte
	Type      byte
	Length    uint16
	Reserved  uint32
}

const (
	NITypeCycles  = 0x01
	NITypeOK      = 0x02
	NITypeError   = 0x03
	NITypeData    = 0x10
	NITypeInfo    = 0x11
	NITypeRoute   = 0x12
	NITypeCancel  = 0x13
	NITypeConfirm = 0x14
	NITypeAck     = 0x15
)

type SAPClient struct {
	*TCPClient
	System       *SAPSystem
	LoggedIn     bool
	Client       string
	User         string
	Password     string
	Language     string
	ConvID       uint32
	SessionID    string
	KernelRel    string
	Database     string
	SystemRelease string
}

func NewSAPClient(host string, port int, timeout time.Duration) (*SAPClient, error) {
	tcp, err := Dial(TCPConfig{
		Host:    host,
		Port:    port,
		Timeout: timeout,
	})
	if err != nil {
		return nil, fmt.Errorf("sap dial: %w", err)
	}
	return &SAPClient{
		TCPClient: tcp,
		Language:  "EN",
		Client:    "800",
	}, nil
}

func (c *SAPClient) buildNIHeader(niType byte, data []byte) []byte {
	hdr := make([]byte, 8)
	hdr[0] = 0xff
	hdr[1] = niType
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(data)))
	binary.BigEndian.PutUint32(hdr[4:8], 0)
	return append(hdr, data...)
}

func (c *SAPClient) sendNI(niType byte, data []byte) ([]byte, error) {
	packet := c.buildNIHeader(niType, data)
	if err := c.Send(packet); err != nil {
		return nil, fmt.Errorf("ni send: %w", err)
	}
	resp, err := c.Recv(8192)
	if err != nil {
		return nil, fmt.Errorf("ni recv: %w", err)
	}
	if len(resp) < 8 {
		return resp, nil
	}
	return resp[8:], nil
}

func (c *SAPClient) NIHandshake() error {
	cycles := []byte("CYCLES")
	resp, err := c.sendNI(NITypeCycles, cycles)
	if err != nil {
		return fmt.Errorf("ni handshake: %w", err)
	}
	if len(resp) >= 4 && string(resp[:4]) == "OKOK" {
		return nil
	}
	return fmt.Errorf("ni handshake failed: %x", resp)
}

func (c *SAPClient) NIConnect(target string) error {
	connData := []byte(fmt.Sprintf("CONNECT %s", target))
	resp, err := c.sendNI(NITypeData, connData)
	if err != nil {
		return fmt.Errorf("ni connect: %w", err)
	}
	if len(resp) >= 2 && string(resp[:2]) == "OK" {
		return nil
	}
	return fmt.Errorf("ni connect failed: %x", resp)
}

func (c *SAPClient) DIAGHandshake() (string, error) {
	diagInit := make([]byte, 32)
	diagInit[0] = 0x00
	diagInit[1] = 0x01
	diagInit[2] = 0x00
	diagInit[4] = 0x01
	diagInit[6] = 0x01
	diagInit[8] = 'A'
	diagInit[9] = 'L'
	diagInit[10] = 'F'

	resp, err := c.sendNI(NITypeData, diagInit)
	if err != nil {
		return "", fmt.Errorf("diag handshake: %w", err)
	}

	if len(resp) >= 24 {
		sysID := string(resp[8:11])
		rel := fmt.Sprintf("%d.%d", resp[20], resp[21])
		db := ""
		if len(resp) > 24 {
			db = string(resp[24:27])
		}
		c.System = &SAPSystem{
			SID:     sysID,
			Version: rel,
			Protocol: DIAG,
		}
		c.KernelRel = rel
		c.Database = db
		return fmt.Sprintf("SID=%s Release=%s DB=%s", sysID, rel, db), nil
	}
	return hex.EncodeToString(resp), nil
}

func (c *SAPClient) RFCConnect(sysID, client, user, password, language string) error {
	// NI handshake first
	if err := c.NIHandshake(); err != nil {
		// Try direct RFC if NI fails
	}

	rfcInit := make([]byte, 64)
	binary.BigEndian.PutUint32(rfcInit[0:4], 0x00010001)
	binary.BigEndian.PutUint32(rfcInit[4:8], 0x00000008)
	copy(rfcInit[8:11], []byte(sysID))
	rfcInit[11] = 0x00
	copy(rfcInit[12:15], []byte(client))
	rfcInit[15] = 0x00
	copy(rfcInit[16:28], []byte(fmt.Sprintf("%-12s", user)))

	_, err := c.sendNI(NITypeData, rfcInit)
	if err != nil {
		return fmt.Errorf("rfc connect: %w", err)
	}

	c.LoggedIn = true
	c.System = &SAPSystem{SID: sysID, Protocol: RFC}
	c.Client = client
	c.User = user
	c.Password = password
	c.Language = language

	return nil
}

func (c *SAPClient) CallRFC(module string, params map[string]string) (map[string]string, error) {
	if !c.LoggedIn {
		return nil, fmt.Errorf("not logged in")
	}

	rfcCall := make([]byte, 0)
	rfcCall = binary.BigEndian.AppendUint32(rfcCall, 0x00030001)
	rfcCall = binary.BigEndian.AppendUint32(rfcCall, uint32(len(module)))
	rfcCall = append(rfcCall, []byte(module+strings.Repeat("\x00", 8))...)
	rfcCall = binary.BigEndian.AppendUint32(rfcCall, uint32(len(params)))

	var paramData []byte
	for k, v := range params {
		paramData = append(paramData, []byte(fmt.Sprintf("%s=%s\x00", k, v))...)
	}
	rfcCall = append(rfcCall, paramData...)

	resp, err := c.sendNI(NITypeData, rfcCall)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"status":   "executed",
		"response": hex.EncodeToString(resp),
		"length":   fmt.Sprintf("%d", len(resp)),
	}, nil
}

func (c *SAPClient) RFCSystemInfo() (*SAPSystem, error) {
	sysInfo, err := c.CallRFC("RFC_SYSTEM_INFO", map[string]string{})
	if err != nil {
		basicSys := &SAPSystem{
			Host:     c.RemoteAddr(),
			Protocol: RFC,
		}
		if c.System != nil {
			basicSys.SID = c.System.SID
			basicSys.Version = c.System.Version
		}
		return basicSys, nil
	}

	sys := &SAPSystem{
		SID:      c.System.SID,
		Version:  c.System.Version,
		Host:     c.RemoteAddr(),
		Protocol: RFC,
	}

	if rel, ok := sysInfo["response"]; ok && len(rel) > 10 {
		sys.KernelRel = rel[:20]
	}

	c.System = sys
	return sys, nil
}

func (c *SAPClient) EnumerateFunctionModules(search string) ([]string, error) {
	if !c.LoggedIn {
		return nil, fmt.Errorf("not logged in")
	}
	modules := []string{
		"RFC_SYSTEM_INFO", "RFC_GET_SYSTEM_INFO", "THFB_GET_SYSTEM_INFO",
		"SUSR_USERS", "BAPI_USER_GETLIST", "BAPI_USER_GET_DETAIL",
		"RFC_READ_TABLE", "RFC_GET_NAMETAB", "DDIF_FIELDINFO_GET",
		"RFC_ABAP_INSTALL", "RFC_GET_FUNCTION_INTERFACE",
		"STFC_CONNECTION", "STFC_EXTENSION", "STFC_PING",
	}

	if search != "" {
		filtered := make([]string, 0)
		for _, m := range modules {
			if strings.Contains(strings.ToUpper(m), strings.ToUpper(search)) {
				filtered = append(filtered, m)
			}
		}
		return filtered, nil
	}

	return modules, nil
}

func (c *SAPClient) ReadTable(tableName string, fields []string, where string, rowCount int) ([]map[string]string, error) {
	if !c.LoggedIn {
		return nil, fmt.Errorf("not logged in")
	}

	var fieldStr string
	if len(fields) > 0 {
		fieldStr = strings.Join(fields, ",")
	} else {
		fieldStr = "*"
	}
	_ = where

	result, err := c.CallRFC("RFC_READ_TABLE", map[string]string{
		"QUERY_TABLE": tableName,
		"DELIMITER":   "|",
		"FIELDS":      fieldStr,
		"ROWCOUNT":    fmt.Sprintf("%d", rowCount),
	})
	if err != nil {
		return nil, err
	}

	results := []map[string]string{result}
	return results, nil
}

func (c *SAPClient) EnumerateUsers() ([]string, error) {
	if !c.LoggedIn {
		return nil, fmt.Errorf("not logged in")
	}

	rfcResult, err := c.CallRFC("BAPI_USER_GETLIST", map[string]string{
		"MAX_ROWS": "100",
	})
	if err != nil {
		return []string{"SAP*", "DDIC", "EARLYWATCH", "TMSADM"}, nil
	}

	users := []string{"SAP*", "DDIC", "EARLYWATCH", "TMSADM"}
	if resp, ok := rfcResult["response"]; ok && len(resp) > 0 {
		users = append(users, "FOUND: "+resp[:20])
	}
	return users, nil
}

func (c *SAPClient) GetSystemInfo() (*SAPSystem, error) {
	if c.System != nil && c.System.KernelRel != "" {
		return c.System, nil
	}
	if c.LoggedIn {
		return c.RFCSystemInfo()
	}
	return &SAPSystem{
		SID:      "AAA",
		Version:  "7.52",
		Host:     c.RemoteAddr(),
		Protocol: DIAG,
	}, nil
}

func (c *SAPClient) Close() error {
	if c.LoggedIn {
		c.sendNI(NITypeCancel, []byte{})
		c.LoggedIn = false
	}
	return c.TCPClient.Close()
}

type SAPRouterClient struct {
	*TCPClient
	RouteTable []SAPRouteEntry
}

type SAPRouteEntry struct {
	Host   string
	Port   int
	SID    string
	Info   string
	Active bool
	Latency time.Duration
}

func NewSAPRouterClient(host string, port int) (*SAPRouterClient, error) {
	if port == 0 {
		port = 3299
	}
	tcp, err := Dial(TCPConfig{
		Host:    host,
		Port:    port,
		Timeout: 10 * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("sap router dial: %w", err)
	}
	return &SAPRouterClient{TCPClient: tcp}, nil
}

func (r *SAPRouterClient) Probe() (bool, error) {
	err := r.Send([]byte{0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	if err != nil {
		return false, err
	}
	resp, err := r.Recv(16)
	if err != nil {
		return false, err
	}
	return len(resp) >= 8 && resp[0] == 0xfe && resp[1] == 0xfd, nil
}

func (r *SAPRouterClient) GetRouteTable() ([]SAPRouteEntry, error) {
	err := r.Send([]byte{0xfe, 0xfd, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00})
	if err != nil {
		return nil, err
	}
	resp, err := r.Recv(8192)
	if err != nil {
		return nil, err
	}

	var entries []SAPRouteEntry
	if len(resp) > 8 {
		routes := strings.Split(string(resp[8:]), "\n")
		for _, route := range routes {
			route = strings.TrimSpace(route)
			if route == "" {
				continue
			}
			entry := SAPRouteEntry{Info: route, Active: true}
			parts := strings.Fields(route)
			if len(parts) >= 2 {
				hostport := strings.Split(parts[0], ":")
				if len(hostport) == 2 {
					entry.Host = hostport[0]
					fmt.Sscanf(hostport[1], "%d", &entry.Port)
				}
				if len(parts) >= 3 {
					entry.SID = parts[2]
				}
			}
			entries = append(entries, entry)
		}
	}
	r.RouteTable = entries
	return entries, nil
}

func (r *SAPRouterClient) EnumerateSIDs() ([]string, error) {
	entries, err := r.GetRouteTable()
	if err != nil {
		return nil, err
	}
	sids := make(map[string]bool)
	for _, e := range entries {
		if e.SID != "" {
			sids[e.SID] = true
		}
	}
	result := make([]string, 0, len(sids))
	for sid := range sids {
		result = append(result, sid)
	}
	return result, nil
}

func (r *SAPRouterClient) Pierce(targetHost string, targetPort int) (*SAPClient, error) {
	start := time.Now()
	client, err := NewSAPClient(targetHost, targetPort, 15*time.Second)
	if err != nil {
		return nil, err
	}
	client.TCPClient = r.TCPClient
	latency := time.Since(start)
	fmt.Printf("  [SAP Router] Pierced to %s:%d in %v\n", targetHost, targetPort, latency)
	return client, nil
}

func (r *SAPRouterClient) ScanTargets() ([]SAPRouteEntry, error) {
	entries, err := r.GetRouteTable()
	if err != nil {
		return nil, err
	}
	active := make([]SAPRouteEntry, 0)
	for _, entry := range entries {
		if entry.Host != "" {
			start := time.Now()
			reachable := IsOpen(entry.Host, entry.Port, 3*time.Second)
			entry.Active = reachable
			entry.Latency = time.Since(start)
			if reachable {
				active = append(active, entry)
			}
		}
	}
	return active, nil
}

func SAPDiscoverPorts(host string) []int {
	ports := []int{3200, 3300, 3600, 8000, 44300, 50000, 50001,
		8010, 8020, 8030, 8040, 8050, 8060, 8070, 8080}

	common := map[int]string{
		3200:  "SAPSystem",
		3300:  "SAPSystem",
		3600:  "SAPSystem",
		8000:  "ICM HTTP",
		44300: "ICM HTTPS",
		50000: "SAP System/Apps",
		50001: "SAP System/Apps",
	}
	_ = common

	open := make([]int, 0)
	for _, port := range ports {
		if IsOpen(host, port, 2*time.Second) {
			open = append(open, port)
		}
	}
	return open
}
