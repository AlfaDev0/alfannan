package protocols

import (
	"testing"
)

func TestISO8583BuildAndHasField(t *testing.T) {
	msg := BuildISO8583("0100", map[int]string{
		2:  "4111111111111111",
		3:  "001000",
		4:  "000000010000",
		7:  "0602150405",
		11: "000001",
	})
	if msg.MTI != "0100" {
		t.Errorf("expected MTI 0100, got %s", msg.MTI)
	}
	if msg.GetField(2) != "4111111111111111" {
		t.Errorf("expected field 2, got %s", msg.GetField(2))
	}
	if msg.GetField(99) != "" {
		t.Errorf("expected empty for unset field")
	}
}

func TestISO8583EncodeDecodeRoundtrip(t *testing.T) {
	original := BuildISO8583("0200", map[int]string{
		2:  "5500000000000004",
		4:  "000000005000",
		7:  "0602150405",
		11: "000002",
		12: "150405",
		13: "0602",
		18: "6011",
		22: "021",
		41: "ATM00001",
		42: "MERCH001        ",  // fixed len 15: pad with spaces
		49: "840",
	})

	data, err := original.Encode()
	if err != nil {
		t.Fatalf("encode failed: %v", err)
	}

	decoded, err := DecodeISO8583(data)
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}

	if decoded.MTI != original.MTI {
		t.Errorf("MTI mismatch: %s vs %s", decoded.MTI, original.MTI)
	}

	// Verify all expected fields are present in decoded message
	for _, f := range []int{2, 4, 7, 11, 12, 13, 18, 22, 41, 42, 49} {
		if !decoded.HasField(f) {
			t.Errorf("expected decoded field %d to be present", f)
		}
	}

	// Variable-length fields (llvar) should match exactly
	if decoded.GetField(2) != "5500000000000004" {
		t.Errorf("field 2 mismatch: got %q", decoded.GetField(2))
	}
}

func TestISO8583HasField(t *testing.T) {
	msg := BuildISO8583("0100", map[int]string{
		4: "000000010000",
	})

	data, err := msg.Encode()
	if err != nil {
		t.Fatalf("encode failed: %v", err)
	}

	decoded, err := DecodeISO8583(data)
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}

	if !decoded.HasField(4) {
		t.Error("expected field 4 to be set")
	}
	if decoded.HasField(5) {
		t.Error("expected field 5 to not be set")
	}
	if decoded.HasField(0) {
		t.Error("field 0 should be invalid")
	}
	if decoded.HasField(129) {
		t.Error("field 129 should be invalid")
	}
}

func TestISO8583DecodeShortData(t *testing.T) {
	_, err := DecodeISO8583([]byte{0x01, 0x02})
	if err == nil {
		t.Error("expected error for short data")
	}
}

func TestISO8583NetworkManagementEcho(t *testing.T) {
	msg := BuildISO8583("0800", map[int]string{
		7:  "0602150405",
		11: "000001",
		70: "001",
	})
	if msg.MTI != "0800" {
		t.Errorf("expected MTI 0800, got %s", msg.MTI)
	}
	if msg.GetField(70) != "001" {
		t.Errorf("expected field 70, got %s", msg.GetField(70))
	}
}

func TestISO8583SignOn(t *testing.T) {
	msg := BuildISO8583("0800", map[int]string{
		7:  "0602150405",
		11: "000001",
		70: "201",
	})
	if msg.GetField(70) != "201" {
		t.Errorf("expected SignOn code 201, got %s", msg.GetField(70))
	}
}

func TestGenerateISOMutations(t *testing.T) {
	base := BuildISO8583("0100", map[int]string{
		2: "4111111111111111",
		4: "000000010000",
	})
	mutations := GenerateISOMutations(base)
	if len(mutations) == 0 {
		t.Fatal("expected at least one mutation")
	}

	hasInvalidMTI := false
	for _, m := range mutations {
		if m.MTI == "XXXX" {
			hasInvalidMTI = true
			break
		}
	}
	if !hasInvalidMTI {
		t.Error("expected at least one invalid MTI mutation")
	}

	hasOverflowField := false
	for _, m := range mutations {
		if len(m.GetField(4)) > 12 {
			hasOverflowField = true
			break
		}
	}
	if !hasOverflowField {
		t.Error("expected at least one overflow field mutation")
	}
}

func TestISOSchemeConstants(t *testing.T) {
	if ISOVISA != "VISA" {
		t.Errorf("unexpected VISA constant: %s", ISOVISA)
	}
	if ISOMastercard != "MASTERCARD" {
		t.Errorf("unexpected MASTERCARD constant: %s", ISOMastercard)
	}
	if ISOAmex != "AMEX" {
		t.Errorf("unexpected AMEX constant: %s", ISOAmex)
	}
	if ISOInterac != "INTERAC" {
		t.Errorf("unexpected INTERAC constant: %s", ISOInterac)
	}
	if ISOGeneric != "GENERIC" {
		t.Errorf("unexpected GENERIC constant: %s", ISOGeneric)
	}
}

func TestISO8583MTIDescriptions(t *testing.T) {
	tests := []struct {
		mti string
		desc string
	}{
		{"0100", "Authorization Request"},
		{"0110", "Authorization Response"},
		{"0200", "Financial Transaction Request"},
		{"0400", "Reversal Request"},
		{"0800", "Network Management Request (Echo/Sign-on/Sign-off)"},
	}
	for _, tc := range tests {
		desc, ok := ISO8583MTI[tc.mti]
		if !ok {
			t.Errorf("MTI %s not found in map", tc.mti)
			continue
		}
		if desc != tc.desc {
			t.Errorf("MTI %s: expected %q, got %q", tc.mti, tc.desc, desc)
		}
	}
}

func TestATMNDCCommands(t *testing.T) {
	if len(NDCCommands) == 0 {
		t.Fatal("NDCCommands should not be empty")
	}

	criticalCount := 0
	for _, cmd := range NDCCommands {
		if cmd.Code == "" {
			t.Error("found NDCCommand with empty Code")
		}
		if cmd.IsCritical {
			criticalCount++
		}
	}
	if criticalCount == 0 {
		t.Error("expected at least one critical NDC command")
	}
}

func TestATMModels(t *testing.T) {
	if len(ATMModels) == 0 {
		t.Fatal("ATMModels should not be empty")
	}

	for _, m := range ATMModels {
		if m.Vendor == "" {
			t.Errorf("model %s has empty Vendor", m.Model)
		}
		if m.Port == 0 {
			t.Errorf("model %s has zero Port", m.Model)
		}
		if m.MaxDispense <= 0 {
			t.Errorf("model %s has invalid MaxDispense", m.Model)
		}
	}
}

func TestATMJackpottingVectors(t *testing.T) {
	if len(JackpottingVectors) == 0 {
		t.Fatal("JackpottingVectors should not be empty")
	}

	for _, v := range JackpottingVectors {
		if v.Name == "" {
			t.Error("found JackpottingVector with empty Name")
		}
		if v.Risk == "" {
			t.Errorf("vector %q has empty Risk", v.Name)
		}
		if len(v.Commands) == 0 {
			t.Errorf("vector %q has no commands", v.Name)
		}
	}
}

func TestATMStateInit(t *testing.T) {
	state := &ATMState{
		Cassettes: [4]CassetteState{
			{Denomination: 100, MaxCapacity: 2000, Enabled: true, Type: "Bills"},
		},
	}
	if !state.Cassettes[0].Enabled {
		t.Error("expected first cassette to be enabled")
	}
	if state.Cassettes[0].Denomination != 100 {
		t.Errorf("expected denomination 100, got %d", state.Cassettes[0].Denomination)
	}
}

func TestATMClientCreationNoDial(t *testing.T) {
	c := &ATMClient{
		Protocol: NDC,
		State: &ATMState{
			Cassettes: [4]CassetteState{
				{Denomination: 100, MaxCapacity: 2000, Enabled: true, Type: "Bills"},
				{Denomination: 50, MaxCapacity: 2000, Enabled: true, Type: "Bills"},
			},
		},
	}
	if c.Protocol != NDC {
		t.Errorf("expected NDC protocol, got %s", c.Protocol)
	}
	if !c.State.Cassettes[0].Enabled {
		t.Error("expected first cassette enabled")
	}
	if c.State.Cassettes[1].Denomination != 50 {
		t.Errorf("expected denomination 50, got %d", c.State.Cassettes[1].Denomination)
	}
}

func TestATMManagementState(t *testing.T) {
	c := &ATMClient{
		Protocol: NDC,
		State:    &ATMState{},
	}
	if c.State.LoggedOn {
		t.Error("should start logged off")
	}
	if c.State.MaintenanceMode {
		t.Error("should start not in maintenance")
	}
	if c.State.TotalDispensed != 0 {
		t.Errorf("expected 0 dispensed, got %d", c.State.TotalDispensed)
	}
}

func TestSAPVulnerabilities(t *testing.T) {
	if len(SAPVulnerabilities) == 0 {
		t.Fatal("SAPVulnerabilities should not be empty")
	}

	for _, v := range SAPVulnerabilities {
		if v.ID == "" {
			t.Error("found SAPVulnerability with empty ID")
		}
		if v.Name == "" {
			t.Errorf("vulnerability %s has empty Name", v.ID)
		}
		if v.CVE == "" {
			t.Errorf("vulnerability %s has empty CVE", v.ID)
		}
	}
}

func TestSAPProtocolConstants(t *testing.T) {
	if DIAG != "DIAG" {
		t.Errorf("unexpected DIAG: %s", DIAG)
	}
	if RFC != "RFC" {
		t.Errorf("unexpected RFC: %s", RFC)
	}
	if SAPHTTP != "SAP_HTTP" {
		t.Errorf("unexpected SAP_HTTP: %s", SAPHTTP)
	}
}

func TestOracleDefaultCreds(t *testing.T) {
	if len(OracleDefaultCreds) == 0 {
		t.Fatal("OracleDefaultCreds should not be empty")
	}

	for _, cred := range OracleDefaultCreds {
		if cred.Username == "" {
			t.Error("found OracleCredential with empty Username")
		}
		if !cred.IsDefault {
			t.Errorf("credential %s should be marked default", cred.Username)
		}
	}

	foundSys := false
	for _, cred := range OracleDefaultCreds {
		if cred.Username == "SYS" && cred.Role == "SYSDBA" {
			foundSys = true
			break
		}
	}
	if !foundSys {
		t.Error("expected SYS/SYSDBA in default creds")
	}
}

func TestParseTNSVersionString(t *testing.T) {
	tests := []struct {
		input string
		want  int
	}{
		{"12.1.0", 120100},
		{"19.0.0", 190000},
		{"21.0.0", 210000},
	}
	for _, tc := range tests {
		got := ParseTNSVersionString(tc.input)
		if got != tc.want {
			t.Errorf("ParseTNSVersionString(%q) = %d, want %d", tc.input, got, tc.want)
		}
	}
}

func TestOracleProtocolConstants(t *testing.T) {
	if TNS != "TNS" {
		t.Errorf("unexpected TNS: %s", TNS)
	}
	if OracleNet != "OracleNet" {
		t.Errorf("unexpected OracleNet: %s", OracleNet)
	}
	if ORAHTTP != "ORA_HTTP" {
		t.Errorf("unexpected ORA_HTTP: %s", ORAHTTP)
	}
}

func TestHSMKeyTypes(t *testing.T) {
	if KeyTDES != "TDES" {
		t.Errorf("unexpected KeyTDES: %s", KeyTDES)
	}
	if KeyAES != "AES" {
		t.Errorf("unexpected KeyAES: %s", KeyAES)
	}
	if KeyRSA != "RSA" {
		t.Errorf("unexpected KeyRSA: %s", KeyRSA)
	}
	if KeyLMK != "LMK" {
		t.Errorf("unexpected KeyLMK: %s", KeyLMK)
	}
}

func TestHSMCommands(t *testing.T) {
	if len(HSMCommands) == 0 {
		t.Fatal("HSMCommands should not be empty")
	}

	for _, cmd := range HSMCommands {
		if cmd.Code == "" {
			t.Error("found HSMCommand with empty Code")
		}
	}
}

func TestHSMThalesChecksum(t *testing.T) {
	c := &HSMClient{Protocol: Thales}
	got := c.thalesChecksum("HELLO")
	if got == "" {
		t.Error("expected non-empty checksum")
	}
	if len(got) != 2 {
		t.Errorf("expected 2-char checksum, got %q", got)
	}
}

func TestHSMFormatCommand(t *testing.T) {
	tests := []struct {
		protocol HSMProtocol
		cmd      string
	}{
		{Thales, "E"},
		{PKCS11, "E"},
		{Utimaco, "E"},
		{Futurex, "E"},
		{IBM, "E"},
	}
	for _, tc := range tests {
		c := &HSMClient{Protocol: tc.protocol}
		result := c.formatCommand(tc.cmd)
		if result == "" {
			t.Errorf("formatCommand returned empty for protocol %s", tc.protocol)
		}
	}
}

func TestHSMModels(t *testing.T) {
	if len(HSMModels) == 0 {
		t.Fatal("HSMModels should not be empty")
	}
	for _, m := range HSMModels {
		if m.Vendor == "" {
			t.Errorf("model %s has empty Vendor", m.Model)
		}
		if m.Port == 0 {
			t.Errorf("model %s has zero Port", m.Model)
		}
	}
}

func TestLDAPBERInteger(t *testing.T) {
	c := &LDAPClient{}
	result := c.buildBERInteger(3)
	if len(result) == 0 {
		t.Fatal("expected non-empty BER integer")
	}
	if result[0] != 0x02 {
		t.Errorf("expected tag 0x02, got 0x%02x", result[0])
	}
}

func TestLDAPBEROctetString(t *testing.T) {
	c := &LDAPClient{}
	result := c.buildBEROctetString("test")
	if len(result) == 0 {
		t.Fatal("expected non-empty BER octet string")
	}
	if result[0] != 0x04 {
		t.Errorf("expected tag 0x04, got 0x%02x", result[0])
	}
}

func TestLDAPBERBoolean(t *testing.T) {
	c := &LDAPClient{}
	trueVal := c.buildBERBoolean(true)
	if len(trueVal) < 3 || trueVal[2] != 0xFF {
		t.Errorf("expected true (0xFF), got 0x%02x", trueVal[2])
	}
	falseVal := c.buildBERBoolean(false)
	if len(falseVal) < 3 || falseVal[2] != 0x00 {
		t.Errorf("expected false (0x00), got 0x%02x", falseVal[2])
	}
}

func TestLDAPBERContextSpecific(t *testing.T) {
	c := &LDAPClient{}
	result := c.buildBERContextSpecific(3, []byte("hello"))
	if len(result) == 0 {
		t.Fatal("expected non-empty BER context-specific")
	}
}

func TestLDAPBERSequence(t *testing.T) {
	c := &LDAPClient{}
	result := c.buildBERSequence(0x30, []byte{0x02, 0x01, 0x03})
	if len(result) == 0 {
		t.Fatal("expected non-empty BER sequence")
	}
	if result[0] != 0x30 {
		t.Errorf("expected constructed tag 0x30, got 0x%02x", result[0])
	}
}

func TestLDAPEncodeFilter(t *testing.T) {
	c := &LDAPClient{}
	filter := c.encodeFilter("(objectClass=*)")
	if len(filter) == 0 {
		t.Fatal("expected non-empty filter encoding")
	}

	complex := c.encodeFilter("(&(objectClass=user)(uid=test))")
	if len(complex) == 0 {
		t.Fatal("expected non-empty complex filter encoding")
	}
}



func TestATMProtocolConstants(t *testing.T) {
	if NDC != "NDC" {
		t.Errorf("unexpected NDC: %s", NDC)
	}
	if DDC != "DDC" {
		t.Errorf("unexpected DDC: %s", DDC)
	}
	if D912 != "D912" {
		t.Errorf("unexpected D912: %s", D912)
	}
	if Diebold != "DIEBOLD" {
		t.Errorf("unexpected Diebold: %s", Diebold)
	}
}

func TestDDCWindowTypes(t *testing.T) {
	if DDCStatus != "STATUS" {
		t.Errorf("unexpected DDCStatus: %s", DDCStatus)
	}
	if DDCWithdraw != "WITHDRAW" {
		t.Errorf("unexpected DDCWithdraw: %s", DDCWithdraw)
	}
	if DDCDiagnostic != "DIAG" {
		t.Errorf("unexpected DDCDiagnostic: %s", DDCDiagnostic)
	}
}

func TestISO8583SetField(t *testing.T) {
	msg := &ISO8583Message{}
	msg.SetField(2, "4111111111111111")
	if msg.Fields == nil {
		t.Fatal("Fields should not be nil after SetField")
	}
	if msg.Fields[2] != "4111111111111111" {
		t.Errorf("expected field 2, got %s", msg.Fields[2])
	}
}

func TestISO8583VendorFields(t *testing.T) {
	msgVisa := BuildISO8583("0100", map[int]string{
		56: "test",
		90: "original",
	})
	SetVendorFields(msgVisa, "VISA")
	if msgVisa.Fields == nil {
		t.Fatal("Fields should not be nil")
	}

	msgMc := BuildISO8583("0100", map[int]string{
		56: "test",
		90: "original",
	})
	SetVendorFields(msgMc, "MC")
	if msgMc.Fields == nil {
		t.Fatal("Fields should not be nil")
	}
}

func TestISO8583String(t *testing.T) {
	msg := BuildISO8583("0100", map[int]string{
		2: "4111111111111111",
	})
	s := msg.String()
	if len(s) == 0 {
		t.Error("expected non-empty string representation")
	}
}



func TestOracleTNSHeaderLen(t *testing.T) {
	if TNSHeaderLen != 8 {
		t.Errorf("expected TNSHeaderLen 8, got %d", TNSHeaderLen)
	}
}

func TestOracleTNSPacketTypes(t *testing.T) {
	if TNSPktConnect != 0x01 {
		t.Errorf("expected TNSPktConnect 0x01, got 0x%02x", TNSPktConnect)
	}
	if TNSPktAccept != 0x02 {
		t.Errorf("expected TNSPktAccept 0x02, got 0x%02x", TNSPktAccept)
	}
	if TNSPktData != 0x06 {
		t.Errorf("expected TNSPktData 0x06, got 0x%02x", TNSPktData)
	}
}

func TestSAPNIHeaderTypes(t *testing.T) {
	if NITypeCycles != 0x01 {
		t.Errorf("expected NITypeCycles 0x01, got 0x%02x", NITypeCycles)
	}
	if NITypeData != 0x10 {
		t.Errorf("expected NITypeData 0x10, got 0x%02x", NITypeData)
	}
	if NITypeCancel != 0x13 {
		t.Errorf("expected NITypeCancel 0x13, got 0x%02x", NITypeCancel)
	}
}
