package core

import (
	"fmt"
	"time"

	"alfannan/framework"
	"alfannan/protocols"
)

func RegisterProtocolModules() {
	reg := framework.GlobalRegistry

	iso8583Mod := framework.NewBaseModule(framework.ModuleInfo{
		ID:          "protocols/iso8583",
		Name:        "ISO 8583 Protocol Client",
		Version:     "1.0",
		Author:      "Al-Wahsh-Lab",
		Description: "ISO 8583 financial messaging over TCP — authorization, financial, reversal, network management + fuzzing",
		Type:        framework.TypeBanking,
		Tags:        []string{"banking", "iso8583", "atm", "pos", "financial"},
	})
	reg.Register(iso8583Mod)

	sapMod := framework.NewBaseModule(framework.ModuleInfo{
		ID:          "protocols/sap",
		Name:        "SAP RFC/DIAG Protocol Client",
		Version:     "1.0",
		Author:      "Al-Wahsh-Lab",
		Description: "SAP Router piercing, RFC function call, DIAG banner grab, system enumeration, 20 CVE exploits",
		Type:        framework.TypeBanking,
		Tags:        []string{"sap", "erp", "rfc", "diag", "router"},
	})
	reg.Register(sapMod)

	oracleMod := framework.NewBaseModule(framework.ModuleInfo{
		ID:          "protocols/oracle",
		Name:        "Oracle TNS Protocol Client",
		Version:     "1.0",
		Author:      "Al-Wahsh-Lab",
		Description: "Oracle TNS listener probe, SID enumeration, version detection, default credentials, direct TCP connect",
		Type:        framework.TypeBanking,
		Tags:        []string{"oracle", "database", "tns", "sid"},
	})
	reg.Register(oracleMod)

	atmMod := framework.NewBaseModule(framework.ModuleInfo{
		ID:          "protocols/atm",
		Name:        "ATM NDC/DDC Protocol Client",
		Version:     "1.0",
		Author:      "Al-Wahsh-Lab",
		Description: "ATM Diebold Nixdorf NDC/NCR DDC protocol — jackpotting vectors, dispenser control, status, maintenance, 10 models",
		Type:        framework.TypeBanking,
		Tags:        []string{"atm", "ndc", "ddc", "jackpotting", "diebold", "ncr"},
	})
	reg.Register(atmMod)

	hsmMod := framework.NewBaseModule(framework.ModuleInfo{
		ID:          "protocols/hsm",
		Name:        "HSM Protocol Client",
		Version:     "1.0",
		Author:      "Al-Wahsh-Lab",
		Description: "HSM PKCS#11/Thales/Utimaco — PIN block generation, PVV/CVV, ARQC, DUKPT, key management, 10 models",
		Type:        framework.TypeBanking,
		Tags:        []string{"hsm", "pkcs11", "thales", "utimaco", "pin", "keymgmt"},
	})
	reg.Register(hsmMod)

	ldapMod := framework.NewBaseModule(framework.ModuleInfo{
		ID:          "protocols/ldap",
		Name:        "LDAP/AD Protocol Client",
		Version:     "1.0",
		Author:      "Al-Wahsh-Lab",
		Description: "Raw LDAP bind/search/enumerate — AD user/computer/group enumeration, delegation finding, domain policy",
		Type:        framework.TypeAD,
		Tags:        []string{"ldap", "active-directory", "enumeration", "ad"},
	})
	reg.Register(ldapMod)

	fmt.Printf("  %sProtocols:   6 banking/AD protocol modules registered%s\n", BrightBlack, Reset)
}

func init() {
	if framework.GlobalRegistry.Count() == 0 {
		RegisterProtocolModules()
	}
}

var (
	_ = protocols.NewISO8583Client
	_ = protocols.ISO8583Message{}
	_ = time.Now
	_ = fmt.Sprintf
)
