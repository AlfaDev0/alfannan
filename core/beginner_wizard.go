package core

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

type WizardSession struct {
	Target         string
	ScanType       string
	Modules        []string
	BankingType    string
	BankingModules []string
	AuthCookie     string
	AuthHeader     string
	OutputFormat   string
	OutputDir      string
	Threads        int
	Proxy          string
	IsBanking      bool
	IsMobile       bool
	Language       string
}

const (
	WIZ_SEP = "═══════════════════════════════════"
)

func RunWizard() {
	w := &WizardSession{
		Language:     "ar",
		Threads:      50,
		OutputFormat: "html",
		OutputDir:    "Alfannan_Reports",
	}
	w.showWizardBanner()
	w.stepWelcome()
}

func (w *WizardSession) showWizardBanner() {
	fmt.Print(Reset)
	fmt.Println("  " + RedTeam["gold"] + "╔══════════════════════════════════════════════╗" + Reset)
	fmt.Println("  " + RedTeam["gold"] + "║      " + White + "★★★★  " + RedTeam["blood"] + "Al-Fannan  " + White + "★★★★" + RedTeam["gold"] + "     ║" + Reset)
	fmt.Println("  " + RedTeam["gold"] + "║  " + RedTeam["crimson"] + "★★★★  " + White + "اختراق الأنظمة المصرفية  " + RedTeam["blood"] + "★★★★" + RedTeam["gold"] + "    ║" + Reset)
	fmt.Println("  " + RedTeam["gold"] + "╚══════════════════════════════════════════════╝" + Reset)
	fmt.Println("  " + Bold + White + "الدليل التفاعلي للمبتدئين" + Reset)
	fmt.Println()
}

func (w *WizardSession) l(msgAr, msgEn string) string {
	if w.Language == "ar" {
		return msgAr
	}
	return msgEn
}

func (w *WizardSession) fln(s string) {
	fmt.Println("  " + s + Reset)
}

func (w *WizardSession) fp(s string) {
	fmt.Print("  " + s + Reset)
}

func (w *WizardSession) sep() {
	fmt.Println("  " + Bold + Cyan + WIZ_SEP + Reset)
}

func (w *WizardSession) bullet(text string) {
	fmt.Println("  " + RedTeam["gold"] + "◆" + Reset + " " + text)
}

func (w *WizardSession) option(num, label, desc string) {
	fmt.Println("  " + RedTeam["gold"] + "[" + num + "]" + Reset + " " + label)
	if desc != "" {
		fmt.Println("     " + BrightBlack + desc + Reset)
	}
}

func (w *WizardSession) read(label string) string {
	reader := bufio.NewReader(os.Stdin)
	fmt.Print("\n  " + Bold + RedTeam["gold"] + "╰─►" + Reset + " " + BrightBlack + label + ": " + Reset)
	text, _ := reader.ReadString('\n')
	return strings.TrimSpace(text)
}

func (w *WizardSession) stepWelcome() {
	fmt.Println("  " + Bold + RedTeam["gold"] + "مرحباً بك في ألفنان - الدليل التفاعلي" + Reset)
	fmt.Println()
	w.fln(w.l( "هذا الدليل سيساعدك خطوة بخطوة في:",
		"This guide will help you step by step:"))
	w.fln(BrightBlack + "• " + w.l( "فحص المواقع والتطبيقات", "Scan websites and applications"))
	w.fln(BrightBlack + "• " + w.l( "اختبار الأنظمة المصرفية", "Test banking systems"))
	w.fln(BrightBlack + "• " + w.l( "اكتشاف الثغرات الأمنية", "Discover security vulnerabilities"))
	w.fln(BrightBlack + "• " + w.l( "إعداد التقارير الاحترافية", "Generate professional reports"))
	fmt.Println()

	w.bullet(w.l( "اختر اللغة", "Choose language"))
	w.option("1", "العربية (Arabic)", "")
	w.option("2", "English", "")
	w.option("3", w.l( "فتح الكونسول التفاعلي", "Open Beginner Console directly"), "")

	choice := w.read(w.l( "اختر", "Choose"))
	if choice == "2" {
		w.Language = "en"
	}
	if choice == "3" {
		fmt.Println()
		w.fln(w.l( "جاري فتح الكونسول التفاعلي للمبتدئين...", "Opening Beginner Console..."))
		fmt.Println()
		bc := NewBeginnerConsole(w.Language)
		bc.Run()
		return
	}

	w.stepAskSkillLevel()
}

func (w *WizardSession) stepAskSkillLevel() {
	w.sep()
	w.bullet(w.l( "ما هو مستواك في الاختراق؟", "What is your skill level?"))
	fmt.Println()
	w.option("1", w.l( "مبتدئ - أريد شرحاً خطوة بخطوة", "Beginner - I need step-by-step guidance"), w.l( "فحص آمن وبطيء مع شرح النتائج", "Safe and slow scan with explanations"))
	w.option("2", w.l( "متوسط - لدي خبرة", "Intermediate - I have experience"), w.l( "فحص شامل مع أغلب الوحدات", "Comprehensive scan with most modules"))
	w.option("3", w.l( "متقدم / محترف", "Expert / Professional"), w.l( "فحص كامل مع استغلال الثغرات والتخفي", "Full scan with exploitation and evasion"))
	fmt.Println()

	skillChoice := w.read(w.l( "اختر [1-3]", "Choose [1-3]"))
	switch skillChoice {
	case "2":
		GlobalProfile.SkillLevel = SkillIntermediate
	case "3":
		GlobalProfile.SkillLevel = SkillExpert
	default:
		GlobalProfile.SkillLevel = SkillBeginner
	}
	GlobalProfile.Language = w.Language
	GlobalProfile.Save(ProfileConfigPath())

	fmt.Println()
	w.fln(SkillLevelBanner(GlobalProfile.SkillLevel, w.Language))
	fmt.Println()

	w.stepAskName()
}

func (w *WizardSession) stepAskName() {
	w.sep()
	w.bullet(w.l( "ما اسمك؟ (يمكنك تركه فارغاً)", "What is your name? (leave empty to skip)"))
	fmt.Println()

	name := w.read(w.l( "الاسم", "Name"))
	if name != "" {
		GlobalProfile.Name = name
		GlobalProfile.Save(ProfileConfigPath())
	}
	w.stepAskVulns()
}

func (w *WizardSession) stepAskVulns() {
	w.sep()
	w.bullet(w.l("اختيار الثغرات المستهدفة", "Select Target Vulnerabilities"))
	fmt.Println()

	level := GlobalProfile.GetSkillLevel()
	availVulns := VulnsForLevel(level)

	if level == SkillBeginner {
		w.fln(w.l(
			"كمبتدئ، سيتم فحص الثغرات الأساسية تلقائياً. يمكنك إضافة ثغرات مخصصة لاحقاً.",
			"As a beginner, basic vulnerabilities will be scanned automatically. You can add custom ones later."))
		fmt.Println()
		w.stepAskTarget()
		return
	}

	w.fln(w.l(
		"يمكنك اختيار ثغرات محددة للفحص. اكتب معرف الثغرة أو اسم الثغرة المخصص.",
		"You can select specific vulnerabilities to scan. Type the vulnerability ID or a custom name."))
	w.fln(w.l(
		"اترك فارغاً واستمر لفحص كل الثغرات.",
		"Leave empty and continue to scan ALL vulnerabilities."))
	fmt.Println()

	if w.Language == "ar" {
		fmt.Printf("  %sالثغرات المتاحة لمستواك:%s\n", Bold+Cyan, Reset)
	} else {
		fmt.Printf("  %sAvailable vulnerabilities for your level:%s\n", Bold+Cyan, Reset)
	}

	catMap := make(map[string][]VulnEntry)
	for _, v := range availVulns {
		catName := ""
		for _, cat := range VulnCatalog {
			for _, cv := range cat.Vulnerabilities {
				if cv.ID == v.ID {
					if w.Language == "ar" {
						catName = cat.NameAr
					} else {
						catName = cat.Name
					}
					break
				}
			}
			if catName != "" {
				break
			}
		}
		catMap[catName] = append(catMap[catName], v)
	}

	for catName, vulns := range catMap {
		fmt.Printf("  %s%s:%s\n", Bold+Yellow, catName, Reset)
		for _, v := range vulns {
			vname := v.Name
			if w.Language == "ar" && v.NameAr != "" {
				vname = v.NameAr
			}
			severityColor := Green
			switch v.Severity {
			case "high":
				severityColor = Yellow
			case "critical":
				severityColor = Red
			}
			fmt.Printf("    %s%s%s  %s(%s)%s  - %s\n",
				Cyan, v.ID, Reset,
				severityColor, v.Severity, Reset,
				vname)
		}
	}

	fmt.Println()

	var selectedVulns []string
	for {
		input := w.read(w.l("معرف الثغرة (تم=انتهاء)", "Vuln ID (done=finish)"))
		input = strings.TrimSpace(input)
		if input == "" {
			continue
		}
		lower := strings.ToLower(input)
		if lower == "done" || lower == "تم" {
			break
		}
		if lower == "all" || lower == "الكل" {
			selectedVulns = nil
			GlobalProfile.ScanAllVulns = true
			GlobalProfile.SelectedVulns = nil
			GlobalProfile.Save(ProfileConfigPath())
			w.fln(w.l("سيتم فحص جميع الثغرات!", "Will scan ALL vulnerabilities!"))
			w.stepAskTarget()
			return
		}
		if v := FindVulnByID(input); v != nil {
			already := false
			for _, s := range selectedVulns {
				if s == v.ID {
					already = true
					break
				}
			}
			if !already {
				selectedVulns = append(selectedVulns, v.ID)
				var vname string
				if w.Language == "ar" && v.NameAr != "" {
					vname = v.NameAr
				} else {
					vname = v.Name
				}
				w.fln(fmt.Sprintf("  %s✓ %s%s", Green, vname, Reset))
			} else {
				w.fln(fmt.Sprintf("  %s%s موجودة مسبقاً%s", Yellow, input, Reset))
			}
		} else {
			GlobalProfile.AddCustomVuln(input)
			w.fln(fmt.Sprintf("  %s%s: تمت إضافة ثغرة مخصصة%s", Yellow, input, Reset))
			selectedVulns = append(selectedVulns, input)
		}
	}

	if len(selectedVulns) > 0 {
		GlobalProfile.SetSelectedVulns(selectedVulns)
	}
	GlobalProfile.Save(ProfileConfigPath())

	fmt.Println()
	w.fln(fmt.Sprintf("  %s✓ %s%s", Green,
		w.l("تم اختيار الثغرات", "Vulnerabilities selected")+": "+GlobalProfile.VulnSummary(w.Language), Reset))
	fmt.Println()

	w.stepAskTarget()
}

func (w *WizardSession) stepAskTarget() {
	w.sep()
	w.bullet(w.l( "ما هو هدفك؟", "What is your target?"))
	w.fln(BrightBlack + w.l( "أدخل رابط الموقع أو عنوان IP:", "Enter website URL or IP address:"))

	target := w.read(w.l( "Target", "Target"))
	if target == "" {
		w.bullet(w.l( "الرجاء إدخال هدف صحيح", "Please enter a valid target"))
		w.stepAskTarget()
		return
	}
	w.Target = target
	w.stepAskScanType()
}

func (w *WizardSession) stepAskScanType() {
	w.sep()
	w.bullet(w.l( "نوع الفحص", "Scan Type"))
	w.option("1", w.l( "فحص سريع (دقائق)", "Quick Scan (minutes)"), "")
	w.option("2", w.l( "فحص عميق (شامل)", "Deep Scan (thorough)"), "")
	w.option("3", w.l( "فحص استغلال ثغرات (AutoPwn)", "Auto Exploit (AutoPwn)"), "")
	w.option("4", w.l( "فحص مخصص (تختار الوحدات)", "Custom (choose modules)"), "")
	fmt.Println()

	choice := w.read(w.l( "اختر [1-4]", "Choose [1-4]"))
	switch choice {
	case "2":
		w.ScanType = "deep"
	case "3":
		w.ScanType = "autopwn"
	case "4":
		w.ScanType = "custom"
		w.stepAskModules()
		return
	default:
		w.ScanType = "quick"
	}

	if w.isWebTarget() {
		w.stepAskIsBanking()
	} else {
		w.stepAskReview()
	}
}

func (w *WizardSession) isWebTarget() bool {
	t := strings.ToLower(w.Target)
	return strings.Contains(t, ".com") || strings.Contains(t, ".net") ||
		strings.Contains(t, ".org") || strings.Contains(t, ".io") ||
		strings.Contains(t, "http") || strings.Contains(t, ".gov") ||
		strings.Contains(t, ".bank") || strings.Contains(t, ".finance")
}

func (w *WizardSession) stepAskIsBanking() {
	w.sep()
	w.bullet(w.l( "هل هذا الموقع مصرفي؟", "Is this a banking site?"))
	w.option("1", w.l( "نعم - بنك، بوابة دفع، صراف آلي", "Yes - Bank, payment gateway, ATM"), "")
	w.option("2", w.l( "لا - موقع عادي", "No - Regular website"), "")
	w.option("3", w.l( "تطبيق جوال بنكي", "Mobile banking app"), "")
	fmt.Println()

	choice := w.read(w.l( "اختر [1-3]", "Choose [1-3]"))
	switch choice {
	case "1":
		w.IsBanking = true
		w.stepAskBankingType()
	case "3":
		w.IsMobile = true
		w.stepAskMobileType()
	default:
		w.stepAskReview()
	}
}

func (w *WizardSession) stepAskBankingType() {
	w.sep()
	w.bullet(w.l( "نوع النظام المصرفي", "Banking system type"))
	w.option("1", w.l( "نظام مصرفي أساسي (Core Banking)", "Core Banking System"), "")
	w.option("2", w.l( "بوابة دفع إلكتروني (Payment Gateway)", "Payment Gateway"), "")
	w.option("3", w.l( "مصرفية إلكترونية (Online Banking)", "Online Banking"), "")
	w.option("4", w.l( "صراف آلي (ATM)", "ATM Network"), "")
	w.option("5", w.l( "كل ما سبق (شامل)", "All of the above (comprehensive)"), "")
	fmt.Println()

	choice := w.read(w.l( "اختر [1-5]", "Choose [1-5]"))
	switch choice {
	case "1":
		w.BankingType = "core"
		w.BankingModules = []string{"--banking", "--oracle", "--deep"}
	case "2":
		w.BankingType = "payment"
		w.BankingModules = []string{"--banking", "--api", "--graphql", "--deep"}
	case "3":
		w.BankingType = "online"
		w.BankingModules = []string{"--banking", "--api", "--jwt", "--oauth", "--deep"}
	case "4":
		w.BankingType = "atm"
		w.BankingModules = []string{"--banking", "--deep"}
	default:
		w.BankingType = "all"
		w.BankingModules = []string{"--banking", "--api", "--graphql", "--jwt",
			"--oauth", "--deep", "--all", "--cloud"}
	}

	if w.ScanType == "deep" || w.ScanType == "autopwn" {
		w.BankingModules = append(w.BankingModules, "--pwn")
	}
	w.stepAskAuth()
}

func (w *WizardSession) stepAskMobileType() {
	w.bullet(w.l( "سيتم فحص واجهات API لتطبيق الجوال",
		"Scanning mobile app API interfaces"))
	w.fln(BrightBlack + w.l( "يتطلب ذلك رابط API أو رابط Google Play",
		"Requires API URL or Google Play link"))
	fmt.Println()
	w.IsBanking = true
	w.BankingModules = []string{"--mobile", "--api", "--jwt", "--oauth", "--deep", "--banking"}
	w.stepAskAuth()
}

func (w *WizardSession) stepAskAuth() {
	w.sep()
	w.bullet(w.l( "هل لديك معلومات تسجيل دخول؟", "Do you have login credentials?"))
	w.option("1", w.l( "لا - فحص بدون تسجيل", "No - unauthenticated scan"), "")
	w.option("2", w.l( "نعم - لدي كوكيز (Session Cookie)", "Yes - I have a session cookie"), "")
	w.option("3", w.l( "نعم - لدي توكن (Bearer Token)", "Yes - I have a Bearer token"), "")
	fmt.Println()

	choice := w.read(w.l( "اختر [1-3]", "Choose [1-3]"))
	if choice == "2" {
		w.AuthCookie = w.read(w.l( "أدخل الكوكيز", "Enter Cookie"))
	} else if choice == "3" {
		w.AuthHeader = "Bearer " + w.read(w.l( "أدخل التوكن", "Enter Token"))
	}
	w.stepAskOutput()
}

func (w *WizardSession) stepAskOutput() {
	w.sep()
	w.bullet(w.l( "نوع التقرير", "Output format"))
	w.option("1", w.l( "تقرير HTML (يفتح في المتصفح)", "HTML report (browser ready)"), "")
	w.option("2", w.l( "تقرير JSON", "JSON report"), "")
	w.option("3", w.l( "الاثنين معاً", "Both"), "")
	fmt.Println()

	choice := w.read(w.l( "اختر [1-3]", "Choose [1-3]"))
	switch choice {
	case "2":
		w.OutputFormat = "json"
	case "3":
		w.OutputFormat = "both"
	default:
		w.OutputFormat = "html"
	}
	w.stepAskProxy()
}

func (w *WizardSession) stepAskProxy() {
	w.bullet(w.l( "هل تريد استخدام Proxy؟", "Use a proxy?"))
	w.fln(BrightBlack + w.l( "اتركه فارغاً إن لم ترد", "Leave empty if not needed"))
	fmt.Println()

	proxy := w.read(w.l( "Proxy (http://127.0.0.1:8080)", "Proxy (http://127.0.0.1:8080)"))
	if proxy != "" {
		w.Proxy = proxy
	}

	w.sep()
	w.bullet(w.l( "عدد الخيوط المتزامنة", "Concurrent threads"))
	w.fln(BrightBlack + w.l( "افتراضي: 50 - للمبتدئين استخدم 20", "Default: 50 - beginners use 20"))
	fmt.Println()

	threads := w.read(w.l( "Threads [20-200]", "Threads [20-200]"))
	if n, err := strconv.Atoi(threads); err == nil && n > 0 && n <= 200 {
		w.Threads = n
	}
	w.stepAskReview()
}

func (w *WizardSession) stepAskModules() {
	w.bullet(w.l( "اختر الوحدات (مثال: 1,3,5)", "Choose modules (e.g. 1,3,5)"))
	w.fln(BrightBlack + w.l( "يمكنك اختيار أكثر من وحدة", "You can select multiple"))
	fmt.Println()
	w.option("1", "SQL Injection", "")
	w.option("2", "XSS", "")
	w.option("3", w.l( "الأنظمة المصرفية", "Banking Systems"), "")
	w.option("4", "API / GraphQL", "")
	w.option("5", "JWT / OAuth", "")
	w.option("6", "Active Directory", "")
	w.option("7", w.l( "السحابة", "Cloud"), "")
	w.option("8", "LFI / RFI / SSRF", "")
	w.option("9", w.l( "فحص الشبكة", "Network Scan"), "")
	w.option("10", w.l( "كل الوحدات", "All modules"), "")
	fmt.Println()

	choice := w.read(w.l( "اختر", "Choose"))
	parts := strings.Split(choice, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		switch p {
		case "1":
			w.Modules = append(w.Modules, "--sqli")
		case "2":
			w.Modules = append(w.Modules, "--xss")
		case "3":
			w.Modules = append(w.Modules, "--banking")
		case "4":
			w.Modules = append(w.Modules, "--api", "--graphql")
		case "5":
			w.Modules = append(w.Modules, "--jwt", "--oauth")
		case "6":
			w.Modules = append(w.Modules, "--ad")
		case "7":
			w.Modules = append(w.Modules, "--cloud")
		case "8":
			w.Modules = append(w.Modules, "--lfi", "--ssrf")
		case "9":
			w.Modules = append(w.Modules, "--portscan")
		case "10":
			w.Modules = append(w.Modules, "--all")
		}
	}
	w.stepAskOutput()
}

func (w *WizardSession) stepAskReview() {
	w.sep()
	w.bullet(w.l( "مراجعة الإعدادات", "Review settings"))
	fmt.Println()
	w.fln(BrightBlack + strings.Repeat("─", 50))

	show := func(label, value string) {
		fmt.Println("  " + White + label + ": " + Green + value + Reset)
	}
	show(w.l( "الهدف", "Target"), w.Target)
	show(w.l( "نوع الفحص", "Scan Type"), w.ScanType)
	if w.IsBanking {
		show(w.l( "مصرفي", "Banking"), w.l( "نعم", "Yes"))
		if w.BankingType != "" {
			show(w.l( "النوع", "Type"), w.BankingType)
		}
	}
	if len(w.Modules) > 0 {
		show(w.l( "الوحدات", "Modules"), strings.Join(w.Modules, " "))
	}
	if w.AuthCookie != "" {
		show("Auth", "cookie: "+w.AuthCookie[:minI(len(w.AuthCookie), 20)])
	}
	show(w.l( "التقرير", "Output"), w.OutputFormat)
	show(w.l( "الخيوط", "Threads"), fmt.Sprintf("%d", w.Threads))
	if w.Proxy != "" {
		show("Proxy", w.Proxy)
	}
	w.fln(BrightBlack + strings.Repeat("─", 50))
	fmt.Println()

	w.bullet(w.l( "هل تريد البدء؟", "Ready to start?"))
	w.option("1", w.l( "نعم - ابدأ الفحص!", "Yes - Start the scan!"), "")
	w.option("2", w.l( "لا - عدل الإعدادات", "No - Edit settings"), "")
	w.option("3", w.l( "إلغاء", "Cancel"), "")
	fmt.Println()

	choice := w.read(w.l( "اختر [1-3]", "Choose [1-3]"))
	switch choice {
	case "1":
		w.executeScan()
		w.stepAskRedo()
	case "3":
		w.bullet(w.l( "تم الإلغاء. وداعاً!", "Cancelled. Goodbye!"))
	default:
		w.stepAskTarget()
	}
}

func (w *WizardSession) executeScan() {
	w.sep()
	w.bullet(w.l( "جاري بدء الفحص...", "Starting scan..."))
	w.fln(BrightBlack + w.l( "يرجى الانتظار", "Please wait"))
	fmt.Println()

	args := []string{"--target", w.Target}

	switch w.ScanType {
	case "deep":
		args = append(args, "--deep")
	case "autopwn":
		args = append(args, "--pwn")
	}

	if w.IsBanking {
		args = append(args, "--banking")
		args = append(args, w.BankingModules...)
	}

	if w.ScanType == "deep" || w.ScanType == "autopwn" {
		args = append(args, "--all")
	}

	if w.ScanType == "custom" {
		args = append(args, w.Modules...)
	}

	if w.AuthCookie != "" {
		args = append(args, "--auth-a", w.AuthCookie)
	}
	if w.AuthHeader != "" {
		args = append(args, "--auth-b", w.AuthHeader)
	}
	if w.Proxy != "" {
		args = append(args, "--proxy", w.Proxy)
	}
	args = append(args, "--threads", fmt.Sprintf("%d", w.Threads))

	fmt.Println("  " + BrightBlack + "$ Alfannan " + strings.Join(args, " ") + Reset)
	fmt.Println()

	cmd := exec.Command(os.Args[0], args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Println("  " + Red + "✗ Error: " + fmt.Sprintf("%v", err) + Reset)
	}

	safeTarget := sanitize(w.Target)
	fmt.Println()
	fmt.Println("  " + Green + "✓ " + w.l( "تم الانتهاء!", "Done!") + Reset)
	fmt.Println("  " + Cyan + w.l( "التقرير في:", "Report at:") + " " +
		w.OutputDir + "/" + safeTarget + "." + w.OutputFormat + Reset)
}

func (w *WizardSession) stepAskRedo() {
	w.sep()
	w.bullet(w.l( "ماذا تريد أن تفعل الآن؟", "What would you like to do now?"))
	w.option("1", w.l( "فحص هدف آخر", "Scan another target"), "")
	w.option("2", w.l( "فتح الكونسول التفاعلي للمبتدئين", "Open Beginner Console"), "")
	w.option("3", w.l( "خروج", "Exit"), "")
	fmt.Println()

	choice := w.read(w.l( "اختر [1-3]", "Choose [1-3]"))
	switch choice {
	case "1":
		ws := &WizardSession{Language: w.Language, Threads: 50, OutputFormat: "html", OutputDir: "Alfannan_Reports"}
		ws.showWizardBanner()
		ws.stepAskTarget()
	case "2":
		fmt.Println()
		w.fln(w.l( "جاري فتح الكونسول التفاعلي للمبتدئين...", "Opening Beginner Console..."))
		fmt.Println()
		bc := NewBeginnerConsole(w.Language)
		bc.Run()
	default:
		fmt.Println()
		fmt.Println("  " + RedTeam["gold"] + w.l( "شكراً لاستخدامك ألفنان!", "Thank you for using Al-Fannan!") + Reset)
		fmt.Println()
	}
}

func sanitize(s string) string {
	s = strings.ReplaceAll(s, "https://", "")
	s = strings.ReplaceAll(s, "http://", "")
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.ReplaceAll(s, ":", "_")
	return s
}

func minI(a, b int) int {
	if a < b {
		return a
	}
	return b
}
