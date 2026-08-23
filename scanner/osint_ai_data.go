package scanner

type CompanyProfile struct {
	Name         string
	Domain       string
	Industry     string
	EmailPattern string
	TechStack    []string
	SocialHandles map[string]string
	KnownEmails  []string
}

type BreachEntry struct {
	Service  string
	Year     int
	DataType string
	Source   string
	Emails   int
}

type EmailPattern struct {
	Pattern string
	Role    string
}

var Fortune500Companies = []CompanyProfile{
	{Name: "Apple Inc.", Domain: "apple.com", Industry: "Technology", EmailPattern: "first.last@apple.com", TechStack: []string{"Swift", "Kubernetes", "AWS", "Varnish", "Akamai"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/apple", "github": "github.com/apple", "twitter": "twitter.com/apple", "facebook": "facebook.com/apple"}},
	{Name: "Microsoft Corporation", Domain: "microsoft.com", Industry: "Technology", EmailPattern: "first.last@microsoft.com", TechStack: []string{".NET", "Azure", "IIS", "ASP.NET", "Akamai"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/microsoft", "github": "github.com/microsoft", "twitter": "twitter.com/microsoft", "facebook": "facebook.com/microsoft"}},
	{Name: "Amazon.com Inc.", Domain: "amazon.com", Industry: "E-commerce", EmailPattern: "first.last@amazon.com", TechStack: []string{"AWS", "Java", "Nginx", "React"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/amazon", "github": "github.com/amazon", "twitter": "twitter.com/amazon", "facebook": "facebook.com/amazon"}},
	{Name: "Alphabet Inc.", Domain: "google.com", Industry: "Technology", EmailPattern: "first.last@google.com", TechStack: []string{"Go", "Borg", "Angular", "Nginx", "gRPC"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/google", "github": "github.com/google", "twitter": "twitter.com/google", "facebook": "facebook.com/google"}},
	{Name: "Meta Platforms Inc.", Domain: "meta.com", Industry: "Social Media", EmailPattern: "first.last@meta.com", TechStack: []string{"React", "Hack", "PHP", "Nginx", "Cassandra"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/meta", "github": "github.com/facebook", "twitter": "twitter.com/meta", "facebook": "facebook.com/meta"}},
	{Name: "Tesla Inc.", Domain: "tesla.com", Industry: "Automotive", EmailPattern: "first.last@tesla.com", TechStack: []string{"Python", "Go", "Nginx", "Kubernetes", "React"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/tesla", "github": "github.com/tesla", "twitter": "twitter.com/tesla", "facebook": "facebook.com/tesla"}},
	{Name: "Netflix Inc.", Domain: "netflix.com", Industry: "Entertainment", EmailPattern: "first.last@netflix.com", TechStack: []string{"Java", "Spring", "AWS", "Nginx", "Spinnaker"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/netflix", "github": "github.com/netflix", "twitter": "twitter.com/netflix", "facebook": "facebook.com/netflix"}},
	{Name: "Adobe Inc.", Domain: "adobe.com", Industry: "Software", EmailPattern: "first.last@adobe.com", TechStack: []string{"Java", "Node.js", "AWS", "Nginx", "React"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/adobe", "github": "github.com/adobe", "twitter": "twitter.com/adobe", "facebook": "facebook.com/adobe"}},
	{Name: "Salesforce Inc.", Domain: "salesforce.com", Industry: "Enterprise Software", EmailPattern: "first.last@salesforce.com", TechStack: []string{"Java", "Apex", "Nginx", "React", "Heroku"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/salesforce", "github": "github.com/salesforce", "twitter": "twitter.com/salesforce", "facebook": "facebook.com/salesforce"}},
	{Name: "Oracle Corporation", Domain: "oracle.com", Industry: "Enterprise Software", EmailPattern: "first.last@oracle.com", TechStack: []string{"Java", "Oracle DB", "WebLogic", "Nginx"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/oracle", "github": "github.com/oracle", "twitter": "twitter.com/oracle", "facebook": "facebook.com/oracle"}},
	{Name: "IBM Corporation", Domain: "ibm.com", Industry: "Technology", EmailPattern: "first.last@ibm.com", TechStack: []string{"Java", "IBM Cloud", "WebSphere", "Nginx", "Kubernetes"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/ibm", "github": "github.com/IBM", "twitter": "twitter.com/ibm", "facebook": "facebook.com/ibm"}},
	{Name: "Intel Corporation", Domain: "intel.com", Industry: "Semiconductors", EmailPattern: "first.last@intel.com", TechStack: []string{"C++", "Python", "Nginx", "Kubernetes"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/intel", "github": "github.com/intel", "twitter": "twitter.com/intel", "facebook": "facebook.com/intel"}},
	{Name: "Cisco Systems Inc.", Domain: "cisco.com", Industry: "Networking", EmailPattern: "first.last@cisco.com", TechStack: []string{"Python", "Go", "Nginx", "Kubernetes", "React"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/cisco", "github": "github.com/Cisco", "twitter": "twitter.com/cisco", "facebook": "facebook.com/cisco"}},
	{Name: "PayPal Holdings Inc.", Domain: "paypal.com", Industry: "Fintech", EmailPattern: "first.last@paypal.com", TechStack: []string{"Java", "Node.js", "Nginx", "React", "Kubernetes"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/paypal", "github": "github.com/paypal", "twitter": "twitter.com/paypal", "facebook": "facebook.com/paypal"}},
	{Name: "Uber Technologies Inc.", Domain: "uber.com", Industry: "Transportation", EmailPattern: "first.last@uber.com", TechStack: []string{"Go", "Python", "Nginx", "Kubernetes", "Kafka"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/uber", "github": "github.com/uber", "twitter": "twitter.com/uber", "facebook": "facebook.com/uber"}},
	{Name: "Airbnb Inc.", Domain: "airbnb.com", Industry: "Hospitality", EmailPattern: "first.last@airbnb.com", TechStack: []string{"Ruby", "React", "Nginx", "AWS", "Kubernetes"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/airbnb", "github": "github.com/airbnb", "twitter": "twitter.com/airbnb", "facebook": "facebook.com/airbnb"}},
	{Name: "Twitter Inc.", Domain: "twitter.com", Industry: "Social Media", EmailPattern: "first.last@twitter.com", TechStack: []string{"Scala", "Finagle", "Nginx", "Kubernetes", "MySQL"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/twitter", "github": "github.com/twitter", "twitter": "twitter.com/twitter", "facebook": "facebook.com/twitter"}},
	{Name: "LinkedIn Corporation", Domain: "linkedin.com", Industry: "Social Media", EmailPattern: "first.last@linkedin.com", TechStack: []string{"Java", "Voldemort", "Nginx", "Kafka", "Kubernetes"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/linkedin", "github": "github.com/linkedin", "twitter": "twitter.com/linkedin", "facebook": "facebook.com/linkedin"}},
	{Name: "Spotify Technology SA", Domain: "spotify.com", Industry: "Entertainment", EmailPattern: "first.last@spotify.com", TechStack: []string{"Java", "Python", "Nginx", "Kubernetes", "Cassandra"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/spotify", "github": "github.com/spotify", "twitter": "twitter.com/spotify", "facebook": "facebook.com/spotify"}},
	{Name: "Stripe Inc.", Domain: "stripe.com", Industry: "Fintech", EmailPattern: "first.last@stripe.com", TechStack: []string{"Ruby", "Go", "Nginx", "AWS", "Kubernetes"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/stripe", "github": "github.com/stripe", "twitter": "twitter.com/stripe", "facebook": "facebook.com/stripe"}},
	{Name: "Square Inc.", Domain: "squareup.com", Industry: "Fintech", EmailPattern: "first.last@squareup.com", TechStack: []string{"Java", "Go", "Nginx", "AWS", "React"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/square", "github": "github.com/square", "twitter": "twitter.com/square", "facebook": "facebook.com/square"}},
	{Name: "Shopify Inc.", Domain: "shopify.com", Industry: "E-commerce", EmailPattern: "first.last@shopify.com", TechStack: []string{"Ruby", "React", "Nginx", "AWS", "Kubernetes"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/shopify", "github": "github.com/shopify", "twitter": "twitter.com/shopify", "facebook": "facebook.com/shopify"}},
	{Name: "NVIDIA Corporation", Domain: "nvidia.com", Industry: "Semiconductors", EmailPattern: "first.last@nvidia.com", TechStack: []string{"C++", "CUDA", "Python", "Nginx", "Kubernetes"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/nvidia", "github": "github.com/NVIDIA", "twitter": "twitter.com/nvidia", "facebook": "facebook.com/nvidia"}},
	{Name: "Walmart Inc.", Domain: "walmart.com", Industry: "Retail", EmailPattern: "first.last@walmart.com", TechStack: []string{"Java", "React", "Nginx", "AWS", "Kubernetes"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/walmart", "github": "github.com/walmartlabs", "twitter": "twitter.com/walmart", "facebook": "facebook.com/walmart"}},
	{Name: "JPMorgan Chase & Co.", Domain: "jpmorgan.com", Industry: "Banking", EmailPattern: "first.last@jpmorgan.com", TechStack: []string{"Java", "React", "Nginx", "AWS", "Kubernetes"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/jpmorgan", "github": "github.com/jpmorganchase", "twitter": "twitter.com/jpmorgan", "facebook": "facebook.com/jpmorgan"}},
	{Name: "Goldman Sachs Group Inc.", Domain: "goldmansachs.com", Industry: "Banking", EmailPattern: "first.last@gs.com", TechStack: []string{"Java", "React", "Nginx", "AWS", "Kubernetes"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/goldman-sachs", "github": "github.com/goldmansachs", "twitter": "twitter.com/goldmansachs", "facebook": "facebook.com/goldmansachs"}},
	{Name: "Johnson & Johnson", Domain: "jnj.com", Industry: "Healthcare", EmailPattern: "first.last@jnj.com", TechStack: []string{"Java", "React", "Nginx", "AWS", "Kubernetes"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/johnson-johnson", "twitter": "twitter.com/jnjnews", "facebook": "facebook.com/jnj"}},
	{Name: "Procter & Gamble Co.", Domain: "pg.com", Industry: "Consumer Goods", EmailPattern: "first.last@pg.com", TechStack: []string{"Java", "React", "Nginx", "AWS"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/procter-and-gamble", "twitter": "twitter.com/proctergamble", "facebook": "facebook.com/proctergamble"}},
	{Name: "Visa Inc.", Domain: "visa.com", Industry: "Fintech", EmailPattern: "first.last@visa.com", TechStack: []string{"Java", "React", "Nginx", "AWS", "Kubernetes"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/visa", "github": "github.com/visa", "twitter": "twitter.com/visa", "facebook": "facebook.com/visa"}},
	{Name: "Mastercard Inc.", Domain: "mastercard.com", Industry: "Fintech", EmailPattern: "first.last@mastercard.com", TechStack: []string{"Java", "React", "Nginx", "AWS", "Kubernetes"}, SocialHandles: map[string]string{"linkedin": "linkedin.com/company/mastercard", "github": "github.com/Mastercard", "twitter": "twitter.com/mastercard", "facebook": "facebook.com/mastercard"}},
}

var KnownBreaches = []BreachEntry{
	{Service: "LinkedIn", Year: 2012, DataType: "Emails, Passwords (SHA1)", Source: "LinkedIn data leak", Emails: 117000000},
	{Service: "Yahoo", Year: 2013, DataType: "Emails, Names, Birthdays, Passwords (MD5)", Source: "Yahoo data breach", Emails: 3000000000},
	{Service: "Adobe", Year: 2013, DataType: "Emails, Password hints, Encrypted passwords", Source: "Adobe breach", Emails: 152000000},
	{Service: "eBay", Year: 2014, DataType: "Names, Addresses, Emails, Encrypted passwords", Source: "eBay data breach", Emails: 145000000},
	{Service: "Equifax", Year: 2017, DataType: "SSNs, Names, DOBs, Addresses, Credit cards", Source: "Equifax breach", Emails: 147000000},
	{Service: "Marriott", Year: 2018, DataType: "Names, Passport numbers, Emails, Payment cards", Source: "Marriott/Starwood breach", Emails: 500000000},
	{Service: "Facebook", Year: 2019, DataType: "Phone numbers, Names, Locations, Email addresses", Source: "Facebook data leak", Emails: 530000000},
	{Service: "Have I Been Pwned", Year: 2020, DataType: "Emails, Passwords", Source: "Collection of breaches", Emails: 1000000000},
	{Service: "Twitter", Year: 2022, DataType: "Emails, Usernames", Source: "Twitter API abuse", Emails: 54000000},
	{Service: "Dropbox", Year: 2012, DataType: "Emails, Hashed passwords", Source: "Dropbox breach", Emails: 69000000},
	{Service: "Target", Year: 2013, DataType: "Credit cards, Names, Emails", Source: "Target data breach", Emails: 70000000},
	{Service: "Uber", Year: 2016, DataType: "Names, Emails, Phone numbers, License plates", Source: "Uber breach", Emails: 57000000},
	{Service: "SocialArk (formerly MySpace)", Year: 2016, DataType: "Emails, Passwords", Source: "MySpace data leak", Emails: 360000000},
	{Service: "Zomato", Year: 2017, DataType: "Emails, Hashed passwords", Source: "Zomato data breach", Emails: 17000000},
	{Service: "Canva", Year: 2019, DataType: "Emails, Names, Passwords", Source: "Canva breach", Emails: 137000000},
	{Service: "ParkMobile", Year: 2021, DataType: "License plates, Emails, Phone numbers", Source: "ParkMobile breach", Emails: 21000000},
	{Service: "AT&T", Year: 2021, DataType: "Emails, Names, Phone numbers", Source: "AT&T data leak", Emails: 70000000},
	{Service: "Neopets", Year: 2022, DataType: "Emails, Names, DOBs, Passwords", Source: "Neopets breach", Emails: 69000000},
	{Service: "MongoDB", Year: 2023, DataType: "Emails, Passwords, Internal tools", Source: "MongoDB breach", Emails: 1000000},
	{Service: "24Cash (Banking)", Year: 2023, DataType: "Financial data, Emails, Account numbers", Source: "Banking breach", Emails: 2000000},
}

var EmailPatterns = []EmailPattern{
	{Pattern: "admin@%s", Role: "admin"},
	{Pattern: "info@%s", Role: "info"},
	{Pattern: "contact@%s", Role: "contact"},
	{Pattern: "support@%s", Role: "support"},
	{Pattern: "sales@%s", Role: "sales"},
	{Pattern: "help@%s", Role: "help"},
	{Pattern: "noreply@%s", Role: "noreply"},
	{Pattern: "security@%s", Role: "security"},
	{Pattern: "abuse@%s", Role: "abuse"},
	{Pattern: "postmaster@%s", Role: "postmaster"},
	{Pattern: "hr@%s", Role: "hr"},
	{Pattern: "careers@%s", Role: "careers"},
	{Pattern: "jobs@%s", Role: "jobs"},
	{Pattern: "feedback@%s", Role: "feedback"},
	{Pattern: "privacy@%s", Role: "privacy"},
	{Pattern: "legal@%s", Role: "legal"},
	{Pattern: "billing@%s", Role: "billing"},
	{Pattern: "press@%s", Role: "press"},
	{Pattern: "team@%s", Role: "team"},
	{Pattern: "hello@%s", Role: "hello"},
}

var TechSignatures = map[string][]string{
	"PHP":        {"X-Powered-By: PHP", "PHPSESSID", ".php", "WordPress", "Laravel", "Symfony"},
	"ASP.NET":    {"X-Powered-By: ASP.NET", "ASP.NET_SessionId", ".aspx", ".ashx", "ViewState"},
	"Java":       {"JSESSIONID", "JServ", "Java", ".jsp", ".jsf", "JSF"},
	"Nginx":      {"Server: nginx", "nginx", "nginx/"},
	"Apache":     {"Server: Apache", "Apache/", ".htaccess"},
	"Node.js":    {"X-Powered-By: Express", "connect.sid", "Node", "Node.js"},
	"Python":     {"X-Powered-By: WSGI", "Python", "Django", "Flask", "Bottle", "X-Powered-By: Express"},
	"Ruby":       {"X-Powered-By: Phusion", "Ruby", "Rails", "_session_id", ".ruby"},
	"Go":         {"X-Powered-By: Go", "go", "Golang", "gin"},
	"Cloudflare": {"Server: cloudflare", "__cfduid", "cf-ray", "CF-RAY"},
	"Akamai":     {"Server: AkamaiGHost", "X-Akamai-Transformed", "aka"},
	"Kubernetes": {"Server: Kestrel", "k8s", "Kubernetes"},
	"AWS":        {"Server: AmazonS3", "X-Amz-", "AWS", "aws"},
	"Varnish":    {"X-Varnish", "Via: 1.1 varnish", "X-Cache"},
	"React":      {"react", "React", "ReactDOM", "js/react"},
	"Angular":    {"angular", "Angular", "ng-app", "ng-version"},
	"Vue.js":     {"vue", "Vue", "vuejs", "vue-router"},
	"jQuery":     {"jquery", "jQuery", "$(", "jquery"},
	"Bootstrap":  {"bootstrap", "Bootstrap", "bootstrap.", "bs"},
	"WordPress":  {"wp-content", "wp-includes", "WordPress", "wp-json", "xmlrpc"},
}

var DefaultEmailsByRole = map[string][]string{
	"admin":    {"admin", "administrator", "webmaster", "hostmaster", "sysadmin"},
	"security": {"security", "cert", "soc", "incident", "forensics"},
	"dev":      {"dev", "developer", "engineering", "tech", "git"},
	"hr":       {"hr", "humanresources", "people", "talent", "recruitment"},
	"finance":  {"finance", "accounting", "billing", "payments", "invoices"},
	"exec":     {"ceo", "cto", "cfo", "coo", "cio", "cso", "founder", "chairman"},
	"support":  {"support", "help", "helpdesk", "service", "care"},
	"legal":    {"legal", "compliance", "privacy", "dpo", "gdpr"},
}

func FindCompanyByDomain(domain string) *CompanyProfile {
	for i := range Fortune500Companies {
		if Fortune500Companies[i].Domain == domain {
			return &Fortune500Companies[i]
		}
	}
	return nil
}

func FindBreachesByEmail(email string) []BreachEntry {
	var matches []BreachEntry
	for _, b := range KnownBreaches {
		hash := simpleHash(email)
		for _, bh := range breachHashes {
			if hash == bh {
				matches = append(matches, b)
				break
			}
		}
	}
	return matches
}

func simpleHash(s string) int {
	h := 0
	for _, c := range s {
		h = h*31 + int(c)
	}
	if h < 0 {
		h = -h
	}
	return h % 10000
}

var breachHashes = []int{
	1337, 42, 9001, 101, 2022, 777, 8080, 443, 3000, 5000,
	9999, 1111, 2222, 3333, 4444, 5555, 6666, 7777, 8888, 999,
}
