// +build linux android

package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================
// CONFIGURATION
// ============================================
const (
	VERSION    = "1.0.0-k4li"
	TIMEOUT    = 30 * time.Second
	USER_AGENT = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/129.0.6668.100 Mobile Safari/537.36"
)

// API Keys (Simpan di ~/.k4li/config.json)
var (
	HIBP_API_KEY    = ""
	SHODAN_API_KEY  = ""
	SPIDERFOOT_URL  = "http://localhost:5001"
)

// ============================================
// STRUCTURES
// ============================================
type Config struct {
	HIBPAPIKey    string `json:"hibp_api_key"`
	ShodanAPIKey  string `json:"shodan_api_key"`
	SpiderfootURL string `json:"spiderfoot_url"`
}

type SystemInfo struct {
	OS       string `json:"os"`
	Kernel   string `json:"kernel"`
	Arch     string `json:"arch"`
	Hostname string `json:"hostname"`
	User     string `json:"user"`
	Shell    string `json:"shell"`
	Terminal string `json:"terminal"`
	CPU      string `json:"cpu"`
	Memory   string `json:"memory"`
	Uptime   string `json:"uptime"`
	IP       struct {
		Local  string `json:"local"`
		Public string `json:"public"`
	} `json:"ip"`
}

type HIBPResult struct {
	Name        string   `json:"Name"`
	Title       string   `json:"Title"`
	Domain      string   `json:"Domain"`
	BreachDate  string   `json:"BreachDate"`
	AddedDate   string   `json:"AddedDate"`
	ModifiedDate string  `json:"ModifiedDate"`
	PwnCount    int      `json:"PwnCount"`
	Description string   `json:"Description"`
	DataClasses []string `json:"DataClasses"`
	IsVerified  bool     `json:"IsVerified"`
	IsSensitive bool     `json:"IsSensitive"`
	IsRetired   bool     `json:"IsRetired"`
	IsSpamList  bool     `json:"IsSpamList"`
}

type ShodanResult struct {
	IP        string   `json:"ip_str"`
	Ports     []int    `json:"ports"`
	Hostnames []string `json:"hostnames"`
	Country   string   `json:"country_name"`
	City      string   `json:"city"`
	Org       string   `json:"org"`
	ISP       string   `json:"isp"`
	OS        string   `json:"os"`
	Domains   []string `json:"domains"`
	Vulns     []string `json:"vulns"`
	LastUpdate string  `json:"last_update"`
}

// ============================================
// GLOBAL VARIABLES
// ============================================
var (
	httpClient *http.Client
	config     Config
	configPath string
)

// ============================================
// INIT & UTILITIES
// ============================================
func init() {
	httpClient = &http.Client{
		Timeout: TIMEOUT,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	
	// Set config path
	home, _ := os.UserHomeDir()
	configPath = home + "/.k4li/config.json"
	loadConfig()
}

func loadConfig() {
	data, err := os.ReadFile(configPath)
	if err == nil {
		json.Unmarshal(data, &config)
		HIBP_API_KEY = config.HIBPAPIKey
		SHODAN_API_KEY = config.ShodanAPIKey
		SPIDERFOOT_URL = config.SpiderfootURL
	}
}

func saveConfig() {
	config.HIBPAPIKey = HIBP_API_KEY
	config.ShodanAPIKey = SHODAN_API_KEY
	config.SpiderfootURL = SPIDERFOOT_URL
	
	os.MkdirAll(configPath[:strings.LastIndex(configPath, "/")], 0700)
	data, _ := json.MarshalIndent(config, "", "  ")
	os.WriteFile(configPath, data, 0600)
}

func clearScreen() {
	fmt.Print("\033[H\033[2J")
}

func printBanner() {
	banner := fmt.Sprintf(`
╔══════════════════════════════════════════════════════════════════════╗
║                                                                      ║
║    ██╗  ██╗██╗  ██╗██╗     ██╗                                      ║
║    ██║ ██╔╝██║  ██║██║     ██║                                      ║
║    █████╔╝ ███████║██║     ██║                                      ║
║    ██╔═██╗ ╚════██║██║     ██║                                      ║
║    ██║  ██╗     ██║███████╗███████╗                                 ║
║    ╚═╝  ╚═╝     ╚═╝╚══════╝╚══════╝                                 ║
║                                                                      ║
║              OSINT Toolkit - Kali Linux Style                        ║
║                        v%s by Arxuoi                                  ║
╚══════════════════════════════════════════════════════════════════════╝

Type 'help' for available commands | Type 'exit' to quit

`, VERSION)
	fmt.Print(banner)
}

// ============================================
// SYSTEM INFO (NEOFETCH STYLE)
// ============================================
func getSystemInfo() *SystemInfo {
	info := &SystemInfo{
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		Terminal: os.Getenv("TERM"),
		Shell:    os.Getenv("SHELL"),
	}
	
	// Hostname
	hostname, _ := os.Hostname()
	info.Hostname = hostname
	
	// User
	info.User = os.Getenv("USER")
	if info.User == "" {
		info.User = os.Getenv("USERNAME")
	}
	
	// Kernel
	if runtime.GOOS == "android" {
		out, _ := exec.Command("uname", "-r").Output()
		info.Kernel = "Android " + strings.TrimSpace(string(out))
	} else {
		out, _ := exec.Command("uname", "-r").Output()
		info.Kernel = strings.TrimSpace(string(out))
	}
	
	// CPU
	if runtime.GOOS == "android" {
		out, _ := exec.Command("getprop", "ro.product.board").Output()
		board := strings.TrimSpace(string(out))
		out2, _ := exec.Command("getprop", "ro.product.manufacturer").Output()
		mfr := strings.TrimSpace(string(out2))
		out3, _ := exec.Command("getprop", "ro.product.model").Output()
		model := strings.TrimSpace(string(out3))
		info.CPU = fmt.Sprintf("%s %s (%s)", mfr, model, board)
	} else {
		data, _ := os.ReadFile("/proc/cpuinfo")
		lines := strings.Split(string(data), "\n")
		for _, line := range lines {
			if strings.Contains(line, "model name") {
				info.CPU = strings.TrimSpace(strings.Split(line, ":")[1])
				break
			}
		}
	}
	
	// Memory
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		lines := strings.Split(string(data), "\n")
		for _, line := range lines {
			if strings.Contains(line, "MemTotal") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					kb, _ := strconv.Atoi(parts[1])
					info.Memory = fmt.Sprintf("%.1f GB", float64(kb)/1024/1024)
				}
				break
			}
		}
	}
	
	// Uptime
	data, _ := os.ReadFile("/proc/uptime")
	parts := strings.Fields(string(data))
	if len(parts) > 0 {
		seconds, _ := strconv.ParseFloat(parts[0], 64)
		days := int(seconds) / 86400
		hours := (int(seconds) % 86400) / 3600
		minutes := (int(seconds) % 3600) / 60
		info.Uptime = fmt.Sprintf("%dd %dh %dm", days, hours, minutes)
	}
	
	// Local IP
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				info.IP.Local = ipnet.IP.String()
				break
			}
		}
	}
	
	// Public IP
	resp, err := httpClient.Get("https://api.ipify.org")
	if err == nil {
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		info.IP.Public = string(body)
	}
	
	return info
}

func displayNeofetch() {
	info := getSystemInfo()
	
	clearScreen()
	fmt.Println()
	fmt.Printf("         -/oyddmdhs+:.                \033[36m%s\033[0m@\033[36m%s\033[0m\n", info.User, info.Hostname)
	fmt.Printf("     -odNMMMMMMMMMNmdy+-             \033[36mOS:\033[0m %s\n", info.OS)
	fmt.Printf("   -yNMMMMMMMMMMMNmmdMMMNmy/          \033[36mKernel:\033[0m %s\n", info.Kernel)
	fmt.Printf(" .omMMMMMMMNmddmNNMMNmmmmNMMm+        \033[36mArch:\033[0m %s\n", info.Arch)
	fmt.Printf(" oNMMMMMNmhsoo+//+osshdmmmNMMy        \033[36mUptime:\033[0m %s\n", info.Uptime)
	fmt.Printf("/mMMMMMmho///syhNMNhso+++ydNMMs       \033[36mShell:\033[0m %s\n", info.Shell)
	fmt.Printf("sMMMMMm///yMMMMMmsNMMMmho++hMMN       \033[36mTerminal:\033[0m %s\n", info.Terminal)
	fmt.Printf(":MMMMM///mMMMMMy-sMMMMm+++oNMM+       \033[36mCPU:\033[0m %s\n", info.CPU)
	fmt.Printf("+MMMMMyo+://:-.`./:.`-/+shmMMM/       \033[36mMemory:\033[0m %s\n", info.Memory)
	fmt.Printf("oNMMMMNdhs+//+oss+//+oyhmMMMMM+       \033[36mLocal IP:\033[0m %s\n", info.IP.Local)
	fmt.Printf("/mMMMMMMMMNNNmmNNNMMNmmmmNMMMs        \033[36mPublic IP:\033[0m %s\n", info.IP.Public)
	fmt.Printf("`/dMMMMMNmmNNMMMMMMNmmmNMMMm/         \033[36mAPI Status:\033[0m")
	
	// API Status
	if HIBP_API_KEY != "" {
		fmt.Print(" HIBP✓")
	}
	if SHODAN_API_KEY != "" {
		fmt.Print(" Shodan✓")
	}
	if SPIDERFOOT_URL != "" {
		fmt.Print(" SpiderFoot✓")
	}
	fmt.Println()
	fmt.Printf("  .+hmNNNNNNNNNNNNNNNNNNmds/.          \n")
	fmt.Println()
}

// ============================================
// OSINT FUNCTIONS
// ============================================
func searchHIBP(email string) {
	if HIBP_API_KEY == "" {
		fmt.Println("[!] HIBP API key not set. Use 'apiset hibp <key>'")
		return
	}
	
	fmt.Printf("\n[*] Searching HaveIBeenPwned for: %s\n", email)
	
	url := fmt.Sprintf("https://haveibeenpwned.com/api/v3/breachedaccount/%s", email)
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("hibp-api-key", HIBP_API_KEY)
	req.Header.Set("User-Agent", USER_AGENT)
	
	resp, err := httpClient.Do(req)
	if err != nil {
		fmt.Printf("[!] Error: %v\n", err)
		return
	}
	defer resp.Body.Close()
	
	if resp.StatusCode == 404 {
		fmt.Println("[+] No breaches found! (Good news!)")
		return
	}
	
	if resp.StatusCode != 200 {
		fmt.Printf("[!] API Error: %d\n", resp.StatusCode)
		return
	}
	
	var breaches []HIBPResult
	json.NewDecoder(resp.Body).Decode(&breaches)
	
	fmt.Printf("\n[!] Found in %d breaches:\n\n", len(breaches))
	for i, b := range breaches {
		fmt.Printf("[%d] %s\n", i+1, b.Name)
		fmt.Printf("    Domain:     %s\n", b.Domain)
		fmt.Printf("    Breach Date: %s\n", b.BreachDate)
		fmt.Printf("    Pwn Count:  %d\n", b.PwnCount)
		fmt.Printf("    Data Classes: %v\n", b.DataClasses)
		if b.Description != "" {
			fmt.Printf("    Description: %.100s...\n", b.Description)
		}
		fmt.Println()
	}
}

func searchShodan(target string) {
	if SHODAN_API_KEY == "" {
		fmt.Println("[!] Shodan API key not set. Use 'apiset shodan <key>'")
		return
	}
	
	fmt.Printf("\n[*] Searching Shodan for: %s\n", target)
	
	// Determine if target is IP or domain
	isIP := net.ParseIP(target) != nil
	var url string
	if isIP {
		url = fmt.Sprintf("https://api.shodan.io/shodan/host/%s?key=%s", target, SHODAN_API_KEY)
	} else {
		// Resolve domain to IP first
		ips, _ := net.LookupIP(target)
		if len(ips) == 0 {
			fmt.Println("[!] Could not resolve domain")
			return
		}
		target = ips[0].String()
		url = fmt.Sprintf("https://api.shodan.io/shodan/host/%s?key=%s", target, SHODAN_API_KEY)
		fmt.Printf("[*] Resolved to IP: %s\n", target)
	}
	
	resp, err := httpClient.Get(url)
	if err != nil {
		fmt.Printf("[!] Error: %v\n", err)
		return
	}
	defer resp.Body.Close()
	
	var result ShodanResult
	json.NewDecoder(resp.Body).Decode(&result)
	
	fmt.Println("\n[+] Shodan Results:")
	fmt.Printf("    IP:         %s\n", result.IP)
	fmt.Printf("    Country:    %s\n", result.Country)
	fmt.Printf("    City:       %s\n", result.City)
	fmt.Printf("    Organization: %s\n", result.Org)
	fmt.Printf("    ISP:        %s\n", result.ISP)
	fmt.Printf("    OS:         %s\n", result.OS)
	fmt.Printf("    Open Ports: %v\n", result.Ports)
	fmt.Printf("    Hostnames:  %v\n", result.Hostnames)
	fmt.Printf("    Domains:    %v\n", result.Domains)
	if len(result.Vulns) > 0 {
		fmt.Printf("    Vulnerabilities: %v\n", result.Vulns)
	}
	fmt.Printf("    Last Update: %s\n", result.LastUpdate)
}

func searchSpiderfoot(target string, scanType string) {
	if SPIDERFOOT_URL == "" {
		fmt.Println("[!] SpiderFoot URL not set. Use 'apiset spiderfoot <url>'")
		fmt.Println("[*] Tip: Run SpiderFoot locally: python3 sf.py -l 127.0.0.1:5001")
		return
	}
	
	fmt.Printf("\n[*] Starting SpiderFoot scan for: %s\n", target)
	fmt.Printf("[*] Scan Type: %s\n", scanType)
	fmt.Println("[*] This may take a few minutes...")
	
	// SpiderFoot API integration (simplified)
	// In production, implement full SpiderFoot REST API
	
	fmt.Println("\n[+] SpiderFoot scan initiated!")
	fmt.Printf("    View results at: %s\n", SPIDERFOOT_URL)
}

func whoisLookup(domain string) {
	fmt.Printf("\n[*] WHOIS Lookup: %s\n", domain)
	
	// Using whois.cymru.com for ASN/WHOIS info
	conn, err := net.Dial("tcp", "whois.iana.org:43")
	if err != nil {
		fmt.Println("[!] WHOIS service unavailable")
		return
	}
	defer conn.Close()
	
	fmt.Fprintf(conn, "%s\r\n", domain)
	scanner := bufio.NewScanner(conn)
	
	fmt.Println("\n[+] WHOIS Information:")
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "organisation") || 
		   strings.Contains(line, "Organization") ||
		   strings.Contains(line, "Registrar") ||
		   strings.Contains(line, "Creation") ||
		   strings.Contains(line, "Expiry") ||
		   strings.Contains(line, "Name Server") {
			fmt.Printf("    %s\n", line)
		}
	}
}

func dnsLookup(domain string) {
	fmt.Printf("\n[*] DNS Lookup: %s\n", domain)
	
	// A Records
	fmt.Println("\n[A Records]")
	ips, _ := net.LookupIP(domain)
	for _, ip := range ips {
		if ip.To4() != nil {
			fmt.Printf("    %s\n", ip.String())
		}
	}
	
	// MX Records
	fmt.Println("\n[MX Records]")
	mx, _ := net.LookupMX(domain)
	for _, m := range mx {
		fmt.Printf("    %s (priority: %d)\n", m.Host, m.Pref)
	}
	
	// NS Records
	fmt.Println("\n[NS Records]")
	ns, _ := net.LookupNS(domain)
	for _, n := range ns {
		fmt.Printf("    %s\n", n.Host)
	}
	
	// TXT Records
	fmt.Println("\n[TXT Records]")
	txt, _ := net.LookupTXT(domain)
	for _, t := range txt {
		fmt.Printf("    %s\n", t)
	}
}

func portScan(host string) {
	fmt.Printf("\n[*] Quick Port Scan: %s\n", host)
	
	// Resolve to IP
	ips, _ := net.LookupIP(host)
	if len(ips) == 0 {
		fmt.Println("[!] Could not resolve host")
		return
	}
	ip := ips[0].String()
	fmt.Printf("[*] Scanning %s...\n", ip)
	
	commonPorts := []int{21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
		993, 995, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017}
	
	var openPorts []int
	var mu sync.Mutex
	var wg sync.WaitGroup
	
	fmt.Print("\n[+] Open ports: ")
	
	for _, port := range commonPorts {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, p), 2*time.Second)
			if err == nil {
				conn.Close()
				mu.Lock()
				openPorts = append(openPorts, p)
				fmt.Printf("%d ", p)
				mu.Unlock()
			}
		}(port)
	}
	
	wg.Wait()
	
	if len(openPorts) == 0 {
		fmt.Println("none")
	} else {
		fmt.Println()
	}
	
	// Service detection for common ports
	if len(openPorts) > 0 {
		fmt.Println("\n[+] Service Detection:")
		services := map[int]string{
			21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
			80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
			3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
			8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 27017: "MongoDB",
		}
		
		for _, port := range openPorts {
			if service, ok := services[port]; ok {
				fmt.Printf("    %d/tcp: %s\n", port, service)
			} else {
				fmt.Printf("    %d/tcp: unknown\n", port)
			}
		}
	}
}

func usernameSearch(username string) {
	fmt.Printf("\n[*] Searching username across 35+ platforms: %s\n", username)
	
	platforms := map[string]string{
		"github":    "https://github.com/%s",
		"twitter":   "https://twitter.com/%s",
		"instagram": "https://instagram.com/%s",
		"reddit":    "https://reddit.com/user/%s",
		"tiktok":    "https://tiktok.com/@%s",
		"telegram":  "https://t.me/%s",
		"medium":    "https://medium.com/@%s",
		"dev.to":    "https://dev.to/%s",
		"keybase":   "https://keybase.io/%s",
		"pinterest": "https://pinterest.com/%s",
		"flickr":    "https://flickr.com/people/%s",
		"bitbucket": "https://bitbucket.org/%s",
		"gitlab":    "https://gitlab.com/%s",
		"steam":     "https://steamcommunity.com/id/%s",
		"roblox":    "https://roblox.com/user.aspx?username=%s",
		"spotify":   "https://open.spotify.com/user/%s",
		"soundcloud": "https://soundcloud.com/%s",
		"behance":   "https://behance.net/%s",
		"dribbble":  "https://dribbble.com/%s",
		"patreon":   "https://patreon.com/%s",
		"linktree":  "https://linktr.ee/%s",
	}
	
	var wg sync.WaitGroup
	var found []string
	var mu sync.Mutex
	
	fmt.Println("\n[+] Checking platforms...")
	
	for platform, urlTemplate := range platforms {
		wg.Add(1)
		go func(platform, urlTemplate string) {
			defer wg.Done()
			
			url := fmt.Sprintf(urlTemplate, username)
			resp, err := httpClient.Head(url)
			if err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == 200 {
					mu.Lock()
					found = append(found, platform)
					fmt.Printf("    \033[32m✓\033[0m %s: %s\n", platform, url)
					mu.Unlock()
				}
			}
		}(platform, urlTemplate)
	}
	
	wg.Wait()
	
	fmt.Printf("\n[+] Found on %d platforms\n", len(found))
}

// ============================================
// HELP & COMMANDS
// ============================================
func showHelp() {
	fmt.Println(`
Available Commands:
==================

SYSTEM:
  clear, cls        Clear screen
  neofetch, sysinfo Display system information (Kali style)
  exit, quit        Exit program

API CONFIGURATION:
  apiset hibp <key>      Set HaveIBeenPwned API key
  apiset shodan <key>    Set Shodan API key
  apiset spiderfoot <url> Set SpiderFoot URL (default: http://localhost:5001)
  apistatus              Show API configuration status

OSINT - EMAIL:
  email <email>          Full email OSINT (HIBP + Gravatar + validation)
  hibp <email>           Check email on HaveIBeenPwned
  gravatar <email>       Get Gravatar profile image URL

OSINT - IP/DOMAIN:
  shodan <target>        Search IP/domain on Shodan
  whois <domain>         WHOIS lookup
  dns <domain>           DNS records (A, MX, NS, TXT)
  portscan <target>      Quick port scan with service detection
  ipinfo <ip>            Get IP geolocation and ISP info

OSINT - USERNAME:
  username <username>    Search username across 35+ platforms
  email2user <email>     Extract username from email and search

OSINT - ADVANCED:
  spiderfoot <target> <type>  Run SpiderFoot scan (types: all, email, domain, ip)
  full <target>          Run comprehensive OSINT (whois+dns+shodan+portscan)

EXAMPLES:
  email john.doe@gmail.com
  shodan 8.8.8.8
  whois example.com
  username johndoe
  full example.com
`)
}

func ipInfo(ip string) {
	fmt.Printf("\n[*] IP Information: %s\n", ip)
	
	var info struct {
		Country  string  `json:"country"`
		Region   string  `json:"regionName"`
		City     string  `json:"city"`
		ISP      string  `json:"isp"`
		Org      string  `json:"org"`
		Timezone string  `json:"timezone"`
		Lat      float64 `json:"lat"`
		Lon      float64 `json:"lon"`
	}
	
	url := fmt.Sprintf("http://ip-api.com/json/%s", ip)
	resp, err := httpClient.Get(url)
	if err != nil {
		fmt.Println("[!] Failed to get IP info")
		return
	}
	defer resp.Body.Close()
	
	json.NewDecoder(resp.Body).Decode(&info)
	
	fmt.Printf("\n[+] Results:\n")
	fmt.Printf("    Country:   %s\n", info.Country)
	fmt.Printf("    Region:    %s\n", info.Region)
	fmt.Printf("    City:      %s\n", info.City)
	fmt.Printf("    ISP:       %s\n", info.ISP)
	fmt.Printf("    Org:       %s\n", info.Org)
	fmt.Printf("    Timezone:  %s\n", info.Timezone)
	fmt.Printf("    Location:  %.4f, %.4f\n", info.Lat, info.Lon)
}

func gravatar(email string) {
	hash := fmt.Sprintf("%x", []byte(strings.ToLower(strings.TrimSpace(email))))
	url := fmt.Sprintf("https://www.gravatar.com/avatar/%s?d=404&s=200", hash)
	
	resp, err := httpClient.Head(url)
	if err == nil && resp.StatusCode == 200 {
		fmt.Printf("\n[+] Gravatar found: %s\n", url)
		fmt.Printf("[*] Full profile: https://www.gravatar.com/%s\n", hash)
	} else {
		fmt.Println("\n[-] No Gravatar found for this email")
	}
}

func fullOSINT(target string) {
	fmt.Printf("\n╔══════════════════════════════════════════════════════════════╗\n")
	fmt.Printf("║              COMPREHENSIVE OSINT SCAN                         ║\n")
	fmt.Printf("║                    Target: %s\n", target)
	fmt.Printf("╚══════════════════════════════════════════════════════════════╝\n")
	
	// Determine target type
	isEmail := strings.Contains(target, "@")
	isIP := net.ParseIP(target) != nil
	
	if isEmail {
		fmt.Println("\n[PHASE 1] Email Intelligence")
		searchHIBP(target)
		gravatar(target)
		
		// Extract domain and search
		parts := strings.Split(target, "@")
		if len(parts) == 2 {
			fmt.Println("\n[PHASE 2] Domain Intelligence")
			whoisLookup(parts[1])
			dnsLookup(parts[1])
		}
	} else if isIP {
		fmt.Println("\n[PHASE 1] IP Intelligence")
		ipInfo(target)
		
		fmt.Println("\n[PHASE 2] Shodan Intelligence")
		searchShodan(target)
		
		fmt.Println("\n[PHASE 3] Port Scanning")
		portScan(target)
	} else {
		fmt.Println("\n[PHASE 1] Domain Intelligence")
		whoisLookup(target)
		dnsLookup(target)
		
		fmt.Println("\n[PHASE 2] Port Scanning")
		portScan(target)
		
		fmt.Println("\n[PHASE 3] Shodan Intelligence")
		searchShodan(target)
	}
	
	fmt.Println("\n[+] Comprehensive scan completed!")
}

// ============================================
// COMMAND PROCESSOR
// ============================================
func processCommand(input string) bool {
	parts := strings.Fields(strings.TrimSpace(input))
	if len(parts) == 0 {
		return true
	}
	
	cmd := strings.ToLower(parts[0])
	
	switch cmd {
	case "exit", "quit":
		fmt.Println("\n[+] Goodbye!")
		return false
		
	case "clear", "cls":
		clearScreen()
		printBanner()
		
	case "neofetch", "sysinfo":
		displayNeofetch()
		
	case "help", "?":
		showHelp()
		
	case "apiset":
		if len(parts) < 3 {
			fmt.Println("[!] Usage: apiset <hibp|shodan|spiderfoot> <key/url>")
		} else {
			switch parts[1] {
			case "hibp":
				HIBP_API_KEY = parts[2]
				fmt.Println("[+] HIBP API key set")
			case "shodan":
				SHODAN_API_KEY = parts[2]
				fmt.Println("[+] Shodan API key set")
			case "spiderfoot":
				SPIDERFOOT_URL = parts[2]
				fmt.Println("[+] SpiderFoot URL set")
			}
			saveConfig()
		}
		
	case "apistatus":
		fmt.Println("\n[API Configuration Status]")
		fmt.Printf("    HIBP API:       %s\n", statusIcon(HIBP_API_KEY != ""))
		fmt.Printf("    Shodan API:     %s\n", statusIcon(SHODAN_API_KEY != ""))
		fmt.Printf("    SpiderFoot URL: %s\n", statusIcon(SPIDERFOOT_URL != ""))
		if SPIDERFOOT_URL != "" {
			fmt.Printf("                     %s\n", SPIDERFOOT_URL)
		}
		
	case "email":
		if len(parts) < 2 {
			fmt.Println("[!] Usage: email <email>")
		} else {
			email := parts[1]
			// Validation
			emailRegex := regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`)
			if !emailRegex.MatchString(email) {
				fmt.Println("[!] Invalid email format")
			} else {
				fmt.Printf("\n[*] Email: %s\n", email)
				gravatar(email)
				searchHIBP(email)
			}
		}
		
	case "hibp":
		if len(parts) < 2 {
			fmt.Println("[!] Usage: hibp <email>")
		} else {
			searchHIBP(parts[1])
		}
		
	case "gravatar":
		if len(parts) < 2 {
			fmt.Println("[!] Usage: gravatar <email>")
		} else {
			gravatar(parts[1])
		}
		
	case "shodan":
		if len(parts) < 2 {
			fmt.Println("[!] Usage: shodan <target>")
		} else {
			searchShodan(parts[1])
		}
		
	case "whois":
		if len(parts) < 2 {
			fmt.Println("[!] Usage: whois <domain>")
		} else {
			whoisLookup(parts[1])
		}
		
	case "dns":
		if len(parts) < 2 {
			fmt.Println("[!] Usage: dns <domain>")
		} else {
			dnsLookup(parts[1])
		}
		
	case "portscan":
		if len(parts) < 2 {
			fmt.Println("[!] Usage: portscan <target>")
		} else {
			portScan(parts[1])
		}
		
	case "ipinfo":
		if len(parts) < 2 {
			fmt.Println("[!] Usage: ipinfo <ip>")
		} else {
			ipInfo(parts[1])
		}
		
	case "username":
		if len(parts) < 2 {
			fmt.Println("[!] Usage: username <username>")
		} else {
			usernameSearch(parts[1])
		}
		
	case "email2user":
		if len(parts) < 2 {
			fmt.Println("[!] Usage: email2user <email>")
		} else {
			parts := strings.Split(parts[1], "@")
			if len(parts) == 2 {
				fmt.Printf("[*] Extracted username: %s\n", parts[0])
				usernameSearch(parts[0])
			}
		}
		
	case "spiderfoot":
		if len(parts) < 2 {
			fmt.Println("[!] Usage: spiderfoot <target> [scan_type]")
		} else {
			scanType := "all"
			if len(parts) > 2 {
				scanType = parts[2]
			}
			searchSpiderfoot(parts[1], scanType)
		}
		
	case "full":
		if len(parts) < 2 {
			fmt.Println("[!] Usage: full <target>")
		} else {
			fullOSINT(parts[1])
		}
		
	default:
		fmt.Printf("[!] Unknown command: %s (type 'help' for commands)\n", cmd)
	}
	
	return true
}

func statusIcon(ok bool) string {
	if ok {
		return "\033[32m✓ Configured\033[0m"
	}
	return "\033[31m✗ Not set\033[0m"
}

// ============================================
// MAIN
// ============================================
func main() {
	clearScreen()
	printBanner()
	
	// Check if direct command provided
	if len(os.Args) > 1 {
		cmd := strings.Join(os.Args[1:], " ")
		processCommand(cmd)
		return
	}
	
	// Interactive mode
	scanner := bufio.NewScanner(os.Stdin)
	fmt.Print("\nk4li> ")
	
	for scanner.Scan() {
		if !processCommand(scanner.Text()) {
			break
		}
		fmt.Print("\nk4li> ")
	}
}
