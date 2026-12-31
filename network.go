package runorask

import (
	"regexp"
	"strings"
)

const network = "uses the network"

var (
	address = regexp.MustCompile(`(?i)^(https?|ftps?|sftp|wss?|ssh|git|tcp|udp)://|^[\w.-]+@[\w.-]+:`)
	webPage = regexp.MustCompile(`(?i)^(https?://)?[a-z0-9][\w.-]*(:\d+)?([/?#][^\s]*)?$`)
)

// maxAddress leaves less room for data in an address.
const maxAddress = 300

// fixed reports whether reading this address sends nothing but the address, and all of that is known.
func (c *checker) fixed(url string) bool {
	return c.webReads && isKnown(url) && len(url) <= maxAddress && webPage.MatchString(url)
}

// address asks about a word that names another machine.
func (p *call) address(word string) {
	if address.MatchString(word) && !localURL.MatchString(word) && !p.fixed(word) {
		p.why(network)
	}
}

// addresses is for programs that could open any address, such as a browser or a downloader.
func (p *call) addresses() {
	if n := len(p.args); p.name == "ffmpeg" && n > 0 && address.MatchString(p.args[n-1].s) && !localURL.MatchString(p.args[n-1].s) { // its last word is the output
		p.why(network)
		return
	}
	for _, a := range p.args {
		p.address(a.s)
		if _, value, ok := strings.Cut(a.s, "="); ok && strings.HasPrefix(a.s, "-") {
			p.address(value)
		}
	}
}

var (
	online = set("gh glab npm pnpm yarn pip pip3 uv cargo go gem aws gcloud gsutil az claude codex gemini llm aichat vercel netlify wrangler heroku fly flyctl")

	// ownService only talks to a registry, or to an account of the user.
	ownService = set("gh glab npm pnpm yarn pip pip3 uv cargo go gem")

	// These options name the server of a database.
	servers = map[string]string{"psql": "-h --host", "pg_dump": "-h --host", "mysql": "-h --host", "mysqldump": "-h --host", "mariadb": "-h --host", "redis-cli": "-h -u", "mongosh": "--host", "clickhouse-client": "-h --host"}
)

// sends asks about programs that would send unknown text away, reach a database elsewhere or serve files.
func (p *call) sends() {
	if online[p.name] && !(p.permissive && ownService[p.name]) && !(len(p.args) > 0 && in("run test t build vet exec fmt check clippy bench generate", p.args[0].s)) {
		for _, a := range p.args {
			if !isKnown(a.s) {
				p.why("sends text to another machine that is only known when it runs")
				return
			}
		}
	}
	if options := servers[p.name]; options != "" {
		for _, host := range p.parse(options).values(options) {
			if !localURL.MatchString(host) && !strings.HasPrefix(host, "/") {
				p.why(network)
				return
			}
		}
	}
	for i, a := range p.args {
		if (p.name == "python" && a.s == "-m" && i+1 < len(p.args) && p.args[i+1].s == "http.server") || (p.name == "php" && a.s == "-S") {
			if all := strings.Join(p.args.texts(), " "); !strings.Contains(all, "127.0.0.1") && !strings.Contains(all, "localhost") {
				p.why("serves files to other machines")
			}
			return
		}
	}
	if p.name == "logger" && p.parse("-n --server").has("-n --server") {
		p.why(network)
	}
}

// lookup judges programs that send a name to a server. The name itself can carry data.
func (p *call) lookup() {
	for _, a := range p.args {
		if strings.HasPrefix(a.s, "-") || localURL.MatchString(a.s) {
			continue
		}
		if !p.webReads || !isKnown(a.s) || len(a.s) > maxAddress {
			p.why(network)
			return
		}
	}
}

func (p *call) openssl() {
	if len(p.args) > 0 && p.args[0].s == "s_client" {
		p.args = p.args[1:]
		if p.in.piped { // it sends its input
			p.why(network)
			return
		}
		p.lookup()
		return
	}
	p.apply(rules["openssl"])
}

const (
	curlReads = "-s -S -f -L -I -i -v -k -g -4 -6 -N -w -m --silent --show-error --fail --fail-with-body --location --head --include --verbose --insecure --globoff --compressed " +
		"--write-out --max-time --connect-timeout --retry --retry-delay --retry-all-errors --max-redirs --http1.1 --http2 --no-progress-meter --url"
	wgetReads = "-q -S -T -t --quiet --server-response --spider --timeout --tries --no-verbose --max-redirect"
)

// reads reports whether curl or wget only shows a page. It lists what is allowed, because other options can send or save something.
func (p *call) reads(url string) bool {
	if !p.fixed(url) {
		return false
	}
	allowed, valued, shown := curlReads, "-o -w -m -X -H -d --output --write-out --max-time --connect-timeout --retry --retry-delay --max-redirs --request --url", true
	switch p.name {
	case "wget":
		allowed, valued, shown = wgetReads, "-O -T -t --output-document --timeout --tries --max-redirect", false
	case "curl":
	default:
		return false
	}
	for _, x := range p.parse(valued).options {
		switch {
		case !strings.HasPrefix(x.name, "--") && len(x.name) > 2: // its letters follow
		case in(allowed, x.name):
			if x.name == "--spider" {
				shown = true
			}
			if !isKnown(x.value) || strings.Contains(x.value, "%output") || strings.HasPrefix(x.value, "@") {
				return false
			}
		case x.name == "-o" || x.name == "--output" || x.name == "-O" || x.name == "--output-document":
			if x.value != "-" && x.value != "/dev/null" {
				return false
			}
			shown = true
		case x.name == "-X" || x.name == "--request":
			if x.value != "GET" && x.value != "HEAD" {
				return false
			}
		default:
			return false
		}
	}
	p.fetched = p.fetched || shown
	return shown
}

// These find code that opens a connection, in the languages that take code as an argument.
var (
	codeOpens = regexp.MustCompile(`\brequests\.\w+\(|\burlopen\(|\burlretrieve\(|\bhttpx\.\w+\(|\baiohttp\.|\bHTTPS?Connection\(|\bsocket\.(socket|create_connection|gethostby\w+|getaddrinfo)\(` +
		`|\b(smtplib|ftplib|telnetlib|paramiko)\.|(^|[^.\w])fetch\(|\bnew (WebSocket|XMLHttpRequest|EventSource)\b|(\brequire\(\s*|\bfrom\s+|\bimport\(\s*)['"](node:)?(https?|http2|net|tls|dgram|dns)(/promises)?['"]` +
		`|\bDeno\.connect|\bBun\.connect|\bNet::|\bopen-uri\b|\bTCPSocket\b|\bIO::Socket|\bLWP::|\bHTTP::Tiny\b|\b(file_get_contents|fopen)\(\s*['"]https?:|\bcurl_init\b|\bfsockopen\b|\bsocket\.http\b|/inet/(tcp|udp)`)
	codeLocal = regexp.MustCompile(`\b(requests\.\w+|urlopen|httpx\.\w+|fetch)\(\s*['"\x60]https?://(localhost|127\.0\.0\.1)[:/'"\x60]`)
	codeGets  = regexp.MustCompile(`\b(requests\.get|urlopen|httpx\.get|fetch)\(\s*['"](https?://[^'"]*)['"]\s*\)`)
)

var pythonNetwork = regexp.MustCompile(`\b(import|from)\s[\w., ]*\b(requests|urllib\w*|httpx|aiohttp|http|socket|smtplib|ftplib|telnetlib|paramiko|asyncio|websockets?)\b|\b__import__\b|\bimport_module\b`)

func (p *call) codeNetwork(code string) {
	if p.permissive {
		if p.name == "python" && !pythonNetwork.MatchString(code) {
			return // it may still edit a file that has such calls
		}
		if code = codeLocal.ReplaceAllString(code, ""); codeOpens.MatchString(code) {
			if codeSends.MatchString(code) {
				p.why(network)
			}
			p.fetches++
		}
		return
	}
	code = codeLocal.ReplaceAllString(code, "")
	code = codeGets.ReplaceAllStringFunc(code, func(get string) string {
		if p.fixed(codeGets.FindStringSubmatch(get)[2]) {
			p.fetched = true
			return ""
		}
		return get
	})
	if codeOpens.MatchString(code) {
		p.why(network)
	}
}
