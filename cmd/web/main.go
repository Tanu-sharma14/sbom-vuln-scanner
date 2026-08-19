// web terminal + HTML report for bomber SBOM scanner
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"sort"
	"time"

	"github.com/CarterPerez-dev/bomber/internal/graph"
	"github.com/CarterPerez-dev/bomber/internal/parser"
	"github.com/CarterPerez-dev/bomber/internal/scanner"
	"github.com/CarterPerez-dev/bomber/internal/vuln"
	"github.com/CarterPerez-dev/bomber/pkg/types"
)

type scanRequest struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
}

type findingOut struct {
	Package     string `json:"package"`
	Version     string `json:"version"`
	Direct      bool   `json:"direct"`
	VulnID      string `json:"vuln_id"`
	FixVersion  string `json:"fix_version"`
	Summary     string `json:"summary"`
	AdvisoryURL string `json:"advisory_url"`
}

type scanResponse struct {
	Path       string       `json:"path"`
	TotalPkgs  int          `json:"total_pkgs"`
	DirectPkgs int          `json:"direct_pkgs"`
	Ecosystems []string     `json:"ecosystems"`
	VulnCount  int          `json:"vuln_count"`
	Findings   []findingOut `json:"findings"`
	ElapsedMs  int64        `json:"elapsed_ms"`
	Error      string       `json:"error,omitempty"`
}

type reportData struct {
	Path           string
	GeneratedAt    string
	TotalPkgs      int
	DirectPkgs     int
	TransitivePkgs int
	Ecosystems     []string
	VulnCount      int
	AffectedPkgs   int
	DirectAffected int
	Elapsed        string
	Groups         []pkgGroup
	Error          string
}

type pkgGroup struct {
	Name     string
	Version  string
	Direct   bool
	Findings []findingOut
}

func main() {
	addr := os.Getenv("BOMBER_WEB_ADDR")
	if addr == "" {
		addr = ":8090"
	}

	http.HandleFunc("/", handleIndex)
	http.HandleFunc("/api/scan", handleScan)
	http.HandleFunc("/report", handleReport)

	log.Printf("bomber web terminal on http://localhost%s", addr)
	log.Fatal(http.ListenAndServe(addr, nil))
}

func handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := indexTmpl.Execute(w, nil); err != nil {
		log.Println("template error:", err)
	}
}

func runScan(ctx context.Context, path, mode string) scanResponse {
	start := time.Now()

	reg := parser.NewRegistry()
	parser.RegisterAll(reg)

	s := scanner.New(reg)
	result, err := s.Scan(path)
	if err != nil {
		return scanResponse{Error: err.Error()}
	}

	resp := scanResponse{
		Path:       path,
		TotalPkgs:  result.TotalPkgs,
		DirectPkgs: result.DirectPkgs,
		Findings:   []findingOut{},
	}

	seenEco := map[string]bool{}
	for _, g := range result.Graphs {
		for _, p := range graph.AllPackages(g) {
			eco := fmt.Sprintf("%v", p.Ecosystem)
			if !seenEco[eco] {
				seenEco[eco] = true
				resp.Ecosystems = append(resp.Ecosystems, eco)
			}
		}
	}
	sort.Strings(resp.Ecosystems)

	if mode == "vuln" && len(result.Graphs) > 0 {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()

		report, err := queryVulns(cctx, result)
		if err == nil && report != nil {
			for _, m := range report.Matches {
				resp.Findings = append(resp.Findings, findingOut{
					Package:     m.Package.Name,
					Version:     m.Package.Version,
					Direct:      m.Package.Direct,
					VulnID:      m.Vulnerability.ID,
					FixVersion:  m.Vulnerability.FixVersion,
					Summary:     m.Vulnerability.Summary,
					AdvisoryURL: advisoryURL(m.Vulnerability.ID),
				})
			}
			resp.VulnCount = len(report.Matches)
		}
	}

	resp.ElapsedMs = time.Since(start).Milliseconds()
	return resp
}

func advisoryURL(id string) string {
	if len(id) > 5 && id[:5] == "GHSA-" {
		return "https://github.com/advisories/" + id
	}
	if len(id) > 4 && id[:4] == "CVE-" {
		return "https://nvd.nist.gov/vuln/detail/" + id
	}
	return "https://osv.dev/vulnerability/" + id
}

func handleScan(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}

	var req scanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request body")
		return
	}
	if req.Path == "" {
		req.Path = "."
	}

	resp := runScan(r.Context(), req.Path, req.Mode)
	if resp.Error != "" {
		writeErr(w, http.StatusBadRequest, resp.Error)
		return
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func handleReport(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	if path == "" {
		path = "."
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	resp := runScan(r.Context(), path, "vuln")

	data := reportData{
		Path:           path,
		GeneratedAt:    time.Now().Format("2 Jan 2006, 15:04"),
		TotalPkgs:      resp.TotalPkgs,
		DirectPkgs:     resp.DirectPkgs,
		TransitivePkgs: resp.TotalPkgs - resp.DirectPkgs,
		Ecosystems:     resp.Ecosystems,
		VulnCount:      resp.VulnCount,
		Elapsed:        fmt.Sprintf("%.1fs", float64(resp.ElapsedMs)/1000),
		Error:          resp.Error,
	}

	idx := map[string]int{}
	for _, f := range resp.Findings {
		key := f.Package + "@" + f.Version
		if i, ok := idx[key]; ok {
			data.Groups[i].Findings = append(data.Groups[i].Findings, f)
			continue
		}
		idx[key] = len(data.Groups)
		data.Groups = append(data.Groups, pkgGroup{
			Name:     f.Package,
			Version:  f.Version,
			Direct:   f.Direct,
			Findings: []findingOut{f},
		})
	}

	sort.SliceStable(data.Groups, func(i, j int) bool {
		if data.Groups[i].Direct != data.Groups[j].Direct {
			return data.Groups[i].Direct
		}
		return len(data.Groups[i].Findings) > len(data.Groups[j].Findings)
	})

	data.AffectedPkgs = len(data.Groups)
	for _, g := range data.Groups {
		if g.Direct {
			data.DirectAffected++
		}
	}

	if err := reportTmpl.Execute(w, data); err != nil {
		log.Println("report template error:", err)
	}
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(scanResponse{Error: msg})
}

func queryVulns(ctx context.Context, result *types.ScanResult) (*types.VulnReport, error) {
	allPkgs := make([]types.Package, 0, len(result.Graphs))
	for _, g := range result.Graphs {
		allPkgs = append(allPkgs, graph.AllPackages(g)...)
	}

	var cache *vuln.Cache
	if c, err := vuln.NewCache(vuln.DefaultCachePath(), 24*time.Hour); err == nil {
		cache = c
		defer func() { _ = cache.Close() }()
	}

	clients := []vuln.Client{vuln.NewOSVClient()}
	if key := os.Getenv("BOMBER_NVD_API_KEY"); key != "" {
		clients = append(clients, vuln.NewNVDClient(vuln.WithNVDAPIKey(key)))
	}

	report := &types.VulnReport{
		TotalPkgs:  result.TotalPkgs,
		DirectPkgs: result.DirectPkgs,
		BySeverity: make(map[types.Severity]int),
	}

	for _, client := range clients {
		var uncached []types.Package
		for _, pkg := range allPkgs {
			if cache != nil {
				if cached, ok, err := cache.Get(pkg.PURL, client.Source()); err == nil && ok {
					report.Matches = append(report.Matches, cached...)
					continue
				}
			}
			uncached = append(uncached, pkg)
		}

		if len(uncached) == 0 {
			continue
		}

		matches, err := client.Query(ctx, uncached)
		if err != nil {
			continue
		}

		byPURL := make(map[string][]types.VulnMatch)
		for _, m := range matches {
			report.Matches = append(report.Matches, m)
			byPURL[m.Package.PURL] = append(byPURL[m.Package.PURL], m)
		}

		if cache != nil {
			for purl, pkgMatches := range byPURL {
				_ = cache.Put(purl, client.Source(), pkgMatches)
			}
		}
	}

	seen := map[string]bool{}
	var deduped []types.VulnMatch
	for _, m := range report.Matches {
		key := m.Package.PURL + "|" + m.Vulnerability.ID
		if seen[key] {
			continue
		}
		seen[key] = true
		deduped = append(deduped, m)
	}
	report.Matches = deduped

	for _, m := range report.Matches {
		report.BySeverity[m.Vulnerability.Severity]++
	}

	return report, nil
}

var reportTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SBOM report - {{.Path}}</title>
<style>
  :root {
    --bg: #0a0d10; --panel: #11161b; --line: #1d252d;
    --fg: #cfd8e3; --dim: #64748b; --accent: #e06c3a;
    --ok: #4ea672; --warn: #d4a237; --bad: #d1495b;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--fg);
    font: 14px/1.6 "Cascadia Mono", "JetBrains Mono", Consolas, ui-monospace, monospace;
  }
  .wrap { max-width: 1080px; margin: 0 auto; padding: 40px 26px 80px; }
  header { border-bottom: 1px solid var(--line); padding-bottom: 22px; margin-bottom: 28px; }
  h1 { margin: 0 0 6px; font-size: 20px; letter-spacing: .04em; }
  h1 span { color: var(--accent); }
  .meta { color: var(--dim); font-size: 12.5px; }
  .meta code { color: var(--fg); }
  .cards { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 34px; }
  .card {
    flex: 1 1 150px; background: var(--panel);
    border: 1px solid var(--line); border-radius: 5px; padding: 16px 18px;
  }
  .card b { display: block; font-size: 24px; font-weight: 600; line-height: 1.2; }
  .card small { color: var(--dim); font-size: 10.5px; letter-spacing: .1em; }
  .card.bad b { color: var(--bad); }
  .card.warn b { color: var(--warn); }
  h2 {
    font-size: 12px; letter-spacing: .13em; color: var(--dim);
    font-weight: 500; margin: 34px 0 14px;
  }
  .pkg {
    background: var(--panel); border: 1px solid var(--line);
    border-radius: 5px; margin-bottom: 14px; overflow: hidden;
  }
  .pkg-head {
    display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap;
    padding: 13px 18px; border-bottom: 1px solid var(--line);
  }
  .pkg-name { font-size: 15px; font-weight: 600; }
  .pkg-ver { color: var(--dim); font-size: 13px; }
  .tag {
    font-size: 10.5px; padding: 2px 8px; border-radius: 3px;
    border: 1px solid var(--line); color: var(--dim); letter-spacing: .06em;
  }
  .tag.direct { border-color: var(--accent); color: var(--accent); }
  .count { margin-left: auto; color: var(--warn); font-size: 12.5px; }
  table { width: 100%; border-collapse: collapse; }
  th {
    text-align: left; padding: 9px 18px; font-size: 10.5px;
    letter-spacing: .1em; color: var(--dim); font-weight: 500;
    border-bottom: 1px solid var(--line);
  }
  td { padding: 10px 18px; border-bottom: 1px solid var(--line); vertical-align: top; font-size: 13px; }
  tr:last-child td { border-bottom: 0; }
  a { color: var(--warn); text-decoration: none; }
  a:hover { text-decoration: underline; }
  .fix { color: var(--ok); }
  .none { color: var(--dim); }
  .empty {
    background: var(--panel); border: 1px solid var(--line);
    border-radius: 5px; padding: 34px; text-align: center; color: var(--ok);
  }
  .err { color: var(--bad); }
  footer {
    margin-top: 46px; padding-top: 18px; border-top: 1px solid var(--line);
    color: var(--dim); font-size: 11.5px;
  }
  @media print {
    body { background: #fff; color: #111; }
    .card, .pkg, .empty { background: #fff; border-color: #ccc; }
    a { color: #444; }
  }
</style>
</head>
<body>
<div class="wrap">

<header>
  <h1>SBOM vulnerability report <span>//</span> bomber</h1>
  <div class="meta">
    target <code>{{.Path}}</code><br>
    generated {{.GeneratedAt}} &nbsp;-&nbsp; scan took {{.Elapsed}}
    {{if .Ecosystems}}&nbsp;-&nbsp; ecosystems: {{range $i, $e := .Ecosystems}}{{if $i}}, {{end}}{{$e}}{{end}}{{end}}
  </div>
</header>

{{if .Error}}
  <div class="empty err">scan failed: {{.Error}}</div>
{{else}}

<div class="cards">
  <div class="card"><b>{{.TotalPkgs}}</b><small>PACKAGES</small></div>
  <div class="card"><b>{{.DirectPkgs}}</b><small>DIRECT</small></div>
  <div class="card"><b>{{.TransitivePkgs}}</b><small>TRANSITIVE</small></div>
  <div class="card bad"><b>{{.VulnCount}}</b><small>ADVISORIES</small></div>
  <div class="card warn"><b>{{.AffectedPkgs}}</b><small>AFFECTED PKGS</small></div>
</div>

{{if .Groups}}
  <h2>AFFECTED PACKAGES - {{.DirectAffected}} DIRECT, {{len .Groups}} TOTAL</h2>

  {{range .Groups}}
  <div class="pkg">
    <div class="pkg-head">
      <span class="pkg-name">{{.Name}}</span>
      <span class="pkg-ver">{{.Version}}</span>
      <span class="tag{{if .Direct}} direct{{end}}">{{if .Direct}}direct{{else}}transitive{{end}}</span>
      <span class="count">{{len .Findings}} advisories</span>
    </div>
    <table>
      <thead><tr><th>ADVISORY</th><th>FIXED IN</th><th>SUMMARY</th></tr></thead>
      <tbody>
      {{range .Findings}}
        <tr>
          <td><a href="{{.AdvisoryURL}}" target="_blank" rel="noopener">{{.VulnID}}</a></td>
          <td class="{{if .FixVersion}}fix{{else}}none{{end}}">{{if .FixVersion}}{{.FixVersion}}{{else}}-{{end}}</td>
          <td>{{if .Summary}}{{.Summary}}{{else}}<span class="none">-</span>{{end}}</td>
        </tr>
      {{end}}
      </tbody>
    </table>
  </div>
  {{end}}
{{else}}
  <div class="empty">no known vulnerabilities matched across {{.TotalPkgs}} packages</div>
{{end}}

{{end}}

<footer>
  advisory data from OSV.dev - report generated by bomber web
</footer>

</div>
</body>
</html>`))

var indexTmpl = template.Must(template.New("index").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>bomber terminal</title>
<style>
  :root {
    --bg: #0a0d10; --fg: #cfd8e3; --dim: #5c6b7a;
    --accent: #e06c3a; --ok: #4ea672; --warn: #d4a237;
    --bad: #d1495b; --cyan: #4aa3c7;
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; margin: 0; }
  body {
    background: var(--bg); color: var(--fg);
    font: 13.5px/1.5 "Cascadia Mono", "JetBrains Mono", Consolas, ui-monospace, monospace;
    display: flex; flex-direction: column;
  }
  .titlebar {
    display: flex; align-items: center; gap: 8px;
    padding: 8px 14px; background: #12171c;
    border-bottom: 1px solid #1e262e; user-select: none;
  }
  .dot { width: 11px; height: 11px; border-radius: 50%; }
  .r { background: #ff5f57; } .y { background: #febc2e; } .g { background: #28c840; }
  .titlebar span { margin-left: 10px; color: var(--dim); font-size: 12px; }
  #screen {
    flex: 1; overflow-y: auto; padding: 14px 18px 40px;
    white-space: pre-wrap; word-break: break-word;
  }
  #screen::-webkit-scrollbar { width: 9px; }
  #screen::-webkit-scrollbar-thumb { background: #1e262e; border-radius: 5px; }
  .line { margin: 0; }
  .cmd { color: var(--fg); }
  .ps1 { color: var(--ok); }
  .path { color: var(--cyan); }
  .info { color: var(--dim); }
  .good { color: var(--ok); }
  .warn { color: var(--warn); }
  .err  { color: var(--bad); }
  .hl   { color: var(--accent); }
  .line a { color: var(--cyan); }
  .inputline { display: flex; align-items: baseline; padding: 0 18px 16px; }
  .inputline .ps1 { white-space: pre; }
  #input {
    flex: 1; background: transparent; border: 0; outline: 0;
    color: var(--fg); font: inherit; padding-left: 6px; caret-color: var(--accent);
  }
</style>
</head>
<body>
<div class="titlebar">
  <div class="dot r"></div><div class="dot y"></div><div class="dot g"></div>
  <span>bomber - sbom vulnerability terminal</span>
</div>

<div id="screen"></div>

<div class="inputline">
  <span class="ps1">bomber<span class="path"> ~</span>$</span>
  <input id="input" autocomplete="off" autofocus spellcheck="false">
</div>

<script>
const screenEl = document.getElementById('screen');
const inputEl  = document.getElementById('input');
const history  = [];
let histIdx = -1;
let busy = false;
let lastPath = '';

function out(text, cls) {
  const p = document.createElement('div');
  p.className = 'line ' + (cls || '');
  p.textContent = text;
  screenEl.appendChild(p);
  screenEl.scrollTop = screenEl.scrollHeight;
  return p;
}

function outHTML(html, cls) {
  const p = document.createElement('div');
  p.className = 'line ' + (cls || '');
  p.innerHTML = html;
  screenEl.appendChild(p);
  screenEl.scrollTop = screenEl.scrollHeight;
  return p;
}

function echo(cmd) {
  outHTML('<span class="ps1">bomber<span class="path"> ~</span>$</span> ' +
          '<span class="cmd">' + esc(cmd) + '</span>');
}

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g,
    c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function pad(s, n) {
  s = String(s == null ? '' : s);
  return s.length >= n ? s.slice(0, n - 1) + ' ' : s + ' '.repeat(n - s.length);
}

const banner = [
  '',
  '   b o m b e r',
  ''
];

function help() {
  out('commands:', 'hl');
  out('  scan <path>     walk the directory, resolve the dependency graph');
  out('  vuln <path>     scan, then match every package against OSV');
  out('  report <path>   open a full HTML report in a new tab');
  out('  clear           wipe the screen');
  out('  help            show this');
  out('');
  out('example:', 'info');
  out('  vuln C:\\Users\\You\\Documents\\my-project', 'info');
  out('');
}

banner.forEach(l => out(l, 'hl'));
out('sbom generator & vulnerability matcher', 'info');
out("type 'help' to get started", 'info');
out('');

async function doScan(path, mode) {
  busy = true;
  const frames = ['|', '/', '-', '\\'];
  let i = 0;
  const label = mode === 'vuln' ? 'scanning + querying OSV ' : 'scanning ';
  const spinner = out(label + frames[0], 'info');
  const timer = setInterval(() => {
    i = (i + 1) % frames.length;
    spinner.textContent = label + frames[i];
  }, 120);

  try {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({path, mode})
    });
    const d = await res.json();
    clearInterval(timer);
    spinner.remove();

    if (d.error) { out('error: ' + d.error, 'err'); out(''); return; }

    lastPath = path;

    out('scanned ' + d.total_pkgs + ' packages (' + d.direct_pkgs +
        ' direct, ' + (d.total_pkgs - d.direct_pkgs) + ' transitive)', 'good');
    out('ecosystems: ' + ((d.ecosystems || []).join(', ') || 'none detected'), 'info');

    if (mode === 'vuln') {
      out('');
      if (!d.findings || d.findings.length === 0) {
        out('no known vulnerabilities matched', 'good');
      } else {
        out(d.findings.length + ' advisories matched', 'warn');
        out('');
        out(pad('PACKAGE', 26) + pad('VERSION', 14) +
            pad('DEPTH', 12) + pad('ADVISORY', 24) + 'FIX', 'info');
        out('-'.repeat(88), 'info');
        d.findings.forEach(f => {
          out(pad(f.package, 26) + pad(f.version, 14) +
              pad(f.direct ? 'direct' : 'transitive', 12) +
              pad(f.vuln_id, 24) + (f.fix_version || '-'),
              f.direct ? 'warn' : '');
        });
        out('');
        outHTML("run <span class='hl'>report " + esc(path) +
                "</span> for the full HTML report", 'info');
      }
    }
    out('');
    out('done in ' + (d.elapsed_ms / 1000).toFixed(1) + 's', 'info');
    out('');
  } catch (e) {
    clearInterval(timer);
    spinner.remove();
    out('error: ' + e.message, 'err');
    out('');
  } finally {
    busy = false;
    inputEl.focus();
  }
}

function openReport(path) {
  const url = '/report?path=' + encodeURIComponent(path);
  out('opening HTML report in a new tab...', 'info');
  outHTML("if it did not open: <a href='" + esc(url) +
          "' target='_blank' rel='noopener'>" + esc(url) + "</a>", 'info');
  out('');
  window.open(url, '_blank');
}

function handle(raw) {
  const line = raw.trim();
  if (!line) return;

  history.push(line);
  histIdx = history.length;

  const sp = line.indexOf(' ');
  const cmd = (sp === -1 ? line : line.slice(0, sp)).toLowerCase();
  const arg = sp === -1 ? '' : line.slice(sp + 1).trim().replace(/^["']|["']$/g, '');

  if (cmd === 'clear') { screenEl.innerHTML = ''; return; }
  if (cmd === 'help')  { help(); return; }

  if (cmd === 'report') {
    const p = arg || lastPath;
    if (!p) { out('usage: report <path>', 'err'); out(''); return; }
    openReport(p);
    return;
  }

  if (cmd === 'scan' || cmd === 'vuln') {
    if (!arg) { out('usage: ' + cmd + ' <path>', 'err'); out(''); return; }
    doScan(arg, cmd);
    return;
  }

  out("command not found: " + cmd + "  (try 'help')", 'err');
  out('');
}

inputEl.addEventListener('keydown', e => {
  if (e.key === 'Enter') {
    if (busy) return;
    const v = inputEl.value;
    echo(v);
    inputEl.value = '';
    handle(v);
  } else if (e.key === 'ArrowUp') {
    e.preventDefault();
    if (histIdx > 0) { histIdx--; inputEl.value = history[histIdx]; }
  } else if (e.key === 'ArrowDown') {
    e.preventDefault();
    if (histIdx < history.length - 1) { histIdx++; inputEl.value = history[histIdx]; }
    else { histIdx = history.length; inputEl.value = ''; }
  }
});

document.addEventListener('click', e => {
  if (e.target.tagName !== 'A') inputEl.focus();
});
</script>
</body>
</html>`))
