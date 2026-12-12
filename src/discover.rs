//! Email discovery (P1 — theHarvester parity, with safer SMTP probes).
//!
//! Sources, in order of cost:
//!   1. crt.sh — Certificate Transparency SANs. Free, no auth.
//!   2. DNS SOA RNAME — the responsible-party email baked into SOA.
//!   3. Pattern guessing — first.last / f.last / firstlast / etc.
//!      Validated with SMTP RCPT TO against the domain's MX hosts.
//!   4. EmailRep.io reputation — free tier, no key. Per-address.
//!   5. Catch-all detection — probe a random non-existent address.
//!      If accepted, every guess is "valid" so we suppress them.
//!
//! Schema stays *separate* from `EmailReport` (the `scan` subcommand's
//! output). Platform's `cymail_runner.py` only parses `scan` output —
//! `discover` is a brand-new surface, so it can't break the existing
//! integration.

use std::collections::HashSet;
use std::time::Duration;

use futures::FutureExt;
use hickory_resolver::Resolver;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// One discovered email + everything we know about it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredEmail {
    pub address:    String,
    pub source:     String,            // crt.sh / dns-soa / pattern / etc.
    pub validated:  Option<bool>,      // Some(true) = MX RCPT TO accepted
    pub reputation: Option<Reputation>,
}

/// EmailRep.io-shaped reputation snapshot. Fields kept minimal and
/// stable so they survive the free→paid tier shift.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reputation {
    pub source:     String,
    pub score:      Option<i32>,       // 0–100 if provider returns one
    pub suspicious: Option<bool>,
    pub references: Option<i32>,
    pub blacklisted: Option<bool>,
    pub malicious:   Option<bool>,
    pub credentials_leaked: Option<bool>,
    pub data_breach:        Option<bool>,
    pub raw: Option<serde_json::Value>,
}

/// One discovered host / subdomain + the passive source that surfaced it
/// and any IPs it resolves to. theHarvester-parity host output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredHost {
    pub host:   String,
    pub source: String,        // crtsh / certspotter / hackertarget / ...
    pub ips:    Vec<String>,   // resolved A/AAAA, may be empty
}

/// Top-level discover report — emitted as JSON when --format=json.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryReport {
    pub domain:           String,
    pub scanned_at:       String,
    pub mx_hosts:         Vec<String>,
    pub catch_all:        Option<bool>,
    pub emails:           Vec<DiscoveredEmail>,
    /// Passive host/subdomain harvest (theHarvester parity). Additive —
    /// older consumers that only read `emails` keep working.
    #[serde(default)]
    pub hosts:            Vec<DiscoveredHost>,
    /// Union of all IPs the discovered hosts resolve to.
    #[serde(default)]
    pub ip_addresses:     Vec<String>,
    pub sources_queried:  Vec<String>,
    pub elapsed_ms:       u64,
}

/// One-shot orchestrator. `opts` tunes which sources to run; pattern
/// validation + catch-all probes are skipped when `--no-smtp`.
pub struct DiscoverOpts {
    pub use_crtsh:        bool,
    pub use_dns_soa:      bool,
    pub use_patterns:     bool,
    pub use_reputation:   bool,
    pub use_smtp_validate: bool,
    pub seed_names:       Vec<String>,   // patterns to guess from
    pub http_timeout:     Duration,
    pub smtp_timeout:     Duration,
    /// theHarvester-parity passive host/subdomain harvesting.
    pub use_hosts:        bool,
    /// Restrict host harvest to these source names (empty = all free sources).
    pub host_sources:     Vec<String>,
    /// Resolve discovered hosts to IPs (bounded).
    pub resolve_ips:      bool,
    /// Max results kept per source (`-l`); 0 = unlimited.
    pub per_source_limit: usize,
}

impl Default for DiscoverOpts {
    fn default() -> Self {
        Self {
            use_crtsh:         true,
            use_dns_soa:       true,
            use_patterns:      true,
            use_reputation:    true,
            use_smtp_validate: true,
            // Default seed list — short, well-known. Operators can
            // pass --seed name1,name2 to supplement.
            seed_names: vec![
                "admin".into(), "info".into(), "contact".into(), "hello".into(),
                "support".into(), "sales".into(), "security".into(), "abuse".into(),
                "postmaster".into(), "webmaster".into(), "noreply".into(), "no-reply".into(),
                "press".into(), "legal".into(), "privacy".into(), "billing".into(),
            ],
            http_timeout: Duration::from_secs(10),
            smtp_timeout: Duration::from_secs(8),
            use_hosts:        true,
            host_sources:     Vec::new(),   // all free sources
            resolve_ips:      true,
            per_source_limit: 0,            // unlimited unless -l given
        }
    }
}

/// Free, no-key passive host/subdomain sources. The value is a URL
/// template (`{D}` → domain). Each response is fetched as text and
/// scanned for `*.<domain>` hostnames, so a provider changing its JSON
/// shape never breaks harvesting. Mirrors theHarvester's free `-b` set
/// (crtsh, certspotter, urlscan, hackertarget, waybackarchive, rapiddns)
/// plus OTX / anubis / threatminer. commoncrawl is handled separately
/// (two-step index lookup); dnsdumpster is omitted — it needs a CSRF
/// token/API key and theHarvester itself routinely fails it.
const HOST_SOURCES: &[(&str, &str)] = &[
    ("crtsh",        "https://crt.sh/?q=%25.{D}&output=json"),
    ("certspotter",  "https://api.certspotter.com/v1/issuances?domain={D}&include_subdomains=true&expand=dns_names"),
    ("hackertarget", "https://api.hackertarget.com/hostsearch/?q={D}"),
    ("otx",          "https://otx.alienvault.com/api/v1/indicators/domain/{D}/passive_dns"),
    ("anubis",       "https://jldc.me/anubis/subdomains/{D}"),
    ("threatminer",  "https://api.threatminer.org/v2/domain.php?q={D}&rt=5"),
    ("urlscan",      "https://urlscan.io/api/v1/search/?q=domain:{D}&size=100"),
    ("wayback",      "http://web.archive.org/cdx/search/cdx?url=*.{D}&output=text&fl=original&collapse=urlkey&limit=10000"),
    ("rapiddns",     "https://rapiddns.io/subdomain/{D}?full=1"),
];

pub async fn run(domain: &str, opts: &DiscoverOpts) -> DiscoveryReport {
    let started = std::time::Instant::now();
    let mut emails: Vec<DiscoveredEmail> = Vec::new();
    let mut seen:   HashSet<String>      = HashSet::new();
    let mut sources_queried = Vec::new();

    let mx_hosts = resolve_mx(domain).await;

    // 1. crt.sh — SAN emails on certs issued for this domain
    if opts.use_crtsh {
        sources_queried.push("crt.sh".to_string());
        if let Ok(hits) = crtsh_emails(domain, opts.http_timeout).await {
            for addr in hits {
                if seen.insert(addr.to_lowercase()) {
                    emails.push(DiscoveredEmail {
                        address: addr, source: "crt.sh".into(),
                        validated: None, reputation: None,
                    });
                }
            }
        }
    }

    // 2. DNS SOA RNAME
    if opts.use_dns_soa {
        sources_queried.push("dns-soa".to_string());
        if let Some(addr) = dns_soa_email(domain).await {
            if seen.insert(addr.to_lowercase()) {
                emails.push(DiscoveredEmail {
                    address: addr, source: "dns-soa".into(),
                    validated: None, reputation: None,
                });
            }
        }
    }

    // 3. Pattern guessing (seed-name @ domain). Always cheap to add;
    //    SMTP validation gates the noise.
    if opts.use_patterns {
        sources_queried.push("pattern".to_string());
        for name in &opts.seed_names {
            let addr = format!("{name}@{domain}");
            if seen.insert(addr.to_lowercase()) {
                emails.push(DiscoveredEmail {
                    address: addr, source: "pattern".into(),
                    validated: None, reputation: None,
                });
            }
        }
    }

    // 4. Catch-all probe — once, against the first MX. Validation
    //    results are meaningless when catch_all=true (server accepts
    //    every RCPT), so we record the bit and skip SMTP validation.
    let catch_all = if opts.use_smtp_validate && !mx_hosts.is_empty() {
        sources_queried.push("smtp-catchall-probe".to_string());
        Some(probe_catch_all(&mx_hosts[0], domain, opts.smtp_timeout).await)
    } else {
        None
    };

    // 5. SMTP RCPT TO validation for pattern guesses (only when NOT
    //    catch-all). crt.sh / dns-soa addresses are not validated —
    //    they're already confirmed by their source.
    if opts.use_smtp_validate && catch_all == Some(false) && !mx_hosts.is_empty() {
        sources_queried.push("smtp-validate".to_string());
        for em in emails.iter_mut().filter(|e| e.source == "pattern") {
            em.validated = Some(
                rcpt_to(&mx_hosts[0], &em.address, opts.smtp_timeout).await
            );
        }
    }

    // 6. Reputation lookup for every validated or sourced email.
    //    Free EmailRep.io tier — 1 req/s soft limit, no key needed.
    if opts.use_reputation {
        sources_queried.push("emailrep.io".to_string());
        for em in emails.iter_mut() {
            // Only lookup confirmed (validated or sourced) addresses
            // to keep the request count low.
            let confirmed = em.source != "pattern" || em.validated == Some(true);
            if !confirmed { continue; }
            em.reputation = emailrep_lookup(&em.address, opts.http_timeout).await.ok();
        }
    }

    // 7. Passive host/subdomain harvest (theHarvester parity) + search-engine
    //    email harvest. Every source is fetched concurrently and failures are
    //    swallowed per-source so one dead provider never sinks the run.
    let mut hosts: Vec<DiscoveredHost> = Vec::new();
    let mut ip_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if opts.use_hosts {
        let client = http_client(opts.http_timeout);
        let want = |n: &str| {
            opts.host_sources.is_empty()
                || opts.host_sources.iter().any(|s| s.eq_ignore_ascii_case(n))
        };
        let lim = opts.per_source_limit;

        let mut names: Vec<String> = Vec::new();
        let mut futs: Vec<futures::future::BoxFuture<'static, Vec<String>>> = Vec::new();
        for (n, tmpl) in HOST_SOURCES {
            if !want(n) { continue; }
            let (c, url, d) = (client.clone(), tmpl.replace("{D}", domain), domain.to_string());
            names.push((*n).to_string());
            futs.push(async move { cap(fetch_hosts(&c, &url, &d).await, lim) }.boxed());
        }
        if want("commoncrawl") {
            let (c, d) = (client.clone(), domain.to_string());
            names.push("commoncrawl".to_string());
            futs.push(async move { cap(commoncrawl_hosts(&c, &d).await, lim) }.boxed());
        }

        let results = futures::future::join_all(futs).await;
        let mut host_seen: HashSet<String> = HashSet::new();
        for (n, res) in names.iter().zip(results) {
            sources_queried.push(n.clone());
            for h in res {
                if host_seen.insert(h.clone()) {
                    hosts.push(DiscoveredHost { host: h, source: n.clone(), ips: Vec::new() });
                }
            }
        }
        hosts.sort_by(|a, b| a.host.cmp(&b.host));

        // Search-engine email harvest (DuckDuckGo + Bing HTML, best-effort).
        if want("search") {
            sources_queried.push("search".to_string());
            for addr in search_emails(&client, domain).await {
                if seen.insert(addr.to_lowercase()) {
                    emails.push(DiscoveredEmail {
                        address: addr, source: "search".into(),
                        validated: None, reputation: None,
                    });
                }
            }
        }

        // Resolve discovered hosts to IPs (bounded to keep DNS load sane).
        if opts.resolve_ips && !hosts.is_empty() {
            sources_queried.push("dns-resolve".to_string());
            if let Ok(b) = Resolver::builder_tokio() {
                let resolver = b.build();
                let cap_n = hosts.len().min(200);
                let targets: Vec<String> = hosts[..cap_n].iter().map(|h| h.host.clone()).collect();
                let res = futures::future::join_all(targets.iter().map(|h| {
                    let r = &resolver;
                    async move {
                        match r.lookup_ip(h.as_str()).await {
                            Ok(l) => l.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
                            Err(_) => Vec::new(),
                        }
                    }
                })).await;
                for (i, ips) in res.into_iter().enumerate() {
                    for ip in &ips { ip_set.insert(ip.clone()); }
                    hosts[i].ips = ips;
                }
            }
        }
    }

    DiscoveryReport {
        domain:           domain.into(),
        scanned_at:       chrono::Utc::now().to_rfc3339(),
        mx_hosts,
        catch_all,
        emails,
        hosts,
        ip_addresses:     ip_set.into_iter().collect(),
        sources_queried,
        elapsed_ms:       started.elapsed().as_millis() as u64,
    }
}

// ─────────────────────────────────────────────────────────────────────
// crt.sh — Certificate Transparency. SAN entries that look like emails
// (`rfc822Name`) get extracted. Free API, JSON output.
// ─────────────────────────────────────────────────────────────────────
async fn crtsh_emails(domain: &str, t: Duration) -> Result<Vec<String>, reqwest::Error> {
    let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
    let client = reqwest::Client::builder()
        .timeout(t)
        .user_agent(format!("cymail/{}", env!("CARGO_PKG_VERSION")))
        .build()?;
    let body: serde_json::Value = client.get(&url).send().await?.json().await?;
    let mut out = Vec::new();
    if let Some(arr) = body.as_array() {
        for entry in arr {
            // crt.sh returns `name_value` with newline-separated SANs.
            // Some are email addresses (mostly older S/MIME certs),
            // most are DNS names. Extract anything containing "@".
            if let Some(v) = entry.get("name_value").and_then(|v| v.as_str()) {
                for line in v.split('\n') {
                    let trim = line.trim().trim_matches('*').trim_matches('.');
                    if trim.contains('@') && trim.ends_with(domain) {
                        out.push(trim.to_string());
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

// ─────────────────────────────────────────────────────────────────────
// DNS SOA RNAME — the second word of the SOA record, with the first
// `.` translated to `@`. "ns1.example.com hostmaster.example.com 2024"
// → "hostmaster@example.com". Often the only "real" contact on a
// neglected domain.
// ─────────────────────────────────────────────────────────────────────
async fn dns_soa_email(domain: &str) -> Option<String> {
    let resolver = Resolver::builder_tokio().ok()?.build();
    let resp = resolver.soa_lookup(domain).await.ok()?;
    let soa = resp.iter().next()?;
    let rname = soa.rname().to_string();
    // hostmaster.example.com. → hostmaster@example.com
    let trimmed = rname.trim_end_matches('.');
    let (local, dom) = trimmed.split_once('.')?;
    Some(format!("{local}@{dom}"))
}

// ─────────────────────────────────────────────────────────────────────
// MX resolution — sorted by priority. Caller picks the lowest-pref MX
// for SMTP probes.
// ─────────────────────────────────────────────────────────────────────
async fn resolve_mx(domain: &str) -> Vec<String> {
    let Ok(builder) = Resolver::builder_tokio() else { return Vec::new(); };
    let resolver = builder.build();
    let mut mxs: Vec<(u16, String)> = Vec::new();
    if let Ok(resp) = resolver.mx_lookup(domain).await {
        for r in resp.iter() {
            mxs.push((r.preference(), r.exchange().to_string().trim_end_matches('.').to_string()));
        }
    }
    mxs.sort_by_key(|(p, _)| *p);
    mxs.into_iter().map(|(_, h)| h).collect()
}

// ─────────────────────────────────────────────────────────────────────
// SMTP catch-all probe. Connects to MX:25, EHLO + MAIL FROM + RCPT TO
// to a long random local-part. If the server says 250 (accepted), the
// domain accepts every recipient → catch_all=true.
// ─────────────────────────────────────────────────────────────────────
async fn probe_catch_all(mx: &str, domain: &str, t: Duration) -> bool {
    use rand::Rng;
    let nonce: String = (0..24)
        .map(|_| {
            let c = rand::thread_rng().gen_range(b'a'..=b'z');
            c as char
        })
        .collect();
    let addr = format!("definitely-{nonce}@{domain}");
    rcpt_to(mx, &addr, t).await
}

// ─────────────────────────────────────────────────────────────────────
// SMTP RCPT TO validation. Returns true on a 250 response. Falls back
// to false on network errors / 550 / 553 / 421 to keep the result
// strictly "validated".
//
// Sends a clean QUIT after the RCPT so we don't leave the server
// holding state. Never actually sends DATA — the RCPT TO is enough to
// learn whether the address exists.
// ─────────────────────────────────────────────────────────────────────
async fn rcpt_to(mx: &str, address: &str, t: Duration) -> bool {
    let f = async {
        let mut stream = TcpStream::connect((mx, 25u16)).await.ok()?;
        let (r, mut w) = stream.split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();

        // Greeting
        reader.read_line(&mut line).await.ok()?;
        if !line.starts_with("220") { return None; }
        line.clear();

        w.write_all(format!("EHLO cymail.cybrium.ai\r\n").as_bytes()).await.ok()?;
        // Drain EHLO multi-line response
        loop {
            reader.read_line(&mut line).await.ok()?;
            // multi-line responses use "250-..." then final "250 ..."
            if line.starts_with("250 ") { break; }
            if !line.starts_with("250-") { return None; }
            line.clear();
        }
        line.clear();

        w.write_all(b"MAIL FROM:<probe@cymail.cybrium.ai>\r\n").await.ok()?;
        reader.read_line(&mut line).await.ok()?;
        if !line.starts_with("250") { return None; }
        line.clear();

        w.write_all(format!("RCPT TO:<{address}>\r\n").as_bytes()).await.ok()?;
        reader.read_line(&mut line).await.ok()?;
        let accepted = line.starts_with("250");

        // Clean up — server stays happy.
        let _ = w.write_all(b"QUIT\r\n").await;

        Some(accepted)
    };
    timeout(t, f).await.ok().flatten().unwrap_or(false)
}

// ─────────────────────────────────────────────────────────────────────
// EmailRep.io free tier (https://emailrep.io/<email>). 1 req/s soft
// rate limit. Returns a minimal reputation snapshot.
// ─────────────────────────────────────────────────────────────────────
async fn emailrep_lookup(email: &str, t: Duration) -> Result<Reputation, reqwest::Error> {
    let url = format!("https://emailrep.io/{}", urlencoding_minimal(email));
    let client = reqwest::Client::builder()
        .timeout(t)
        .user_agent(format!("cymail/{}", env!("CARGO_PKG_VERSION")))
        .build()?;
    let body: serde_json::Value = client.get(&url).send().await?.json().await?;
    let details = body.get("details").cloned().unwrap_or(serde_json::Value::Null);

    Ok(Reputation {
        source:             "emailrep.io".into(),
        score:              body.get("reputation").and_then(|v| v.as_str()).map(grade_to_score),
        suspicious:         body.get("suspicious").and_then(|v| v.as_bool()),
        references:         body.get("references").and_then(|v| v.as_i64()).map(|n| n as i32),
        blacklisted:        details.get("blacklisted").and_then(|v| v.as_bool()),
        malicious:          details.get("malicious_activity").and_then(|v| v.as_bool()),
        credentials_leaked: details.get("credentials_leaked").and_then(|v| v.as_bool()),
        data_breach:        details.get("data_breach").and_then(|v| v.as_bool()),
        raw:                Some(body),
    })
}

fn grade_to_score(grade: &str) -> i32 {
    match grade {
        "high"   => 90,
        "medium" => 60,
        "low"    => 30,
        "none"   => 10,
        _        => 50,
    }
}

// Tiny urlencoder — avoids pulling in the `urlencoding` crate just for
// this one call. Email-local-part safe (covers + . _ - @).
fn urlencoding_minimal(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' |
            b'-' | b'_' | b'.' | b'~' | b'@' | b'+' => (b as char).to_string(),
            _ => format!("%{:02X}", b),
        })
        .collect()
}

// ─────────────────────────────────────────────────────────────────────
// theHarvester-parity passive host/subdomain + search helpers.
// All best-effort: any transport/parse failure yields an empty Vec so a
// single dead provider never sinks the run.
// ─────────────────────────────────────────────────────────────────────

fn http_client(t: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(t)
        .user_agent(format!("cymail/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Truncate to `limit` results (0 = keep all).
fn cap(mut v: Vec<String>, limit: usize) -> Vec<String> {
    if limit > 0 && v.len() > limit { v.truncate(limit); }
    v
}

async fn fetch_text(client: &reqwest::Client, url: &str) -> Option<String> {
    client.get(url).send().await.ok()?.text().await.ok()
}

/// Fetch a source URL and scan the raw body for `*.<domain>` hostnames.
/// Works uniformly across JSON (crt.sh, certspotter, OTX, anubis,
/// threatminer, urlscan), CSV (hackertarget), plain-text (wayback) and
/// HTML (rapiddns) — no per-provider schema coupling.
async fn fetch_hosts(client: &reqwest::Client, url: &str, domain: &str) -> Vec<String> {
    match fetch_text(client, url).await {
        Some(body) => extract_hosts(&body, domain),
        None => Vec::new(),
    }
}

/// CommonCrawl needs two hops: resolve the latest index's cdx-api, then
/// query it. Kept separate from the templated sources for that reason.
async fn commoncrawl_hosts(client: &reqwest::Client, domain: &str) -> Vec<String> {
    let Some(info) = fetch_text(client, "https://index.commoncrawl.org/collinfo.json").await else {
        return Vec::new();
    };
    let Ok(serde_json::Value::Array(arr)) = serde_json::from_str::<serde_json::Value>(&info) else {
        return Vec::new();
    };
    let Some(api) = arr.first().and_then(|e| e.get("cdx-api")).and_then(|v| v.as_str()) else {
        return Vec::new();
    };
    let url = format!("{api}?url=*.{domain}&output=text&fl=url&limit=5000");
    fetch_hosts(client, &url, domain).await
}

/// Search-engine email harvest — DuckDuckGo + Bing HTML, scanned for
/// `<local>@<domain>`. Best-effort (engines may rate-limit/obfuscate).
async fn search_emails(client: &reqwest::Client, domain: &str) -> Vec<String> {
    let urls = [
        format!("https://duckduckgo.com/html/?q=%22%40{domain}%22"),
        format!("https://www.bing.com/search?q=%22%40{domain}%22&count=50"),
    ];
    let mut out = Vec::new();
    for u in urls {
        if let Some(body) = fetch_text(client, &u).await {
            out.extend(extract_emails(&body, domain));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Pull every `*.<domain>` hostname out of arbitrary text. Walks left
/// from each `<domain>` occurrence across valid hostname bytes. Cheap,
/// dependency-free, and format-agnostic.
fn extract_hosts(text: &str, domain: &str) -> Vec<String> {
    let hay = normalize_body(text);
    let bytes = hay.as_bytes();
    let dl = domain.len();
    let dotdom = format!(".{domain}");
    let mut out = Vec::new();
    let mut start = 0usize;
    while let Some(rel) = hay[start..].find(domain) {
        let at = start + rel;
        let end = at + dl;
        // Must be a label boundary on the right (end of string, or a
        // non-hostname byte) so "notexample.com" ≠ "example.com".
        let right_ok = end >= bytes.len() || !is_host_byte(bytes[end]);
        let mut b = at;
        while b > 0 && is_host_byte(bytes[b - 1]) { b -= 1; }
        if right_ok {
            let cand = hay[b..end].trim_matches('.').trim_start_matches("*.");
            // Proper label boundary on the left: the host must BE the apex
            // or a true subdomain (`.<domain>`), so "notexample.com" is out.
            let in_scope = cand == domain || cand.ends_with(&dotdom);
            if in_scope && !cand.contains('@') {
                out.push(cand.to_string());
            }
        }
        start = end;
        if start >= hay.len() { break; }
    }
    out.sort();
    out.dedup();
    out
}

/// Pull every `<local>@<domain>` address out of arbitrary text.
fn extract_emails(text: &str, domain: &str) -> Vec<String> {
    let hay = normalize_body(text);
    let bytes = hay.as_bytes();
    let suffix = format!("@{domain}");
    let sl = suffix.len();
    let mut out = Vec::new();
    let mut start = 0usize;
    while let Some(rel) = hay[start..].find(&suffix) {
        let at = start + rel;          // position of '@'
        let end = at + sl;
        let right_ok = end >= bytes.len() || !is_host_byte(bytes[end]);
        let mut b = at;
        while b > 0 && is_local_byte(bytes[b - 1]) { b -= 1; }
        if right_ok && is_plausible_local(&hay[b..at]) {
            let cand = &hay[b..end];
            if cand.ends_with(domain) {
                out.push(cand.to_string());
            }
        }
        start = end;
        if start >= hay.len() { break; }
    }
    out.sort();
    out.dedup();
    out
}

/// Lowercase + flatten JSON/text escape sequences to spaces so a `\n`
/// separating crt.sh SANs can't glue its `n` onto the next hostname
/// (`\napp.example.com` → ` app.example.com`). Boundary-only — never
/// alters hostname/local-part bytes.
fn normalize_body(text: &str) -> String {
    text.to_lowercase()
        .replace("\\n", " ")
        .replace("\\r", " ")
        .replace("\\t", " ")
        .replace("\\/", "/")
        .replace("\\\"", " ")
}

#[inline]
fn is_host_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_'
}

/// Reject junk local-parts harvested from arbitrary page text —
/// e.g. `22@domain` (a number glued to `@` in search HTML) or `.@domain`.
/// Requires ≥2 chars, at least one ASCII letter, and no leading/trailing
/// or doubled dots. Drops the search-extraction noise seen in the
/// cymail-vs-theHarvester comparison without losing real addresses
/// (legit all-numeric local-parts are vanishingly rare in OSINT).
fn is_plausible_local(local: &str) -> bool {
    local.len() >= 2
        && local.chars().any(|c| c.is_ascii_alphabetic())
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
}

#[inline]
fn is_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_' || b == b'+'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_hosts_pulls_subdomains() {
        let body = r#"[{"name_value":"api.example.com"},{"name_value":"*.app.example.com"}]"#;
        let h = extract_hosts(body, "example.com");
        assert!(h.contains(&"api.example.com".to_string()));
        assert!(h.contains(&"app.example.com".to_string()));
    }

    #[test]
    fn extract_hosts_handles_escaped_newline_separator() {
        // crt.sh raw JSON separates SANs with an escaped \n; the `n` must
        // NOT glue onto the next hostname.
        let body = r#"{"name_value":"example.com\napp.example.com\nwww.example.com"}"#;
        let h = extract_hosts(body, "example.com");
        assert!(h.contains(&"app.example.com".to_string()), "got {h:?}");
        assert!(!h.iter().any(|x| x.starts_with('n')), "escape artifact in {h:?}");
    }

    #[test]
    fn extract_hosts_rejects_suffix_collision() {
        // notexample.com must not match example.com
        let h = extract_hosts("evil-notexample.com here", "example.com");
        assert!(h.is_empty(), "false match: {h:?}");
    }

    #[test]
    fn extract_emails_requires_local_part() {
        let found = extract_emails("contact admin@example.com or just @example.com", "example.com");
        assert!(found.contains(&"admin@example.com".to_string()));
        assert!(!found.iter().any(|e| e.starts_with('@')));
    }

    #[test]
    fn extract_emails_rejects_junk_local_parts() {
        // "22@example.com" is the search-HTML false positive from the
        // cymail-vs-theHarvester run; numeric-only / dotted junk must drop.
        let found = extract_emails(
            "ssh port 22@example.com .@example.com a@example.com admin.ops@example.com x..y@example.com",
            "example.com",
        );
        assert!(found.contains(&"admin.ops@example.com".to_string()), "lost real addr: {found:?}");
        assert!(!found.contains(&"22@example.com".to_string()), "numeric FP kept: {found:?}");
        assert!(!found.iter().any(|e| e.starts_with('.') || e.contains("..")), "dotted junk: {found:?}");
        assert!(!found.contains(&"a@example.com".to_string()), "1-char local kept: {found:?}");
    }

    #[test]
    fn cap_truncates() {
        let v = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        assert_eq!(cap(v.clone(), 2).len(), 2);
        assert_eq!(cap(v, 0).len(), 3);
    }
}
