// Package main implements a high-performance, concurrent Cloudflare IP scanner.
//
// It fetches Cloudflare's published CIDR ranges (IPv4 by default, IPv6 optional),
// streamingly enumerates every host address inside each range, performs
// concurrent TCP-handshake probes with precise RTT measurement, and finally
// runs a real-world HTTPS download benchmark against the lowest-latency IPs.
//
// Build:    go build -o cfscanner -ldflags="-s -w" cfscanner.go
// Run:      ./cfscanner -ports 443 -workers 500 -tcp-timeout 800 -top 10
package main

import (
    "bufio"
    "context"
    "crypto/tls"
    "encoding/csv"
    "encoding/json"
    "flag"
    "fmt"
    "io"
    "math"
    "net"
    "net/http"
    "net/netip"
    "os"
    "os/signal"
    "runtime"
    "sort"
    "strconv"
    "strings"
    "sync"
    "sync/atomic"
    "syscall"
    "time"
)

// ─── Constants ──────────────────────────────────────────────────────────────

const (
    cfIPv4URL   = "https://www.cloudflare.com/ips-v4"
    cfIPv6URL   = "https://www.cloudflare.com/ips-v6"
    cfSpeedHost = "speed.cloudflare.com"
    cfSpeedPath = "/__down?bytes="
    userAgent   = "cfscanner/1.0 (+https://github.com/example/cfscanner)"
)

// fallbackIPv4 is used if the live fetch from cloudflare.com fails. It mirrors
// Cloudflare's published IPv4 ranges and should be refreshed periodically.
var fallbackIPv4 = []string{
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
}

// ─── Types ───────────────────────────────────────────────────────────────────

// Config holds every runtime-tunable scanner parameter.
type Config struct {
    Ports        []int
    Workers      int
    TCPTimeout   time.Duration
    RTTSamples   int
    TopN         int
    SpeedBytes   int
    SpeedTimeout time.Duration
    UseIPv6      bool
    OutputFormat string
    OutputFile   string
    MaxRTT       time.Duration
    CIDRFile     string
    Verbose      bool
}

// ScanResult captures the outcome of probing a single IP. Fields are exported
// so that json.Marshal can encode them directly.
type ScanResult struct {
    IP        string  `json:"ip"`
    Port      int     `json:"port"`
    RTTMs     float64 `json:"rtt_ms"`
    Alive     bool    `json:"alive"`
    SpeedMbps float64 `json:"speed_mbps"`
    TestedAt  string  `json:"tested_at"`
}

// ─── Flag parsing ───────────────────────────────────────────────────────────

// parseFlags builds a Config from command-line arguments, validating ranges.
func parseFlags() *Config {
    portsStr := flag.String("ports", "443", "Comma-separated TCP ports (e.g. 443,80,8443)")
    workers := flag.Int("workers", 500, "Maximum concurrent scanner goroutines")
    tcpTimeoutMs := flag.Int("tcp-timeout", 800, "TCP handshake timeout (ms)")
    rttSamples := flag.Int("rtt-samples", 3, "RTT samples per IP:port (minimum used)")
    topN := flag.Int("top", 10, "Top-N lowest-RTT IPs to speed-test")
    speedBytes := flag.Int("speed-bytes", 1_000_000, "Bytes to download for speed test")
    speedTimeoutMs := flag.Int("speed-timeout", 3000, "Speed-test timeout (ms)")
    useIPv6 := flag.Bool("ipv6", false, "Also scan Cloudflare IPv6 ranges")
    format := flag.String("format", "csv", "Output format: csv|json")
    outFile := flag.String("out", "results.csv", "Output file path")
    maxRTTms := flag.Int("max-rtt", 500, "Discard IPs whose RTT exceeds this (ms)")
    cidrFile := flag.String("cidr-file", "", "Optional local CIDR list (one per line)")
    verbose := flag.Bool("v", false, "Verbose progress logging")
    flag.Parse()

    ports, err := parsePorts(*portsStr)
    if err != nil {
        fmt.Fprintf(os.Stderr, "[fatal] invalid -ports: %v\n", err)
        os.Exit(2)
    }
    if *workers < 1 {
        fmt.Fprintln(os.Stderr, "[fatal] -workers must be ≥ 1")
        os.Exit(2)
    }
    fmtLow := strings.ToLower(*format)
    if fmtLow != "csv" && fmtLow != "json" {
        fmt.Fprintln(os.Stderr, "[fatal] -format must be csv or json")
        os.Exit(2)
    }

    return &Config{
        Ports:        ports,
        Workers:      *workers,
        TCPTimeout:   time.Duration(*tcpTimeoutMs) * time.Millisecond,
        RTTSamples:   *rttSamples,
        TopN:         *topN,
        SpeedBytes:   *speedBytes,
        SpeedTimeout: time.Duration(*speedTimeoutMs) * time.Millisecond,
        UseIPv6:      *useIPv6,
        OutputFormat: fmtLow,
        OutputFile:   *outFile,
        MaxRTT:       time.Duration(*maxRTTms) * time.Millisecond,
        CIDRFile:     *cidrFile,
        Verbose:      *verbose,
    }
}

// parsePorts converts "443,80,8443" into []int{443, 80, 8443}.
func parsePorts(s string) ([]int, error) {
    parts := strings.Split(s, ",")
    out := make([]int, 0, len(parts))
    for _, p := range parts {
        p = strings.TrimSpace(p)
        if p == "" {
            continue
        }
        n, err := strconv.Atoi(p)
        if err != nil || n < 1 || n > 65535 {
            return nil, fmt.Errorf("invalid port %q", p)
        }
        out = append(out, n)
    }
    if len(out) == 0 {
        return nil, fmt.Errorf("no valid ports provided")
    }
    return out, nil
}

// ─── CIDR acquisition ───────────────────────────────────────────────────────

// fetchCIDRs downloads the plaintext CIDR list from a Cloudflare endpoint.
func fetchCIDRs(url string) ([]string, error) {
    client := &http.Client{Timeout: 10 * time.Second}
    resp, err := client.Get(url)
    if err != nil {
        return nil, err
    }
    defer resp.Body.Close()
    if resp.StatusCode != http.StatusOK {
        return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
    }
    body, err := io.ReadAll(resp.Body)
    if err != nil {
        return nil, err
    }
    lines := strings.Split(strings.TrimSpace(string(body)), "\n")
    out := make([]string, 0, len(lines))
    for _, l := range lines {
        if l = strings.TrimSpace(l); l != "" {
            out = append(out, l)
        }
    }
    return out, nil
}

// loadCIDRsFromFile reads CIDRs from a local file (one per line; # comments OK).
func loadCIDRsFromFile(path string) ([]string, error) {
    f, err := os.Open(path)
    if err != nil {
        return nil, err
    }
    defer f.Close()
    var out []string
    sc := bufio.NewScanner(f)
    for sc.Scan() {
        l := strings.TrimSpace(sc.Text())
        if l == "" || strings.HasPrefix(l, "#") {
            continue
        }
        out = append(out, l)
    }
    return out, sc.Err()
}

// ─── CIDR enumeration (streaming) ──────────────────────────────────────────

// cidrIterator streams every host IP contained in any of the provided CIDRs
// into the out channel. It uses netip.Addr.Next() for O(1) advancement and
// never materializes the full IP list in memory — back-pressure from the
// buffered channel naturally throttles the producer.
func cidrIterator(ctx context.Context, cidrs []string, out chan<- string) {
    defer close(out)
    for _, cidr := range cidrs {
        select {
        case <-ctx.Done():
            return
        default:
        }
        prefix, err := netip.ParsePrefix(cidr)
        if err != nil {
            continue
        }
        addr := prefix.Masked().Addr()
        if prefix.IsSingleIP() {
            select {
            case <-ctx.Done():
                return
            case out <- addr.String():
            }
            continue
        }
        for prefix.Contains(addr) {
            select {
            case <-ctx.Done():
                return
            case out <- addr.String():
            }
            addr = addr.Next()
        }
    }
}

// ─── TCP probe ──────────────────────────────────────────────────────────────

// measureRTT performs up to `samples` TCP handshakes against ip:port and
// returns the minimum observed round-trip time in milliseconds. A single
// failure is tolerated; only when every sample fails is an error returned.
// Setting TCP_NODELAY disables Nagle's algorithm so the SYN/ACK exchange
// measures pure network latency.
func measureRTT(ip string, port int, timeout time.Duration, samples int) (float64, error) {
    addr := net.JoinHostPort(ip, strconv.Itoa(port))
    best := time.Duration(math.MaxInt64)
    succeeded := 0
    for i := 0; i < samples; i++ {
        t0 := time.Now()
        conn, err := net.DialTimeout("tcp", addr, timeout)
        if err != nil {
            continue
        }
        if tc, ok := conn.(*net.TCPConn); ok {
            _ = tc.SetNoDelay(true)
        }
        _ = conn.Close()
        if d := time.Since(t0); d < best {
            best = d
        }
        succeeded++
        // 5ms spacing avoids SYN-collision artifacts between samples.
        time.Sleep(5 * time.Millisecond)
    }
    if succeeded == 0 {
        return 0, fmt.Errorf("all handshakes failed")
    }
    return float64(best.Microseconds()) / 1000.0, nil
}

// ─── Speed benchmark ────────────────────────────────────────────────────────

// speedTest issues an HTTPS GET to speed.cloudflare.com/__down?bytes=N while
// forcing the underlying TCP connection to the candidate IP. Returns the
// achieved throughput in Mbps (including TLS handshake cost, which is a fair
// representation of real client experience).
func speedTest(ip string, port, payloadBytes int, timeout time.Duration) (float64, error) {
    dialer := &net.Dialer{Timeout: timeout}
    transport := &http.Transport{
        DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
            return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
        },
        TLSClientConfig:       &tls.Config{ServerName: cfSpeedHost, MinVersion: tls.VersionTLS12},
        DisableKeepAlives:     true,
        DisableCompression:    true,
        MaxIdleConns:          1,
        IdleConnTimeout:       timeout,
        TLSHandshakeTimeout:   timeout,
        ResponseHeaderTimeout: timeout,
        ExpectContinueTimeout: 1 * time.Second,
    }
    client := &http.Client{Transport: transport, Timeout: timeout}

    url := fmt.Sprintf("https://%s/%s%d", cfSpeedHost, cfSpeedPath, payloadBytes)
    req, err := http.NewRequest(http.MethodGet, url, nil)
    if err != nil {
        return 0, err
    }
    req.Header.Set("User-Agent", userAgent)
    req.Header.Set("Accept", "*/*")

    t0 := time.Now()
    resp, err := client.Do(req)
    if err != nil {
        return 0, err
    }
    defer resp.Body.Close()
    if resp.StatusCode != http.StatusOK {
        return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
    }
    n, err := io.Copy(io.Discard, resp.Body)
    elapsed := time.Since(t0).Seconds()
    if elapsed <= 0 {
        return 0, fmt.Errorf("zero elapsed time")
    }
    if err != nil && n == 0 {
        return 0, err
    }
    // bits / seconds → Mbps
    return (float64(n) * 8.0) / (elapsed * 1_000_000.0), nil
}

// ─── Per-IP probing ─────────────────────────────────────────────────────────

// probeIP tests a single IP across every configured port and returns the
// lowest RTT observed along with the corresponding winning port. The IP is
// marked alive only if at least one port yielded a successful handshake.
func probeIP(ip string, cfg *Config) ScanResult {
    res := ScanResult{
        IP:       ip,
        TestedAt: time.Now().UTC().Format(time.RFC3339),
        Alive:    false,
    }
    bestRTT := math.MaxFloat64
    bestPort := 0
    for _, port := range cfg.Ports {
        rtt, err := measureRTT(ip, port, cfg.TCPTimeout, cfg.RTTSamples)
        if err != nil {
            continue
        }
        res.Alive = true
        if rtt < bestRTT {
            bestRTT = rtt
            bestPort = port
        }
    }
    if !res.Alive {
        return res
    }
    res.Port = bestPort
    res.RTTMs = bestRTT
    return res
}

// ─── Worker ──────────────────────────────────────────────────────────────────

// worker pulls IP strings from the jobs channel, probes each, and forwards
// the ScanResult to the results channel. It honours ctx cancellation at
// every blocking point.
func worker(ctx context.Context, jobs <-chan string, results chan<- ScanResult,
    cfg *Config, wg *sync.WaitGroup, counter *atomic.Uint64) {
    defer wg.Done()
    for {
        select {
        case <-ctx.Done():
            return
        case ip, ok := <-jobs:
            if !ok {
                return
            }
            res := probeIP(ip, cfg)
            n := counter.Add(1)
            if cfg.Verbose && n%1000 == 0 {
                fmt.Fprintf(os.Stderr, "[progress] scanned %d IPs\n", n)
            }
            select {
            case results <- res:
            case <-ctx.Done():
                return
            }
        }
    }
}

// ─── Export ──────────────────────────────────────────────────────────────────

// exportResults writes a slice of ScanResult to disk in CSV or JSON form.
func exportResults(results []ScanResult, format, filename string) error {
    f, err := os.Create(filename)
    if err != nil {
        return err
    }
    defer f.Close()
    switch format {
    case "json":
        enc := json.NewEncoder(f)
        enc.SetIndent("", "  ")
        return enc.Encode(results)
    case "csv":
        w := csv.NewWriter(f)
        defer w.Flush()
        if err := w.Write([]string{"ip", "port", "rtt_ms", "alive", "speed_mbps", "tested_at"}); err != nil {
            return err
        }
        for _, r := range results {
            if err := w.Write([]string{
                r.IP,
                strconv.Itoa(r.Port),
                strconv.FormatFloat(r.RTTMs, 'f', 3, 64),
                strconv.FormatBool(r.Alive),
                strconv.FormatFloat(r.SpeedMbps, 'f', 3, 64),
                r.TestedAt,
            }); err != nil {
                return err
            }
        }
        return nil
    default:
        return fmt.Errorf("unknown format %q", format)
    }
}

// ─── FD-limit warning ──────────────────────────────────────────────────────

// warnLowFDLimit emits a friendly notice if the per-process file-descriptor
// limit looks too low for the requested worker count. We do NOT attempt to
// raise it programmatically — that should be the operator's responsibility.
func warnLowFDLimit(workers int) {
    var rlim syscall.Rlimit
    if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rlim); err != nil {
        return
    }
    // Each worker may briefly hold up to 2 sockets (probe + speed test)
    // plus a safety margin of 64 for stdio, DNS, etc.
    want := uint64(workers*2 + 64)
    if rlim.Cur < want {
        fmt.Fprintf(os.Stderr,
            "[warn] RLIMIT_NOFILE=%d, recommended ≥ %d — "+
                "run: ulimit -n %d (or raise systemd LimitNOFILE)\n",
            rlim.Cur, want, want)
    }
}

// ─── main ────────────────────────────────────────────────────────────────────

func main() {
    cfg := parseFlags()
    runtime.GOMAXPROCS(runtime.NumCPU())
    warnLowFDLimit(cfg.Workers)

    // 1) Acquire CIDR ranges ────────────────────────────────────────────────
    var cidrs []string
    var err error
    if cfg.CIDRFile != "" {
        cidrs, err = loadCIDRsFromFile(cfg.CIDRFile)
        if err != nil {
            fmt.Fprintf(os.Stderr, "[fatal] CIDR file: %v\n", err)
            os.Exit(1)
        }
    } else {
        cidrs, err = fetchCIDRs(cfIPv4URL)
        if err != nil || len(cidrs) == 0 {
            fmt.Fprintf(os.Stderr, "[warn] live IPv4 fetch failed (%v); using bundled fallback\n", err)
            cidrs = fallbackIPv4
        }
        if cfg.UseIPv6 {
            v6, e := fetchCIDRs(cfIPv6URL)
            if e == nil {
                cidrs = append(cidrs, v6...)
            } else {
                fmt.Fprintf(os.Stderr, "[warn] IPv6 fetch failed: %v\n", e)
            }
        }
    }
    fmt.Fprintf(os.Stderr, "[info] %d CIDR range(s) loaded\n", len(cidrs))

    // 2) Cancellation context ───────────────────────────────────────────────
    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()
    sigCh := make(chan os.Signal, 1)
    signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
    go func() {
        <-sigCh
        fmt.Fprintln(os.Stderr, "\n[info] interrupt received — draining workers…")
        cancel()
    }()

    // 3) Worker pool ────────────────────────────────────────────────────────
    jobs := make(chan string, 1<<16)        // 65k buffered IPs
    results := make(chan ScanResult, 1<<12) // 4k buffered results

    var counter atomic.Uint64
    var wg sync.WaitGroup
    for i := 0; i < cfg.Workers; i++ {
        wg.Add(1)
        go worker(ctx, jobs, results, cfg, &wg, &counter)
    }

    // CIDR producer (closes jobs when done or cancelled)
    go cidrIterator(ctx, cidrs, jobs)

    // Results collector (drains results until closed)
    collected := make([]ScanResult, 0, 1<<14)
    collDone := make(chan struct{})
    go func() {
        defer close(collDone)
        for r := range results {
            collected = append(collected, r)
        }
    }()

    wg.Wait()      // all workers have exited (jobs drained)
    close(results) // safe now — workers no longer write
    <-collDone

    // 4) Filter: drop dead / high-latency IPs ──────────────────────────────
    alive := make([]ScanResult, 0, len(collected)/4)
    for _, r := range collected {
        if !r.Alive {
            continue
        }
        if time.Duration(r.RTTMs*float64(time.Millisecond)) > cfg.MaxRTT {
            continue
        }
        alive = append(alive, r)
    }
    // 5) Sort alive IPs by RTT ascending
    sort.SliceStable(alive, func(i, j int) bool { return alive[i].RTTMs < alive[j].RTTMs })

    fmt.Fprintf(os.Stderr, "[info] scanned %d IPs → %d alive & within RTT ceiling\n",
        counter.Load(), len(alive))
    if len(alive) == 0 {
        fmt.Fprintln(os.Stderr, "[warn] no qualifying IPs; nothing to export.")
        return
    }

    // 6) Speed-test the top-N lowest-RTT IPs ──────────────────────────────
    n := cfg.TopN
    if n > len(alive) {
        n = len(alive)
    }
    top := alive[:n]
    others := alive[n:]

    fmt.Fprintf(os.Stderr, "[info] speed-testing top %d IPs (%d bytes each)…\n",
        n, cfg.SpeedBytes)

    // Concurrency for speed-tests: bounded by min(workers, n).
    stSem := make(chan struct{}, min(cfg.Workers, n))
    var stWg sync.WaitGroup
    for i := range top {
        stWg.Add(1)
        stSem <- struct{}{}
        go func(idx int) {
            defer stWg.Done()
            defer func() { <-stSem }()
            mbps, e := speedTest(top[idx].IP, top[idx].Port, cfg.SpeedBytes, cfg.SpeedTimeout)
            if e == nil {
                top[idx].SpeedMbps = mbps
            } else if cfg.Verbose {
                fmt.Fprintf(os.Stderr, "[warn] speed-test %s: %v\n", top[idx].IP, e)
            }
        }(i)
    }
    stWg.Wait()

    // Re-sort the speed-tested slice: speed DESC primary, RTT ASC secondary.
    sort.SliceStable(top, func(i, j int) bool {
        if top[i].SpeedMbps != top[j].SpeedMbps {
            return top[i].SpeedMbps > top[j].SpeedMbps
        }
        return top[i].RTTMs < top[j].RTTMs
    })

    // Final export list: speed-tested (top) then remaining alive-by-RTT.
    final := append([]ScanResult(nil), top...)
    final = append(final, others...)

    // 7) Export ────────────────────────────────────────────────────────────
    if err := exportResults(final, cfg.OutputFormat, cfg.OutputFile); err != nil {
        fmt.Fprintf(os.Stderr, "[fatal] export: %v\n", err)
        os.Exit(1)
    }
    fmt.Fprintf(os.Stderr, "[done] wrote %d records to %s\n", len(final), cfg.OutputFile)

    // Console summary: top 20 to stderr for quick inspection.
    limit := 20
    if len(final) < limit {
        limit = len(final)
    }
    fmt.Fprintln(os.Stderr, "── Top IPs ─────────────────────────────────────────")
    fmt.Fprintf(os.Stderr, "%-39s %5s %10s %12s\n", "IP", "Port", "RTT(ms)", "Speed(Mbps)")
    for i := 0; i < limit; i++ {
        r := final[i]
        fmt.Fprintf(os.Stderr, "%-39s %5d %10.2f %12.2f\n", r.IP, r.Port, r.RTTMs, r.SpeedMbps)
    }
}

// min is provided by the Go 1.21+ runtime as a builtin; declared here only
// to support earlier toolchains. Uncomment if compiling with Go < 1.21.
//
// func min(a, b int) int { if a < b { return a }; return b }
