// cfscanner.go - Optimized for GitHub Actions with Random Sampling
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
    "math/rand"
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

const (
    cfIPv4URL   = "https://www.cloudflare.com/ips-v4"
    cfSpeedHost = "speed.cloudflare.com"
    cfSpeedPath = "/__down?bytes="
    userAgent   = "cfscanner-actions/1.0"
)

var fallbackIPv4 = []string{
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
}

type Config struct {
    Ports        []int
    Workers      int
    TCPTimeout   time.Duration
    RTTSamples   int
    TopN         int
    SpeedBytes   int
    SpeedTimeout time.Duration
    OutputFormat string
    OutputFile   string
    MaxRTT       time.Duration
    MaxIPs       int
    Verbose      bool
}

type ScanResult struct {
    IP        string  `json:"ip"`
    Port      int     `json:"port"`
    RTTMs     float64 `json:"rtt_ms"`
    Alive     bool    `json:"alive"`
    SpeedMbps float64 `json:"speed_mbps"`
    TestedAt  string  `json:"tested_at"`
}

func parseFlags() *Config {
    portsStr := flag.String("ports", "443", "Comma-separated TCP ports")
    workers := flag.Int("workers", 800, "Max concurrent workers")
    tcpTimeoutMs := flag.Int("tcp-timeout", 700, "TCP handshake timeout ms")
    rttSamples := flag.Int("rtt-samples", 1, "RTT samples per IP (1 is faster)")
    topN := flag.Int("top", 15, "Top-N IPs to speed-test")
    speedBytes := flag.Int("speed-bytes", 1000000, "Bytes to download for speed test")
    speedTimeoutMs := flag.Int("speed-timeout", 3000, "Speed-test timeout ms")
    format := flag.String("format", "json", "csv|json")
    outFile := flag.String("out", "results.json", "Output file")
    maxRTTms := flag.Int("max-rtt", 500, "Discard IPs with RTT above this ms")
    maxIPs := flag.Int("max-ips", 50000, "Max random IPs to sample from the entire pool")
    verbose := flag.Bool("v", true, "Verbose progress")
    flag.Parse()

    ports, err := parsePorts(*portsStr)
    if err != nil { fmt.Fprintf(os.Stderr, "[fatal] %v\n", err); os.Exit(2) }
    return &Config{
        Ports: ports, Workers: *workers, TCPTimeout: time.Duration(*tcpTimeoutMs) * time.Millisecond,
        RTTSamples: *rttSamples, TopN: *topN, SpeedBytes: *speedBytes,
        SpeedTimeout: time.Duration(*speedTimeoutMs) * time.Millisecond, OutputFormat: strings.ToLower(*format),
        OutputFile: *outFile, MaxRTT: time.Duration(*maxRTTms) * time.Millisecond, MaxIPs: *maxIPs, Verbose: *verbose,
    }
}

func parsePorts(s string) ([]int, error) {
    parts := strings.Split(s, ",")
    out := make([]int, 0, len(parts))
    for _, p := range parts {
        p = strings.TrimSpace(p)
        if p == "" { continue }
        n, err := strconv.Atoi(p)
        if err != nil || n < 1 || n > 65535 { return nil, fmt.Errorf("invalid port %q", p) }
        out = append(out, n)
    }
    if len(out) == 0 { return nil, fmt.Errorf("no valid ports") }
    return out, nil
}

func fetchCIDRs(url string) ([]string, error) {
    client := &http.Client{Timeout: 10 * time.Second}
    resp, err := client.Get(url)
    if err != nil { return nil, err }
    defer resp.Body.Close()
    if resp.StatusCode != http.StatusOK { return nil, fmt.Errorf("HTTP %d", resp.StatusCode) }
    body, err := io.ReadAll(resp.Body)
    if err != nil { return nil, err }
    lines := strings.Split(strings.TrimSpace(string(body)), "\n")
    out := make([]string, 0, len(lines))
    for _, l := range lines { if l = strings.TrimSpace(l); l != "" { out = append(out, l) } }
    return out, nil
}

// randomIPGenerator collects all IPs into memory, shuffles them, and limits to MaxIPs
func randomIPGenerator(ctx context.Context, cidrs []string, out chan<- string, maxIPs int) {
    defer close(out)
    var allIPs []string
    
    // Collect all IPs (requires some RAM, GitHub Runners have 7GB, so it's perfectly fine)
    for _, cidr := range cidrs {
        prefix, err := netip.ParsePrefix(cidr)
        if err != nil { continue }
        addr := prefix.Masked().Addr()
        for prefix.Contains(addr) {
            allIPs = append(allIPs, addr.String())
            addr = addr.Next()
        }
    }

    // Shuffle the slice randomly
    rand.Shuffle(len(allIPs), func(i, j int) {
        allIPs[i], allIPs[j] = allIPs[j], allIPs[i]
    })

    // Cap to MaxIPs to prevent the scan from taking too long
    if maxIPs > 0 && len(allIPs) > maxIPs {
        allIPs = allIPs[:maxIPs]
    }

    fmt.Fprintf(os.Stderr, "[info] Randomly sampled %d IPs out of %d total\n", len(allIPs), len(allIPs))

    for _, ip := range allIPs {
        select {
        case <-ctx.Done(): return
        case out <- ip:
        }
    }
}

func measureRTT(ip string, port int, timeout time.Duration, samples int) (float64, error) {
    addr := net.JoinHostPort(ip, strconv.Itoa(port))
    best := time.Duration(math.MaxInt64)
    succeeded := 0
    for i := 0; i < samples; i++ {
        t0 := time.Now()
        conn, err := net.DialTimeout("tcp", addr, timeout)
        if err != nil { continue }
        if tc, ok := conn.(*net.TCPConn); ok { _ = tc.SetNoDelay(true) }
        _ = conn.Close()
        if d := time.Since(t0); d < best { best = d }
        succeeded++
    }
    if succeeded == 0 { return 0, fmt.Errorf("failed") }
    return float64(best.Microseconds()) / 1000.0, nil
}

func speedTest(ip string, port, payloadBytes int, timeout time.Duration) (float64, error) {
    dialer := &net.Dialer{Timeout: timeout}
    transport := &http.Transport{
        DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
            return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
        },
        TLSClientConfig:       &tls.Config{ServerName: cfSpeedHost, MinVersion: tls.VersionTLS12},
        DisableKeepAlives:     true, DisableCompression: true, MaxIdleConns: 1,
        IdleConnTimeout: timeout, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout,
    }
    client := &http.Client{Transport: transport, Timeout: timeout}
    url := fmt.Sprintf("https://%s/%s%d", cfSpeedHost, cfSpeedPath, payloadBytes)
    req, _ := http.NewRequest(http.MethodGet, url, nil)
    req.Header.Set("User-Agent", userAgent)
    t0 := time.Now()
    resp, err := client.Do(req)
    if err != nil { return 0, err }
    defer resp.Body.Close()
    if resp.StatusCode != http.StatusOK { return 0, fmt.Errorf("HTTP %d", resp.StatusCode) }
    n, _ := io.Copy(io.Discard, resp.Body)
    elapsed := time.Since(t0).Seconds()
    if elapsed <= 0 || n == 0 { return 0, fmt.Errorf("zero data") }
    return (float64(n) * 8.0) / (elapsed * 1_000_000.0), nil
}

func probeIP(ip string, cfg *Config) ScanResult {
    res := ScanResult{IP: ip, TestedAt: time.Now().UTC().Format(time.RFC3339)}
    bestRTT := math.MaxFloat64
    bestPort := 0
    for _, port := range cfg.Ports {
        rtt, err := measureRTT(ip, port, cfg.TCPTimeout, cfg.RTTSamples)
        if err != nil { continue }
        res.Alive = true
        if rtt < bestRTT { bestRTT = rtt; bestPort = port }
    }
    if res.Alive { res.Port = bestPort; res.RTTMs = bestRTT }
    return res
}

func worker(ctx context.Context, jobs <-chan string, results chan<- ScanResult, cfg *Config, wg *sync.WaitGroup, counter *atomic.Uint64) {
    defer wg.Done()
    for {
        select {
        case <-ctx.Done(): return
        case ip, ok := <-jobs:
            if !ok { return }
            res := probeIP(ip, cfg)
            n := counter.Add(1)
            if cfg.Verbose && n%5000 == 0 { fmt.Fprintf(os.Stderr, "[progress] scanned %d IPs\n", n) }
            select { case results <- res: case <-ctx.Done(): return }
        }
    }
}

func exportResults(results []ScanResult, format, filename string) error {
    f, err := os.Create(filename)
    if err != nil { return err }
    defer f.Close()
    switch format {
    case "json":
        enc := json.NewEncoder(f); enc.SetIndent("", "  "); return enc.Encode(results)
    case "csv":
        w := csv.NewWriter(f); defer w.Flush()
        w.Write([]string{"ip", "port", "rtt_ms", "alive", "speed_mbps", "tested_at"})
        for _, r := range results {
            w.Write([]string{r.IP, strconv.Itoa(r.Port), strconv.FormatFloat(r.RTTMs, 'f', 3, 64), strconv.FormatBool(r.Alive), strconv.FormatFloat(r.SpeedMbps, 'f', 3, 64), r.TestedAt})
        }
        return nil
    }
    return fmt.Errorf("unknown format")
}

func main() {
    cfg := parseFlags()
    runtime.GOMAXPROCS(runtime.NumCPU())

    cidrs, err := fetchCIDRs(cfIPv4URL)
    if err != nil || len(cidrs) == 0 {
        cidrs = fallbackIPv4
    }

    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()
    sigCh := make(chan os.Signal, 1)
    signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
    go func() { <-sigCh; cancel() }()

    jobs := make(chan string, 10000)
    results := make(chan ScanResult, 2000)

    var counter atomic.Uint64
    var wg sync.WaitGroup
    for i := 0; i < cfg.Workers; i++ {
        wg.Add(1)
        go worker(ctx, jobs, results, cfg, &wg, &counter)
    }
    
    // Use the random generator instead of sequential
    go randomIPGenerator(ctx, cidrs, jobs, cfg.MaxIPs)

    collected := make([]ScanResult, 0, 2048)
    collDone := make(chan struct{})
    go func() { defer close(collDone); for r := range results { collected = append(collected, r) } }()

    wg.Wait()
    close(results)
    <-collDone

    alive := make([]ScanResult, 0, len(collected)/4)
    for _, r := range collected {
        if !r.Alive || time.Duration(r.RTTMs*float64(time.Millisecond)) > cfg.MaxRTT { continue }
        alive = append(alive, r)
    }
    sort.SliceStable(alive, func(i, j int) bool { return alive[i].RTTMs < alive[j].RTTMs })

    n := cfg.TopN
    if n > len(alive) { n = len(alive) }
    top := alive[:n]

    stSem := make(chan struct{}, min(cfg.Workers, n))
    var stWg sync.WaitGroup
    for i := range top {
        stWg.Add(1); stSem <- struct{}{}
        go func(idx int) { defer stWg.Done(); defer func() { <-stSem }(); mbps, e := speedTest(top[idx].IP, top[idx].Port, cfg.SpeedBytes, cfg.SpeedTimeout); if e == nil { top[idx].SpeedMbps = mbps } }(i)
    }
    stWg.Wait()

    sort.SliceStable(top, func(i, j int) bool {
        if top[i].SpeedMbps != top[j].SpeedMbps { return top[i].SpeedMbps > top[j].SpeedMbps }
        return top[i].RTTMs < top[j].RTTMs
    })
    final := top

    exportResults(final, cfg.OutputFormat, cfg.OutputFile)
    fmt.Fprintf(os.Stderr, "[done] wrote %d records to %s\n", len(final), cfg.OutputFile)
}
