package gui

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/canomo-code/EdgeProbe/internal/cloudflare"
	"github.com/canomo-code/EdgeProbe/internal/probe"
	"github.com/canomo-code/EdgeProbe/internal/report"
)

const (
	idle        = "idle"
	fetching    = "fetching"
	planning    = "planning"
	screening   = "screening"
	running     = "running"
	downloading = "downloading"
	stopping    = "stopping"
	done        = "done"
	stopped     = "stopped"
	failed      = "error"
)

type request struct {
	Mode        string   `json:"mode"`
	Target      string   `json:"target"`
	Protocols   []string `json:"protocols"`
	Family      string   `json:"family"`
	IPLimit     int      `json:"ip_limit"`
	Rounds      int      `json:"rounds"`
	Parallel    int      `json:"parallel"`
	Regions     string   `json:"regions"`
	Download    bool     `json:"download"`
	DownloadURL string   `json:"download_url"`
	Bytes       int64    `json:"bytes"`
}

type state struct {
	ID            int        `json:"id"`
	Phase         string     `json:"phase"`
	Message       string     `json:"message,omitempty"`
	IPv4          int        `json:"ipv4"`
	IPv6          int        `json:"ipv6"`
	IPv4Addresses string     `json:"ipv4_addresses,omitempty"`
	IPv6Addresses string     `json:"ipv6_addresses,omitempty"`
	Addresses     string     `json:"addresses,omitempty"`
	Candidates    int        `json:"candidates"`
	TestingIPs    int        `json:"testing_ips"`
	Total         int        `json:"total"`
	Finished      int        `json:"finished"`
	OK            int        `json:"ok"`
	Failed        int        `json:"failed"`
	Canceled      int        `json:"canceled"`
	Rows          [][]string `json:"rows,omitempty"`
	OutputDir     string     `json:"output_dir,omitempty"`
	Download      bool       `json:"download"`
}

func (s state) active() bool {
	switch s.Phase {
	case fetching, planning, screening, running, downloading, stopping:
		return true
	default:
		return false
	}
}

type manager struct {
	ctx    context.Context
	output string
	fetch  func(context.Context) (cloudflare.Prefixes, error)

	mu      sync.Mutex
	current state
	cancel  context.CancelFunc
	work    sync.WaitGroup
}

type testPlan struct {
	probe    probe.Config
	download *probe.Config
	regions  map[string]bool
	rank     string
}

var errBusy = errors.New("已有测试正在运行")

func (m *manager) snapshot() state {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.current
}

func (m *manager) start(r request) error {
	plan, err := r.config()
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current.active() {
		return errBusy
	}
	if err := m.ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(m.ctx)
	m.cancel = cancel
	m.current = state{ID: m.current.ID + 1, Phase: fetching}
	m.work.Go(func() {
		defer cancel()
		m.measure(ctx, r, plan)
	})
	return nil
}

func (r request) config() (testPlan, error) {
	if r.Mode != probe.Edge && r.Mode != probe.App {
		return testPlan{}, errors.New("请选择测试场景")
	}
	if r.Family != "all" && r.Family != "ipv4" && r.Family != "ipv6" {
		return testPlan{}, errors.New("请选择候选地址族")
	}
	if r.IPLimit < 1 || r.IPLimit > probe.MaxCandidates {
		return testPlan{}, fmt.Errorf("候选 IP 数量应在 1–%d 之间", probe.MaxCandidates)
	}
	if r.Rounds < 1 || r.Rounds > 100 || r.Parallel < 1 || r.Parallel > 32 {
		return testPlan{}, errors.New("每 IP 测试次数应为 1–100，并发应为 1–32")
	}
	target, err := probe.ParseTarget(r.Target, r.Mode)
	if err != nil {
		return testPlan{}, errors.New("请输入有效的目标 URL，入口可用 HTTP 或 HTTPS，应用可用 HTTPS 或 WSS")
	}
	protocols, err := probe.ParseProtocols(strings.Join(r.Protocols, ","))
	if err != nil {
		return testPlan{}, errors.New("请至少选择一种协议")
	}
	regions, err := parseRegions(r.Regions)
	if err != nil {
		return testPlan{}, err
	}
	config := probe.Config{
		Scenario: r.Mode, Target: target, Protocols: protocols, DNSControl: true, Rounds: r.Rounds,
		Parallel: r.Parallel, Timeout: 5 * time.Second, Budget: 256 * 1024 * 1024,
		BodyBytes: r.Bytes, Messages: 5, MessageSize: 4096,
	}
	plan := testPlan{regions: regions, rank: "latency"}
	if r.Mode == probe.App {
		config.Timeout = 8 * time.Second
		if target.Scheme == "https" {
			plan.rank = "throughput"
		}
	}
	if err := config.Validate(); err != nil {
		return testPlan{}, fmt.Errorf("测试参数无效。%w", err)
	}
	plan.probe = config
	if r.Mode == probe.Edge && r.Download {
		download, err := downloadConfig(config, r.DownloadURL)
		if err != nil {
			return testPlan{}, err
		}
		plan.download = &download
	}
	return plan, nil
}

func parseRegions(value string) (map[string]bool, error) {
	regions := make(map[string]bool)
	for _, code := range strings.FieldsFunc(strings.ToUpper(value), func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == '，'
	}) {
		if len(code) != 3 || strings.ContainsFunc(code, func(r rune) bool { return r < 'A' || r > 'Z' }) {
			return nil, errors.New("机房代码应为三个字母，例如 HKG、NRT")
		}
		regions[code] = true
	}
	return regions, nil
}

func downloadConfig(config probe.Config, value string) (probe.Config, error) {
	if config.Target.Scheme != "https" {
		return probe.Config{}, errors.New("入口下载测试需要 HTTPS 目标")
	}
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") {
		value = "https://" + config.Target.Host + value
	}
	target, err := probe.ParseTarget(value, probe.App)
	if err != nil || target.Scheme != "https" ||
		!strings.EqualFold(target.Hostname(), config.Target.Hostname()) || probe.TargetPort(target) != probe.TargetPort(config.Target) {
		return probe.Config{}, errors.New("请填写同一 HTTPS 域名和端口下的下载 URL 或文件路径")
	}
	config.Target = target
	config.Scenario = probe.App
	config.Timeout = 8 * time.Second
	var httpProtocols []probe.Protocol
	for _, p := range config.Protocols {
		if p == probe.H1 || p == probe.H2 || p == probe.H3 {
			httpProtocols = append(httpProtocols, p)
		}
	}
	if len(httpProtocols) == 0 {
		return probe.Config{}, errors.New("请至少选择一种 HTTP 协议进行下载测试")
	}
	config.Protocols = httpProtocols
	if err := config.Validate(); err != nil {
		return probe.Config{}, fmt.Errorf("下载测试参数无效。%w", err)
	}
	return config, nil
}

func (m *manager) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancel != nil {
		m.current.Phase = stopping
		m.cancel()
	}
}

func (m *manager) phase(phase string, attempts int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current.Phase != stopping {
		m.current.Phase = phase
	}
	m.current.Total += attempts
}

func (m *manager) measure(ctx context.Context, opts request, plan testPlan) {
	list, err := m.fetch(ctx)
	if err != nil {
		m.finish(ctx, "获取 Cloudflare 官方网段失败。请检查网络后重试。", "", nil)
		return
	}
	counts := list.AddressTotals()
	m.mu.Lock()
	m.current.IPv4, m.current.IPv6 = len(list.IPv4), len(list.IPv6)
	m.current.IPv4Addresses, m.current.IPv6Addresses, m.current.Addresses = counts.IPv4, counts.IPv6, counts.Total
	m.mu.Unlock()
	m.phase(planning, 0)

	config := plan.probe
	resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	dns, _ := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", config.Target.Hostname())
	cancel()
	if ctx.Err() != nil {
		m.finish(ctx, "", "", nil)
		return
	}
	config.Candidates = list.Candidates(opts.Family, opts.IPLimit, probe.TargetPort(config.Target), dns)
	m.mu.Lock()
	m.current.Candidates = len(config.Candidates)
	m.mu.Unlock()
	if len(config.Candidates) == 0 {
		m.finish(ctx, "所选地址族没有可用候选地址。", "", nil)
		return
	}

	var locations map[netip.AddrPort]map[probe.Protocol]string
	eligible := len(config.Candidates)
	if len(plan.regions) > 0 {
		locations, err = m.screen(ctx, config, plan.regions)
		if err != nil {
			m.finish(ctx, "机房筛选中断。", "", nil)
			return
		}
		config.CandidateProtocols = make(map[netip.AddrPort][]probe.Protocol, len(locations))
		for _, address := range config.Candidates {
			for _, protocol := range config.Protocols {
				if locations[address][protocol] != "" {
					config.CandidateProtocols[address] = append(config.CandidateProtocols[address], protocol)
				}
			}
		}
		eligible = len(config.CandidateProtocols)
	}
	m.mu.Lock()
	m.current.TestingIPs = eligible
	m.mu.Unlock()
	if eligible == 0 {
		m.finish(ctx, "这批候选没有匹配所选机房。可调整机房或增加候选数量。", "", nil)
		return
	}
	if err := config.Validate(); err != nil {
		m.finish(ctx, "请减少候选数、次数或响应字节数。"+err.Error(), "", nil)
		return
	}

	w, err := report.Open(m.output, config.Scenario)
	if err != nil {
		m.finish(ctx, "无法创建本地结果目录。", "", nil)
		return
	}
	m.phase(running, config.Attempts())
	passed := make(map[netip.AddrPort]map[probe.Protocol]bool)
	runErr := probe.Run(ctx, config, func(sample probe.Sample) error {
		address := checkLocation(&sample, locations, plan.regions)
		if plan.download != nil && address.IsValid() && sample.Outcome == probe.OK {
			if passed[address] == nil {
				passed[address] = make(map[probe.Protocol]bool)
			}
			passed[address][sample.Protocol] = true
		}
		if err := w.Add(sample); err != nil {
			return err
		}
		m.count(sample)
		return nil
	})
	message := ""
	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		message = "测试中断。已记录的样本保存在本地结果目录。"
	}
	if runErr == nil && plan.download != nil {
		message = m.download(ctx, *plan.download, config, passed, locations, plan.regions, w)
	}
	if err := w.Finish(plan.rank, true); err != nil {
		m.finish(ctx, "保存测试结果失败。", w.Dir, nil)
		return
	}
	rows, err := readSummary(w.Dir)
	if err != nil {
		m.finish(ctx, "无法读取汇总结果。原始样本仍在本地结果目录。", w.Dir, nil)
		return
	}
	m.finish(ctx, message, w.Dir, rows)
}

func traceProtocol(p probe.Protocol) probe.Protocol {
	if p == probe.TCP || p == probe.WSS {
		return probe.H1
	}
	return p
}

func (m *manager) screen(ctx context.Context, config probe.Config, regions map[string]bool) (map[netip.AddrPort]map[probe.Protocol]string, error) {
	trace := config
	target := &url.URL{Scheme: config.Target.Scheme, Host: config.Target.Host, Path: "/cdn-cgi/trace"}
	if target.Scheme == "wss" {
		target.Scheme = "https"
	}
	trace.Scenario, trace.Target = probe.Edge, target
	trace.Protocols, trace.CandidateProtocols, trace.DNSControl = nil, nil, false
	trace.Rounds, trace.Reuse = 1, false
	for _, p := range config.Protocols {
		protocol := traceProtocol(p)
		if !slices.Contains(trace.Protocols, protocol) {
			trace.Protocols = append(trace.Protocols, protocol)
		}
	}
	m.phase(screening, trace.Attempts())
	locations := make(map[netip.AddrPort]map[probe.Protocol]string)
	err := probe.Run(ctx, trace, func(sample probe.Sample) error {
		m.mu.Lock()
		m.current.Finished++
		m.mu.Unlock()
		if sample.Outcome != probe.OK || !regions[sample.Colo] {
			return nil
		}
		address, err := netip.ParseAddrPort(sample.Candidate)
		if err != nil {
			return nil
		}
		for _, p := range config.Protocols {
			if traceProtocol(p) == sample.Protocol {
				if locations[address] == nil {
					locations[address] = make(map[probe.Protocol]string)
				}
				locations[address][p] = sample.Colo
			}
		}
		return nil
	})
	return locations, err
}

func checkLocation(sample *probe.Sample, locations map[netip.AddrPort]map[probe.Protocol]string, regions map[string]bool) netip.AddrPort {
	address, _ := netip.ParseAddrPort(sample.Candidate)
	if len(regions) == 0 || !address.IsValid() {
		return address
	}
	if sample.Colo == "" {
		sample.Colo = locations[address][sample.Protocol]
	}
	if sample.Outcome == probe.OK && !regions[sample.Colo] {
		sample.Outcome, sample.FailureStage, sample.FailureReason = probe.Failed, "location", "unmatched_colo"
	}
	return address
}

func (m *manager) download(ctx context.Context, download, config probe.Config, passed map[netip.AddrPort]map[probe.Protocol]bool,
	locations map[netip.AddrPort]map[probe.Protocol]string, regions map[string]bool, w *report.Writer) string {
	download.Candidates = config.Candidates
	download.CandidateProtocols = make(map[netip.AddrPort][]probe.Protocol, len(passed))
	for _, address := range config.Candidates {
		for _, protocol := range download.Protocols {
			if passed[address][protocol] {
				download.CandidateProtocols[address] = append(download.CandidateProtocols[address], protocol)
			}
		}
	}
	if err := download.Validate(); err != nil {
		return "入口结果已保存。下载计划过大，请减少 IP 数量、文件字节数或次数。"
	}
	m.phase(downloading, download.Attempts())
	err := probe.Run(ctx, download, func(sample probe.Sample) error {
		checkLocation(&sample, locations, regions)
		if err := w.AddDownload(sample); err != nil {
			return err
		}
		m.count(sample)
		return nil
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		return "下载测试中断。已记录的样本保存在本地结果目录。"
	}
	return ""
}

func (m *manager) count(sample probe.Sample) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.current.Finished++
	switch sample.Outcome {
	case probe.OK:
		m.current.OK++
	case probe.Canceled:
		m.current.Canceled++
	default:
		m.current.Failed++
	}
}

func readSummary(dir string) ([][]string, error) {
	file, err := os.Open(filepath.Join(dir, "summary.csv"))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return csv.NewReader(file).ReadAll()
}

func (m *manager) finish(ctx context.Context, message, dir string, rows [][]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cancel = nil
	m.current.Rows = rows
	m.current.OutputDir = dir
	m.current.Download = len(rows) > 1
	m.current.Message = message
	switch {
	case ctx.Err() != nil:
		m.current.Phase = stopped
		m.current.Message = ""
	case message != "":
		m.current.Phase = failed
	default:
		m.current.Phase = done
	}
}
