package gui

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/canomo-code/EdgeProbe/internal/cloudflare"
	"github.com/canomo-code/EdgeProbe/internal/probe"
	"github.com/canomo-code/EdgeProbe/internal/report"
)

const (
	idle     = "idle"
	fetching = "fetching"
	running  = "running"
	stopping = "stopping"
	done     = "done"
	stopped  = "stopped"
	failed   = "error"
)

type request struct {
	Mode      string   `json:"mode"`
	Target    string   `json:"target"`
	Protocols []string `json:"protocols"`
	Family    string   `json:"family"`
	PerPrefix int      `json:"per_prefix"`
	Rounds    int      `json:"rounds"`
	Bytes     int64    `json:"bytes"`
}

type state struct {
	ID         int        `json:"id"`
	Phase      string     `json:"phase"`
	Message    string     `json:"message,omitempty"`
	IPv4       int        `json:"ipv4"`
	IPv6       int        `json:"ipv6"`
	Candidates int        `json:"candidates"`
	Total      int        `json:"total"`
	Finished   int        `json:"finished"`
	OK         int        `json:"ok"`
	Failed     int        `json:"failed"`
	Canceled   int        `json:"canceled"`
	Rows       [][]string `json:"rows,omitempty"`
	OutputDir  string     `json:"output_dir,omitempty"`
	Download   bool       `json:"download"`
}

func (s state) active() bool {
	return s.Phase == fetching || s.Phase == running || s.Phase == stopping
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

var errBusy = errors.New("已有测试正在运行")

func (m *manager) snapshot() state {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.current
}

func (m *manager) start(r request) error {
	config, rank, err := r.config()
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
		m.measure(ctx, r, config, rank)
	})
	return nil
}

func (r request) config() (probe.Config, string, error) {
	if r.Mode != probe.Edge && r.Mode != probe.App {
		return probe.Config{}, "", errors.New("请选择测试场景")
	}
	if r.Family != "all" && r.Family != "ipv4" && r.Family != "ipv6" {
		return probe.Config{}, "", errors.New("请选择候选地址族")
	}
	if r.PerPrefix < 1 || r.PerPrefix > 4 || r.Rounds < 1 || r.Rounds > 5 {
		return probe.Config{}, "", errors.New("每网段 1–4 个候选，采样轮次 1–5")
	}
	target, err := probe.ParseTarget(r.Target, r.Mode)
	if err != nil {
		return probe.Config{}, "", errors.New("请输入有效的目标 URL，入口可用 HTTP 或 HTTPS，应用可用 HTTPS 或 WSS")
	}
	protocols, err := probe.ParseProtocols(strings.Join(r.Protocols, ","))
	if err != nil {
		return probe.Config{}, "", errors.New("请至少选择一种协议")
	}
	config := probe.Config{
		Scenario: r.Mode, Target: target, Protocols: protocols, DNSControl: true, Rounds: r.Rounds,
		Parallel: 8, Timeout: 5 * time.Second, Budget: 256 * 1024 * 1024,
		BodyBytes: r.Bytes, Messages: 5, MessageSize: 4096,
	}
	rank := "latency"
	if r.Mode == probe.App {
		config.Parallel, config.Timeout = 1, 8*time.Second
		if target.Scheme == "https" {
			rank = "throughput"
		}
	}
	if err := config.Validate(); err != nil {
		return probe.Config{}, "", fmt.Errorf("测试参数无效。%w", err)
	}
	return config, rank, nil
}

func (m *manager) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancel != nil {
		m.current.Phase = stopping
		m.cancel()
	}
}

func (m *manager) measure(ctx context.Context, opts request, config probe.Config, rank string) {
	list, err := m.fetch(ctx)
	if err != nil {
		m.finish(ctx, "获取 Cloudflare 官方网段失败。请检查网络后重试。", "", nil)
		return
	}
	m.mu.Lock()
	m.current.IPv4, m.current.IPv6 = len(list.IPv4), len(list.IPv6)
	m.mu.Unlock()
	resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	dns, _ := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", config.Target.Hostname())
	cancel()
	if ctx.Err() != nil {
		m.finish(ctx, "", "", nil)
		return
	}

	config.Candidates = list.Candidates(opts.Family, opts.PerPrefix, probe.TargetPort(config.Target), dns)
	if len(config.Candidates) == 0 {
		m.finish(ctx, "所选地址族没有可用候选地址。", "", nil)
		return
	}
	if err := config.Validate(); err != nil {
		m.finish(ctx, "请减少候选数、轮次或响应字节数。"+err.Error(), "", nil)
		return
	}

	w, err := report.Open(m.output, config.Scenario)
	if err != nil {
		m.finish(ctx, "无法创建本地结果目录。", "", nil)
		return
	}
	m.mu.Lock()
	if m.current.Phase != stopping {
		m.current.Phase = running
	}
	m.current.Candidates = len(config.Candidates)
	m.current.Total = (len(config.Candidates) + 1) * len(config.Protocols) * config.Rounds
	m.mu.Unlock()

	runErr := probe.Run(ctx, config, func(sample probe.Sample) error {
		if err := w.Add(sample); err != nil {
			return err
		}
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
		return nil
	})
	if err := w.Finish(rank, true); err != nil {
		m.finish(ctx, "保存测试结果失败。", w.Dir, nil)
		return
	}
	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		m.finish(ctx, "测试中断。已记录的样本保存在本地结果目录。", w.Dir, nil)
		return
	}
	rows, err := readSummary(w.Dir)
	if err != nil {
		m.finish(ctx, "无法读取汇总结果。原始样本仍在本地结果目录。", w.Dir, nil)
		return
	}
	m.finish(ctx, "", w.Dir, rows)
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
	case message != "":
		m.current.Phase = failed
	case ctx.Err() != nil:
		m.current.Phase = stopped
	default:
		m.current.Phase = done
	}
	if ctx.Err() != nil && dir == "" {
		m.current.Phase = stopped
		m.current.Message = ""
	}
}
