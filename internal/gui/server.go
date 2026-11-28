package gui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/canomo-code/EdgeProbe/internal/cloudflare"
)

//go:embed web/*
var web embed.FS

func Serve(parent context.Context, output string, launch bool, stdout, stderr io.Writer) error {
	if output == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return fmt.Errorf("locate the local data directory: %w", err)
		}
		output = filepath.Join(dir, "EdgeProbe", "results")
	}
	output, err := filepath.Abs(output)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()

	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	m := &manager{ctx: ctx, output: output, fetch: cloudflare.Fetch, current: state{Phase: idle}}
	var token [32]byte
	rand.Read(token[:])
	host := listener.Addr().String()
	handler := newHandler(host, hex.EncodeToString(token[:]), m, cancel)
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
	}()

	url := "http://" + host
	fmt.Fprintln(stdout, url)
	if launch {
		if err := openBrowser(url); err != nil {
			fmt.Fprintln(stderr, "Open the local URL in your browser.")
		}
	}
	err = server.Serve(listener)
	cancel()
	// Serialize shutdown with accepting a new run before waiting on its worker.
	m.mu.Lock()
	m.mu.Unlock()
	m.work.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func newHandler(host, token string, m *manager, quit func()) http.Handler {
	mux := http.NewServeMux()
	index, _ := web.ReadFile("web/index.html")
	index = bytes.ReplaceAll(index, []byte("EDGE_PROBE_TOKEN"), []byte(token))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(index)
	})
	for _, asset := range []struct{ name, contentType string }{
		{"style.css", "text/css; charset=utf-8"}, {"app.js", "text/javascript; charset=utf-8"},
	} {
		data, _ := web.ReadFile("web/" + asset.name)
		mux.HandleFunc("GET /"+asset.name, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", asset.contentType)
			_, _ = w.Write(data)
		})
	}

	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, m.snapshot())
	})
	mux.HandleFunc("POST /api/test", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var rqt request
		if dec.Decode(&rqt) != nil || dec.Decode(new(any)) != io.EOF {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "无法读取测试配置"})
			return
		}
		if err := m.start(rqt); err != nil {
			code := http.StatusBadRequest
			if errors.Is(err, errBusy) {
				code = http.StatusConflict
			}
			writeJSON(w, code, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusAccepted, m.snapshot())
	})
	mux.HandleFunc("POST /api/stop", func(w http.ResponseWriter, r *http.Request) {
		m.stop()
		writeJSON(w, http.StatusOK, m.snapshot())
	})
	mux.HandleFunc("POST /api/quit", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		quit()
	})
	mux.HandleFunc("GET /api/download", func(w http.ResponseWriter, r *http.Request) {
		s := m.snapshot()
		name := r.URL.Query().Get("file")
		if !s.Download || (name != "summary.csv" && name != "share.csv") {
			http.NotFound(w, r)
			return
		}
		file, err := os.Open(filepath.Join(s.OutputDir, name))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer file.Close()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename="+name)
		if r.URL.Query().Get("hide_failed") == "1" {
			rows, err := csv.NewReader(file).ReadAll()
			if err != nil {
				http.Error(w, "failed to read summary", http.StatusInternalServerError)
				return
			}
			_ = csv.NewWriter(w).WriteAll(filterFailed(rows))
			return
		}
		_, _ = io.Copy(w, file)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		if r.Host != host {
			http.Error(w, "invalid local host", http.StatusForbidden)
			return
		}
		if len(r.URL.Path) >= 5 && r.URL.Path[:5] == "/api/" {
			origin := r.Header.Get("Origin")
			key := r.Header.Get("X-EdgeProbe-Token")
			if (origin != "" && origin != "http://"+host) || subtle.ConstantTimeCompare([]byte(key), []byte(token)) != 1 {
				http.Error(w, "invalid local session", http.StatusForbidden)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func filterFailed(rows [][]string) [][]string {
	if len(rows) < 2 {
		return rows
	}
	ok := slices.Index(rows[0], "ok")
	candidate := slices.Index(rows[0], "candidate")
	if ok < 0 || candidate < 0 {
		return rows
	}
	filtered := [][]string{rows[0]}
	for _, row := range rows[1:] {
		if row[candidate] == "dns" || row[ok] != "0" {
			filtered = append(filtered, row)
		}
	}
	return filtered
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
