// easyli-net: Fast concurrent networking & lightweight GitHub Releases updater
// License: GNU GPLv3
// Author: Rohulamin Erfani

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	currentVersion = "26.1.1"
	githubLatest   = "https://api.github.com/repos/rouhalamin/easyli/releases/latest"
)

type ReleaseInfo struct {
	Available   bool   `json:"available"`
	Current     string `json:"current"`
	Latest      string `json:"latest"`
	SizeBytes   int64  `json:"size_bytes"`
	DownloadURL string `json:"download_url"`
	Body        string `json:"body"`
}

type githubAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type githubReleaseResp struct {
	TagName string        `json:"tag_name"`
	Body    string        `json:"body"`
	Assets  []githubAsset `json:"assets"`
}

func normalizeVersion(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

func isNewerVersion(latest, current string) bool {
	lParts := strings.Split(normalizeVersion(latest), ".")
	cParts := strings.Split(normalizeVersion(current), ".")
	n := len(lParts)
	if len(cParts) > n {
		n = len(cParts)
	}
	for i := 0; i < n; i++ {
		var lv, cv int
		if i < len(lParts) {
			lv, _ = strconv.Atoi(lParts[i])
		}
		if i < len(cParts) {
			cv, _ = strconv.Atoi(cParts[i])
		}
		if lv > cv {
			return true
		}
		if lv < cv {
			return false
		}
	}
	return false
}

func fetchReleaseOnce(ctx context.Context) (*githubReleaseResp, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, githubLatest, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "easyli-updater/26.1.1")

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github status %d", resp.StatusCode)
	}
	var out githubReleaseResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CheckUpdate queries GitHub Releases with a 5s timeout and 1 retry on timeout/failure.
func checkUpdate() ReleaseInfo {
	info := ReleaseInfo{Available: false, Current: currentVersion, Latest: currentVersion}
	var rel *githubReleaseResp
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		rel, err = fetchReleaseOnce(ctx)
		cancel()
		if err == nil && rel != nil {
			break
		}
	}
	if err != nil || rel == nil {
		return info
	}
	latest := normalizeVersion(rel.TagName)
	if latest != "" && isNewerVersion(latest, currentVersion) {
		info.Available = true
		info.Latest = latest
		info.Body = rel.Body
		for _, a := range rel.Assets {
			if strings.Contains(a.Name, "easyli") {
				info.SizeBytes = a.Size
				info.DownloadURL = a.BrowserDownloadURL
				break
			}
		}
	}
	return info
}

// AtomicInstall downloads to a temp file in the destination directory and atomically renames.
func atomicInstall(url, targetPath string) error {
	if !strings.HasPrefix(url, "https://github.com/rouhalamin/easyli/") &&
		!strings.HasPrefix(url, "https://objects.githubusercontent.com/") {
		return errors.New("refusing untrusted release URL")
	}
	dir := filepath.Dir(targetPath)
	tmpFile, err := os.CreateTemp(dir, ".easyli-update-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		_ = tmpFile.Close()
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = tmpFile.Close()
		return fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}
	if _, err := io.Copy(tmpFile, resp.Body); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Chmod(0755); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

type PortResult struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Banner  string `json:"banner"`
}

func parsePorts(spec string) []int {
	seen := map[int]bool{}
	var ports []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			a, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			b, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 == nil && err2 == nil && a >= 0 && b <= 65535 && a <= b {
				if a == 0 && b >= 1 {
					a = 1
				}
				if a >= 1 {
					for p := a; p <= b; p++ {
						if !seen[p] {
							seen[p] = true
							ports = append(ports, p)
						}
					}
				}
			}
		} else if p, err := strconv.Atoi(part); err == nil && p >= 1 && p <= 65535 {
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	sort.Ints(ports)
	return ports
}

// ScanPorts uses a bounded worker pool with strict connect & banner read timeouts.
func scanPorts(host, spec string) []PortResult {
	ports := parsePorts(spec)
	if len(ports) == 0 {
		return nil
	}
	workers := 64
	dialTimeout := 450 * time.Millisecond
	bannerTimeout := 300 * time.Millisecond
	if len(ports) > 2000 {
		workers = 256
		dialTimeout = 280 * time.Millisecond
		bannerTimeout = 180 * time.Millisecond
	}
	if len(ports) < workers {
		workers = len(ports)
	}

	jobs := make(chan int, workers*2)
	var mu sync.Mutex
	var results []PortResult

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				addr := net.JoinHostPort(host, strconv.Itoa(p))
				conn, err := net.DialTimeout("tcp", addr, dialTimeout)
				if err != nil {
					continue
				}
				func() {
					defer conn.Close()
					_ = conn.SetReadDeadline(time.Now().Add(bannerTimeout))
					buf := make([]byte, 128)
					n, _ := conn.Read(buf)
					banner := strings.TrimSpace(string(buf[:n]))
					mu.Lock()
					results = append(results, PortResult{
						Port:    p,
						Service: guessService(p),
						Banner:  banner,
					})
					mu.Unlock()
				}()
			}
		}()
	}

	for _, p := range ports {
		jobs <- p
	}
	close(jobs)
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Port < results[j].Port })
	return results
}

func guessService(port int) string {
	switch port {
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 23:
		return "telnet"
	case 25:
		return "smtp"
	case 53:
		return "dns"
	case 80:
		return "http"
	case 110:
		return "pop3"
	case 139:
		return "netbios-ssn"
	case 143:
		return "imap"
	case 443:
		return "https"
	case 445:
		return "microsoft-ds"
	case 465:
		return "smtps"
	case 587:
		return "submission"
	case 993:
		return "imaps"
	case 995:
		return "pop3s"
	case 3306:
		return "mysql"
	case 3389:
		return "rdp"
	case 5432:
		return "postgresql"
	case 5900:
		return "vnc"
	case 6379:
		return "redis"
	case 8080:
		return "http-alt"
	case 8443:
		return "https-alt"
	case 27017:
		return "mongodb"
	default:
		return ""
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: easyli-net <check-update|atomic-install|scan-ports>")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "check-update":
		_ = json.NewEncoder(os.Stdout).Encode(checkUpdate())
	case "atomic-install":
		if len(os.Args) < 4 {
			os.Exit(2)
		}
		if err := atomicInstall(os.Args[2], os.Args[3]); err != nil {
			fmt.Fprintf(os.Stderr, `{"ok":false,"error":%q}`+"\n", err.Error())
			os.Exit(1)
		}
		fmt.Println(`{"ok":true}`)
	case "scan-ports":
		if len(os.Args) < 4 {
			os.Exit(2)
		}
		res := scanPorts(os.Args[2], os.Args[3])
		_ = json.NewEncoder(os.Stdout).Encode(res)
	default:
		os.Exit(2)
	}
}
