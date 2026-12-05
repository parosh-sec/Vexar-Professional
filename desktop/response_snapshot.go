package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/pkg/browser"
)

const snapshotTTL = 10 * time.Minute
const snapshotPolicy = "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline' data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"

type snapshot struct {
	document string
	expires  time.Time
	hash     [32]byte
}
type snapshotServer struct {
	mu      sync.Mutex
	server  *http.Server
	address string
	items   map[string]snapshot
}

func (s *snapshotServer) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.server != nil {
		s.server.Close()
		s.server = nil
	}
	s.items = nil
}

func (s *snapshotServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	item, ok := s.items[r.URL.Path]
	validHost := r.Host == s.address
	s.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", snapshotPolicy)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !validHost || !ok || !time.Now().Before(item.expires) {
		http.NotFound(w, r)
		return
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == "GET" {
		fmt.Fprint(w, item.document)
	}
}

func (s *snapshotServer) link(doc string) (string, error) {
	if len(doc) == 0 || len(doc) > 8<<20 {
		return "", errors.New("snapshot is empty or exceeds 8 MiB")
	}
	hash := sha256.Sum256([]byte(doc))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.server == nil {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return "", err
		}
		s.address = l.Addr().String()
		s.items = make(map[string]snapshot)
		s.server = &http.Server{Handler: s, ReadHeaderTimeout: 3 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
		go s.server.Serve(l)
	}
	oldest := ""
	for path, item := range s.items {
		if time.Now().After(item.expires) {
			delete(s.items, path)
			continue
		}
		if item.hash == hash {
			return "http://" + s.address + path, nil
		}
		if oldest == "" || item.expires.Before(s.items[oldest].expires) {
			oldest = path
		}
	}
	if len(s.items) >= 8 {
		delete(s.items, oldest)
	}
	path := "/" + rand.Text()
	s.items[path] = snapshot{doc, time.Now().Add(snapshotTTL), hash}
	time.AfterFunc(snapshotTTL, func() { s.mu.Lock(); defer s.mu.Unlock(); delete(s.items, path) })
	return "http://" + s.address + path, nil
}

// Only URLs issued by the loopback snapshot server can reach the OS launcher.
func (a *App) ResponseSnapshot(document string, open bool) (string, error) {
	link, err := a.snapshots.link(document)
	if err == nil && open {
		err = browser.OpenURL(link)
	}
	return link, err
}

// Read retained resources only. Never fetch assets from the original server.
func (a *App) CapturedPreviewAssets(base string, refs []string) map[string]string {
	result := map[string]string{}
	origin, err := url.Parse(base)
	if err != nil || (origin.Scheme != "http" && origin.Scheme != "https") || origin.Host == "" || a.store == nil {
		return result
	}
	budget := 3 << 20
	for i, ref := range refs {
		if i >= 32 || budget <= 0 {
			break
		}
		u, err := origin.Parse(ref)
		if err != nil || u.User != nil || u.Scheme != origin.Scheme || !strings.EqualFold(u.Host, origin.Host) {
			continue
		}
		page := a.store.ListSitePage(u.Scheme, u.Host, u.EscapedPath(), false, 0, 100)
		for _, e := range page.Entries {
			if e.Method != "GET" || e.StatusCode != 200 || e.Length > budget || e.Path != u.RequestURI() {
				continue
			}
			f, ok := a.store.Get(e.ID)
			if !ok {
				continue
			}
			mime := strings.ToLower(mimeOf(f.Response.Headers))
			switch mime {
			case "image/png", "image/jpeg", "image/gif", "image/webp", "image/avif", "text/css":
			default:
				continue
			}
			data, _, err := decodeForDisplay(f.Response.Headers, f.Response.Body)
			if err != nil || f.Response.Truncated || len(data) > budget {
				break
			}
			result[ref] = "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(data)
			budget -= len(data)
			break
		}
	}
	return result
}
