package trust

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/vexar/vexar/internal/cert"
)

// Linux trust support. Two independent stores matter:
//
//   - the system CA bundle, used by curl, Go, and most system tools
//     (/usr/local/share/ca-certificates + update-ca-certificates on Debian/Kali);
//   - the NSS databases used by Chromium/Chrome/Edge (~/.pki/nssdb) and by each
//     Firefox profile.
//
// The system store needs root; the NSS stores are per-user and only need
// certutil from libnss3-tools. Install succeeds when at least one store was
// updated, so a desktop without pkexec can still make the common browsers work.

const (
	linuxNickname   = "VEXAR Root CA"
	linuxSystemFile = "/usr/local/share/ca-certificates/vexar-ca.crt"
	linuxBundle     = "/etc/ssl/certs/ca-certificates.crt"
)

func installLinux(ca *cert.Authority) error {
	return withCertFile(ca, func(path string) error {
		var errs []string

		// Per-user NSS stores first: no authorisation prompt.
		nssTried, nssErr := installNSS(path)
		if nssErr != nil {
			errs = append(errs, nssErr.Error())
		}

		sysErr := installSystemStore(path)
		if sysErr != nil {
			errs = append(errs, sysErr.Error())
		}

		if (nssTried && nssErr == nil) || sysErr == nil {
			return nil
		}
		if len(errs) == 0 {
			return errors.New("no certificate store was updated")
		}
		return fmt.Errorf("could not install the certificate: %s", strings.Join(errs, "; "))
	})
}

func removeLinux(ca *cert.Authority) error {
	var errs []string
	if err := removeNSS(); err != nil {
		errs = append(errs, err.Error())
	}
	if err := removeSystemStore(); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return fmt.Errorf("could not remove the certificate: %s", strings.Join(errs, "; "))
	}
	return nil
}

func trustedLinux(ca *cert.Authority) bool {
	if systemStoreHas(ca) || nssHas() {
		return true
	}
	// Fall back to the platform verifier for stores we don't manage directly.
	return trustedWith(ca, nil)
}

// systemStoreHas reads the bundle fresh instead of trusting x509's cached
// SystemCertPool, which would keep reporting "not trusted" until restart.
func systemStoreHas(ca *cert.Authority) bool {
	want := ca.RootCertPEM()
	block, _ := pem.Decode(want)
	if block == nil {
		return false
	}
	for _, path := range []string{linuxBundle, "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for {
			var b *pem.Block
			b, data = pem.Decode(data)
			if b == nil {
				break
			}
			if b.Type == "CERTIFICATE" && bytes.Equal(b.Bytes, block.Bytes) {
				return true
			}
		}
	}
	return false
}

func installSystemStore(certPath string) error {
	if _, err := os.Stat("/usr/sbin/update-ca-certificates"); err != nil {
		if _, err := os.Stat("/usr/bin/update-ca-certificates"); err != nil {
			return errors.New("update-ca-certificates not found (install ca-certificates)")
		}
	}
	cmd := fmt.Sprintf("install -m 0644 %s %s && update-ca-certificates", shellQuote(certPath), linuxSystemFile)
	if os.Geteuid() == 0 {
		out, err := run("sh", "-c", cmd)
		if err != nil {
			return commandError("update-ca-certificates", out, err)
		}
		return nil
	}
	if _, err := exec.LookPath("pkexec"); err == nil {
		out, err := run("pkexec", "sh", "-c", cmd)
		if err != nil {
			if isCancel(out) {
				return ErrCancelled
			}
			return commandError("pkexec", out, err)
		}
		return nil
	}
	if _, err := exec.LookPath("sudo"); err == nil {
		out, err := run("sudo", "-n", "sh", "-c", cmd)
		if err != nil {
			return commandError("sudo", out, err)
		}
		return nil
	}
	return errors.New("root access needed for the system store: install pkexec (policykit-1) or run VEXAR with sudo")
}

func removeSystemStore() error {
	cmd := fmt.Sprintf("rm -f %s && update-ca-certificates --fresh", linuxSystemFile)
	if os.Geteuid() == 0 {
		out, err := run("sh", "-c", cmd)
		if err != nil {
			return commandError("update-ca-certificates", out, err)
		}
		return nil
	}
	if _, err := exec.LookPath("pkexec"); err == nil {
		out, err := run("pkexec", "sh", "-c", cmd)
		if err != nil {
			if isCancel(out) {
				return ErrCancelled
			}
			// A missing file is not an error: the goal is that it is gone.
			if strings.Contains(strings.ToLower(string(out)), "no such file") {
				return nil
			}
			return commandError("pkexec", out, err)
		}
		return nil
	}
	if _, err := exec.LookPath("sudo"); err == nil {
		out, err := run("sudo", "-n", "sh", "-c", cmd)
		if err != nil {
			return commandError("sudo", out, err)
		}
		return nil
	}
	return errors.New("root access needed for the system store")
}

// nssDirs lists the NSS databases used by Chromium-family browsers and Firefox.
func nssDirs() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var dirs []string
	chrome := filepath.Join(home, ".pki", "nssdb")
	if _, err := os.Stat(filepath.Join(chrome, "cert9.db")); err == nil {
		dirs = append(dirs, chrome)
	}
	patterns := []string{
		filepath.Join(home, ".mozilla", "firefox", "*", "cert9.db"),
		filepath.Join(home, "snap", "firefox", "common", ".mozilla", "firefox", "*", "cert9.db"),
	}
	for _, pattern := range patterns {
		matches, _ := filepath.Glob(pattern)
		for _, m := range matches {
			dirs = append(dirs, filepath.Dir(m))
		}
	}
	return dirs
}

// ensureNSS creates Chromium's user database when it doesn't exist yet, so a
// fresh profile still gets the certificate.
func ensureNSS() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".pki", "nssdb")
	if _, err := os.Stat(filepath.Join(dir, "cert9.db")); err == nil {
		return dir, nil
	}
	if _, err := exec.LookPath("certutil"); err != nil {
		return "", errors.New("certutil not found: install libnss3-tools to trust the certificate in Chrome/Edge")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	out, err := run("certutil", "-N", "--empty-password", "-d", "sql:"+dir)
	if err != nil {
		return "", commandError("certutil -N", out, err)
	}
	return dir, nil
}

func installNSS(certPath string) (bool, error) {
	if _, err := exec.LookPath("certutil"); err != nil {
		return false, errors.New("certutil not found: install libnss3-tools to trust the certificate in Chrome/Edge and Firefox")
	}
	chrome, err := ensureNSS()
	if err != nil {
		return false, err
	}
	dirs := append([]string{chrome}, nssDirs()...)
	seen := map[string]bool{}
	tried := false
	var errs []string
	for _, dir := range dirs {
		if seen[dir] {
			continue
		}
		seen[dir] = true
		tried = true
		// Replace any older copy so the nickname stays unique.
		_, _ = run("certutil", "-D", "-d", "sql:"+dir, "-n", linuxNickname)
		out, err := run("certutil", "-A", "-d", "sql:"+dir, "-t", "C,,", "-n", linuxNickname, "-i", certPath)
		if err != nil {
			errs = append(errs, commandError("certutil -A", out, err).Error())
		}
	}
	if len(errs) > 0 && len(errs) == len(seen) {
		return tried, errors.New(strings.Join(errs, "; "))
	}
	return tried, nil
}

func removeNSS() error {
	if _, err := exec.LookPath("certutil"); err != nil {
		return nil
	}
	var errs []string
	for _, dir := range nssDirs() {
		out, err := run("certutil", "-D", "-d", "sql:"+dir, "-n", linuxNickname)
		if err != nil && !strings.Contains(strings.ToLower(string(out)), "could not find") {
			errs = append(errs, commandError("certutil -D", out, err).Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func nssHas() bool {
	if _, err := exec.LookPath("certutil"); err != nil {
		return false
	}
	for _, dir := range nssDirs() {
		if _, err := run("certutil", "-L", "-d", "sql:"+dir, "-n", linuxNickname); err == nil {
			return true
		}
	}
	return false
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func commandError(name string, out []byte, err error) error {
	msg := strings.TrimSpace(string(out))
	if msg == "" {
		return fmt.Errorf("%s: %w", name, err)
	}
	return fmt.Errorf("%s: %s", name, msg)
}

func isCancel(out []byte) bool {
	s := strings.ToLower(string(out))
	return strings.Contains(s, "cancel") || strings.Contains(s, "dismiss")
}
