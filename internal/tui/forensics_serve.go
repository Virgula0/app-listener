package tui

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// selfSignedValidity bounds a generated certificate: it lives only in this process anyway.
const selfSignedValidity = 7 * 24 * time.Hour

// ServeForensics serves the analyze mirror: browser keys are forwarded (its session must be
// read-only), and a bind outside loopback needs options.TLS. It ends when the user quits or quit closes.
func ServeForensics(quit <-chan struct{}, local, browser tea.Model, options ServeOptions) error {
	if err := CheckForensicsServe(options.Address, options.TLS != nil); err != nil {
		return err
	}
	options.Input = true
	return serveUntil(quit, local, browser, options)
}

// CheckForensicsServe refuses plain HTTP outside loopback: the mirror carries protected paths
// and its Basic Auth password.
func CheckForensicsServe(address string, tlsOn bool) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return fmt.Errorf("invalid --serve address %q: expected host:port", address)
	}
	if tlsOn || strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("--serve %s is outside loopback: TLS is required there", address)
}

// CheckServePassword refuses an empty --serve password or one equal to the edit-protected
// password: every browser viewer is given the serve password. Compared in constant time;
// neither is ever part of the error.
func CheckServePassword(servePassword, daemonPassword string) error {
	if servePassword == "" {
		return errors.New("--serve needs a non-empty --password")
	}
	a, b := sha256.Sum256([]byte(servePassword)), sha256.Sum256([]byte(daemonPassword))
	if subtle.ConstantTimeCompare(a[:], b[:]) == 1 {
		return errors.New("the --serve password must differ from the edit-protected password: " +
			"browser viewers get the serve password, never the daemon's")
	}
	return nil
}

// SelfSignedServeTLS makes an in-memory P-256 certificate for host and returns its config with
// the certificate's SHA-256 fingerprint (colon-separated hex), for the user to check in the
// browser.
func SelfSignedServeTLS(host string) (*tls.Config, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "app-listener forensics analyze"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(selfSignedValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else if host != "" {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, "", err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return ServeTLSConfig(&cert), Fingerprint(der), nil
}

// ServeTLSConfig is the mirror's TLS configuration around cert.
func ServeTLSConfig(cert *tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}
}

// Fingerprint is the SHA-256 of a DER certificate as colon-separated upper-case hex.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}
