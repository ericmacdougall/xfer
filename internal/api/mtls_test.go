package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"xfer/internal/policy"
)

func mkCert(t *testing.T, cn string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, isCA bool, ips ...net.IP) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, IPAddresses: ips, IsCA: isCA, BasicConstraintsValid: true}
	if isCA {
		tpl.KeyUsage |= x509.KeyUsageCertSign
	}
	parent, pk := tpl, k
	if ca != nil {
		parent, pk = ca, caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, pk)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestMutualTLSOnNonLoopback(t *testing.T) {
	ca, caKey, caPEM := mkCert(t, "ca", nil, nil, true)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	_, sk, spem := mkCert(t, "server", ca, caKey, false, net.ParseIP("127.0.0.1"))
	_, ck, cpem := mkCert(t, "client", ca, caKey, false)
	_ = caPEM
	srvCert := tls.Certificate{Certificate: [][]byte{decodePEM(spem)}, PrivateKey: sk}
	cliCert := tls.Certificate{Certificate: [][]byte{decodePEM(cpem)}, PrivateKey: ck}
	// "non-loopback" is simulated by the rule check on the host string; we bind loopback for the actual socket
	cfg := &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	if ln, err := Listen("tcp://0.0.0.0:0", ListenOpts{TLS: cfg}); err != nil {
		t.Fatalf("0.0.0.0 with mTLS should be allowed: %v", err)
	} else {
		ln.Close()
	}
	weak := &tls.Config{Certificates: []tls.Certificate{srvCert}}
	if ln, err := Listen("tcp://0.0.0.0:0", ListenOpts{TLS: weak}); err == nil {
		ln.Close()
		t.Fatal("TLS without client-cert verification accepted for a non-loopback bind")
	}
	ln, err := Listen("tcp://127.0.0.1:0", ListenOpts{TLS: cfg})
	if err != nil {
		t.Fatal(err)
	}
	f := newFx(t, policy.ModeUnprivileged, nil)
	go f.srv.Serve(ln)
	defer ln.Close()
	url := "https://" + ln.Addr().String() + "/healthz"
	// no client certificate: handshake must fail
	noCert := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 3 * time.Second}
	if resp, err := noCert.Get(url); err == nil {
		resp.Body.Close()
		t.Fatal("request without a client certificate succeeded")
	}
	// certificate from an unknown CA: must fail
	_, ok2, ok2pem := mkCert(t, "rogue", nil, nil, true)
	rogue := tls.Certificate{Certificate: [][]byte{decodePEM(ok2pem)}, PrivateKey: ok2}
	bad := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{rogue}}}, Timeout: 3 * time.Second}
	if resp, err := bad.Get(url); err == nil {
		resp.Body.Close()
		t.Fatal("client certificate from an untrusted CA accepted")
	}
	good := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cliCert}}}, Timeout: 3 * time.Second}
	resp, err := good.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	// mTLS is transport identity only; the API still requires a bearer token
	resp, _ = good.Get("https://" + ln.Addr().String() + "/v1/transfers")
	if resp.StatusCode != 401 {
		t.Fatalf("mTLS alone granted API access: %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func decodePEM(b []byte) []byte { blk, _ := pem.Decode(b); return blk.Bytes }
