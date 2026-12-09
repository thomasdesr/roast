package roast

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"time"

	"github.com/thomasdesr/roast/internal/errorutil"
)

// keyExchangeGroups is the only key exchange roast offers or accepts: the
// post-quantum hybrid Go prefers by default. Pinning it means a peer that can
// only do classical (elliptic-curve) key exchange fails the handshake instead
// of downgrading.
var keyExchangeGroups = []tls.CurveID{tls.X25519MLKEM768}

// nextProtos is the ALPN protocol both ends offer. Roast's callers speak HTTP/2
// over its connections, and a peer that requires h2 to be negotiated needs
// every peer to offer it. A peer that offers no protocol still connects, with
// none negotiated.
var nextProtos = []string{"h2"}

type caBundle struct {
	priv *mldsa.PrivateKey
	cert *x509.Certificate

	certPEM []byte
}

func makeLocalCA() (*caBundle, error) {
	priv, err := generateKey()
	if err != nil {
		return nil, errorutil.Wrap(err, "generate keys")
	}

	template := baseX509Cert()
	template.IsCA = true
	template.KeyUsage = x509.KeyUsageCertSign
	template.BasicConstraintsValid = true

	// Self-sign ourselves
	certDERBytes, err := x509.CreateCertificate(rand.Reader, template, template, priv.Public(), priv)
	if err != nil {
		return nil, errorutil.Wrap(err, "create certificate")
	}

	x509Cert, err := x509.ParseCertificate(certDERBytes)
	if err != nil {
		return nil, errorutil.Wrap(err, "parsing the cert we just created")
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDERBytes})
	if certPEM == nil {
		return nil, errors.New("encode cert pem")
	}

	return &caBundle{
		cert: x509Cert,
		priv: priv,

		certPEM: certPEM,
	}, nil
}

// generateKey makes the ML-DSA key for a CA or leaf certificate. ML-DSA-44 is
// the parameter set Go's crypto/mldsa recommends for most applications.
func generateKey() (*mldsa.PrivateKey, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, errorutil.Wrap(err, "generate ML-DSA-44 key")
	}

	return key, nil
}

func baseX509Cert() *x509.Certificate {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)

	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		panic(err)
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Minute * 15),
	}

	return template
}

type clientHello struct {
	ClientCA        []byte   // PEM-encoded
	ServerHostnames []string // DNS names or IP addresses
}

func makeServerConfig(localCA caBundle, ch clientHello) (*tls.Config, error) {
	serverCert, err := generateServerCert(localCA, ch.ServerHostnames)
	if err != nil {
		return nil, errorutil.Wrap(err, "generate server cert")
	}

	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(ch.ClientCA) {
		return nil, errors.New("append client CA")
	}

	serverConfig := &tls.Config{
		Certificates: []tls.Certificate{*serverCert},
		ClientCAs:    caCertPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,

		MinVersion:       tls.VersionTLS13,
		CurvePreferences: keyExchangeGroups,
		NextProtos:       nextProtos,
	}

	return serverConfig, nil
}

func generateServerCert(localCA caBundle, serverHostnames []string) (*tls.Certificate, error) {
	serverCertTemplate := baseX509Cert()
	serverCertTemplate.KeyUsage = x509.KeyUsageDigitalSignature
	serverCertTemplate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}

	// Set the appropriate DNS names and IP addresses on the template
	for _, h := range serverHostnames {
		if ip := net.ParseIP(h); ip != nil {
			serverCertTemplate.IPAddresses = append(serverCertTemplate.IPAddresses, ip)
		} else {
			serverCertTemplate.DNSNames = append(serverCertTemplate.DNSNames, h)
		}
	}

	serverPriv, err := generateKey()
	if err != nil {
		return nil, errorutil.Wrap(err, "generate server keys")
	}

	serverCertDER, err := x509.CreateCertificate(
		rand.Reader,
		serverCertTemplate,
		localCA.cert,
		serverPriv.Public(),
		localCA.priv,
	)
	if err != nil {
		return nil, errorutil.Wrap(err, "create server cert")
	}

	serverCert, err := x509.ParseCertificate(serverCertDER)
	if err != nil {
		return nil, errorutil.Wrap(err, "parse server cert")
	}

	return &tls.Certificate{
		Certificate: [][]byte{serverCertDER},
		PrivateKey:  serverPriv,
		Leaf:        serverCert,
	}, nil
}

type serverHello struct {
	ServerCA []byte // PEM-encoded
}

func makeClientConfig(localCA caBundle, hostname string, sh serverHello) (*tls.Config, error) {
	clientCert, err := generateClientCert(localCA)
	if err != nil {
		return nil, errorutil.Wrap(err, "generate client cert")
	}

	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(sh.ServerCA) {
		return nil, errors.New("append server CA")
	}

	clientConfig := &tls.Config{
		Certificates: []tls.Certificate{*clientCert},
		RootCAs:      caCertPool,

		// Who are we talking to? This should be the hostname of the server
		ServerName: hostname,

		MinVersion:       tls.VersionTLS13,
		CurvePreferences: keyExchangeGroups,
		NextProtos:       nextProtos,
	}

	return clientConfig, nil
}

func generateClientCert(localCA caBundle) (*tls.Certificate, error) {
	clientCertTemplate := baseX509Cert()
	clientCertTemplate.KeyUsage = x509.KeyUsageDigitalSignature
	clientCertTemplate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}

	// TODO: Figure out if we should use some sort of local name for the client cert
	clientPriv, err := generateKey()
	if err != nil {
		return nil, errorutil.Wrap(err, "generate client keys")
	}

	clientCertDER, err := x509.CreateCertificate(
		rand.Reader,
		clientCertTemplate,
		localCA.cert,
		clientPriv.Public(),
		localCA.priv,
	)
	if err != nil {
		return nil, errorutil.Wrap(err, "create client cert")
	}

	clientCert, err := x509.ParseCertificate(clientCertDER)
	if err != nil {
		return nil, errorutil.Wrap(err, "parse client cert")
	}

	return &tls.Certificate{
		Certificate: [][]byte{clientCertDER},
		PrivateKey:  clientPriv,
		Leaf:        clientCert,
	}, nil
}
