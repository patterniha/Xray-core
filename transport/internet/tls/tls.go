package tls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"math"
	"math/big"
	"slices"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/utils"
)

type Interface interface {
	net.Conn
	HandshakeContext(ctx context.Context) error
	VerifyHostname(host string) error
	HandshakeContextServerName(ctx context.Context) string
	NegotiatedProtocol() string
}

var (
	_ buf.Writer = (*Conn)(nil)
	_ Interface  = (*Conn)(nil)
)

type Conn struct {
	*tls.Conn
	suppressCloseNotify atomic.Bool
}

const tlsCloseTimeout = 250 * time.Millisecond

func (c *Conn) SuppressCloseNotify() {
	c.suppressCloseNotify.Store(true)
}

func (c *Conn) Close() error {
	if c.suppressCloseNotify.Load() {
		return c.Conn.NetConn().Close()
	}
	timer := time.AfterFunc(tlsCloseTimeout, func() {
		c.Conn.NetConn().Close()
	})
	defer timer.Stop()
	return c.Conn.Close()
}

func (c *Conn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	mb = buf.Compact(mb)
	mb, err := buf.WriteMultiBuffer(c, mb)
	buf.ReleaseMulti(mb)
	return err
}

func (c *Conn) HandshakeContextServerName(ctx context.Context) string {
	if err := c.HandshakeContext(ctx); err != nil {
		return ""
	}
	return c.ConnectionState().ServerName
}

func (c *Conn) NegotiatedProtocol() string {
	state := c.ConnectionState()
	return state.NegotiatedProtocol
}

// Client initiates a TLS client handshake on the given connection.
func Client(c net.Conn, config *tls.Config) net.Conn {
	tlsConn := tls.Client(c, config)
	return &Conn{Conn: tlsConn}
}

// Server initiates a TLS server handshake on the given connection.
func Server(c net.Conn, config *tls.Config) net.Conn {
	tlsConn := tls.Server(c, config)
	return &Conn{Conn: tlsConn}
}

// DefaultHandshakeTimeout bounds the TLS handshake when tlsHandshakeTimeout is unset.
const DefaultHandshakeTimeout = 16 * time.Second

// HandshakeTimeout returns the configured TLS handshake deadline, or
// DefaultHandshakeTimeout when unset.
func (c *Config) HandshakeTimeout() time.Duration {
	if c == nil || c.TlsHandshakeTimeout <= 0 {
		return DefaultHandshakeTimeout
	}
	return time.Duration(c.TlsHandshakeTimeout) * time.Millisecond
}

// handshakeTimeoutKey marks a context from HandshakeTimeoutContext, whose bound then
// replaces Chrome's 30 s in UConn.HandshakeContext.
type handshakeTimeoutKey struct{}

// HandshakeTimeoutContext derives a context that bounds the TLS handshake to d when d > 0,
// applying to both uTLS and native Go TLS (both honor context cancellation during the
// handshake). The returned cancel is always safe to call.
func HandshakeTimeoutContext(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(context.WithValue(ctx, handshakeTimeoutKey{}, true), d)
}

type UConn struct {
	*utls.UConn
}

var _ Interface = (*UConn)(nil)

// Chrome always closes the underlying transport directly without sending a close_notify.
func (c *UConn) Close() error {
	return c.NetConn().Close()
}

func (c *UConn) HandshakeContext(ctx context.Context) error {
	if ctx.Value(handshakeTimeoutKey{}) != nil { // bounded by tlsHandshakeTimeout instead
		return c.UConn.HandshakeContext(ctx)
	}
	// https://github.com/chromium/chromium/blob/94dd3627e9794fa2ad276da86422cf61f5cd4578/net/socket/tls_stream_attempt.h#L36-L37
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return c.UConn.HandshakeContext(ctx)
}

func (c *UConn) HandshakeContextServerName(ctx context.Context) string {
	if err := c.HandshakeContext(ctx); err != nil {
		return ""
	}
	return c.ConnectionState().ServerName
}

// WebsocketHandshakeContext basically calls UConn.Handshake inside it but it will try
// to build outer ALPN to `http/1.1` or `h2 http/1.1` (if manually specified for camouflage)
func (c *UConn) WebsocketHandshakeContext(ctx context.Context) error {
	config := *utils.AccessField[*utls.Config](c, "config")
	ALPN := slices.Clone(config.NextProtos)
	// set other kinds of ALPN to http/1.1
	if !slices.Equal(ALPN, []string{"h2", "http/1.1"}) {
		ALPN = []string{"http/1.1"}
	}
	// Build the handshake state. This will apply every variable of the TLS of the
	// fingerprint in the UConn
	if err := c.BuildHandshakeState(); err != nil {
		return err
	}
	// Do not modify outer ALPN if ECH is used
	// Outer ALPN will be h2,http/1.1, and real http/1.1 in config will be hidden in ECH
	if config.EncryptedClientHelloConfigList != nil {
		config.NextProtos = []string{"http/1.1"}
		return c.HandshakeContext(ctx)
	}
	// Chrome won't send ApplicationSettingsExtension for h1 request
	if slices.Equal(ALPN, []string{"http/1.1"}) {
		c.Extensions = slices.DeleteFunc(c.Extensions, func(extension utls.TLSExtension) bool {
			switch extension.(type) {
			case *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
				return true
			}
			return false
		})
	}
	// Iterate over extensions and check for utls.ALPNExtension
	hasALPNExtension := false
	for _, extension := range c.Extensions {
		if alpn, ok := extension.(*utls.ALPNExtension); ok {
			hasALPNExtension = true
			alpn.AlpnProtocols = ALPN
			break
		}
	}
	if !hasALPNExtension { // Append extension if doesn't exists
		c.Extensions = append(c.Extensions, &utls.ALPNExtension{AlpnProtocols: ALPN})
	}
	// Rebuild the client hello and do the handshake
	if err := c.BuildHandshakeState(); err != nil {
		return err
	}
	return c.HandshakeContext(ctx)
}

func (c *UConn) NegotiatedProtocol() string {
	state := c.ConnectionState()
	return state.NegotiatedProtocol
}

func (c *UConn) ConnectionState() tls.ConnectionState {
	s := c.UConn.ConnectionState()
	var state tls.ConnectionState
	state.HandshakeComplete = s.HandshakeComplete
	state.Version = s.Version
	state.NegotiatedProtocol = s.NegotiatedProtocol
	state.DidResume = s.DidResume
	state.ServerName = s.ServerName
	state.CipherSuite = s.CipherSuite
	state.PeerCertificates = s.PeerCertificates
	state.VerifiedChains = s.VerifiedChains
	state.SignedCertificateTimestamps = s.SignedCertificateTimestamps
	state.OCSPResponse = s.OCSPResponse
	state.TLSUnique = s.TLSUnique
	state.ECHAccepted = s.ECHAccepted
	return state
}

// decoyHello is a ClientHello of fingerprint id for name, shorter than below, preferably
// one with name early enough to be in the first packet.
func decoyHello(name string, id utls.ClientHelloID, below int) (fits []byte) {
	for range 24 {
		u := utls.UClient(nil, &utls.Config{ServerName: name, InsecureSkipVerify: true}, id)
		if u.BuildHandshakeState() != nil {
			break
		}
		raw := u.HandshakeState.Hello.Raw
		hello := append([]byte{0x16, 3, 1, byte(len(raw) >> 8), byte(len(raw))}, raw...)
		if len(hello) < below {
			fits = hello
			if bytes.Index(hello, []byte(name)) < 1000 {
				break
			}
		}
		id.Seed = nil // a new shape for the randomized fingerprints
	}
	return fits
}

// EmbedDecoy gives a Decoy222 conn under c a decoy ClientHello in u's fingerprint. For
// embed it goes inside u's ClientHello as an unknown extension, before a pre_shared_key,
// which must stay last.
func EmbedDecoy(c net.Conn, u *utls.UConn) {
	id := u.ClientHelloID
	if id == utls.HelloGolang {
		return
	}
	for {
		switch d := c.(type) {
		case interface {
			SetDecoyHello(func(name string, below int) []byte)
		}:
			d.SetDecoyHello(func(name string, below int) []byte { return decoyHello(name, id, below) })
			return
		case interface {
			DecoyName() string
			SetDecoy([]byte)
		}:
			// BuildHandshakeState sets NextProtos to the fingerprint's ALPN, which WebsocketHandshakeContext reads.
			config := *utils.AccessField[*utls.Config](u, "config")
			defer func(protos []string) { config.NextProtos = protos }(config.NextProtos)
			hello := decoyHello(d.DecoyName(), id, math.MaxInt)
			if hello == nil || u.BuildHandshakeState() != nil {
				return
			}
			at := len(u.Extensions)
			if at > 0 {
				if _, psk := u.Extensions[at-1].(utls.PreSharedKeyExtension); psk {
					at--
				}
			}
			ext := uint16(0xff02 + dice.Roll(0xfc))
			if ext >= 0xffce { // skip the old ESNI type
				ext++
			}
			u.Extensions = slices.Insert(u.Extensions, at, utls.TLSExtension(&utls.GenericExtension{Id: ext, Data: hello}))
			if u.BuildHandshakeState() == nil {
				d.SetDecoy(hello)
			}
			return
		case interface{ RawConn() net.Conn }:
			c = d.RawConn()
		default:
			return
		}
	}
}

func UClient(c net.Conn, config *tls.Config, fingerprint *utls.ClientHelloID) net.Conn {
	utlsConn := utls.UClient(c, copyConfig(config), *fingerprint)
	EmbedDecoy(c, utlsConn)
	return &UConn{UConn: utlsConn}
}

// ChromeClient completes a Chrome uTLS handshake and closes c on failure.
func ChromeClient(ctx context.Context, c net.Conn, config *tls.Config) (*UConn, error) {
	conn := UClient(c, config, &utls.HelloChrome_Auto).(*UConn)
	if err := conn.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return conn, nil
}

// ChromeClient120 is ChromeClient with HelloChrome_120, whose ClientHello has no
// post-quantum key share and fits in one packet.
func ChromeClient120(ctx context.Context, c net.Conn, config *tls.Config) (*UConn, error) {
	conn := UClient(c, config, &utls.HelloChrome_120).(*UConn)
	if err := conn.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return conn, nil
}

// globalUTLSSessionCache is the uTLS-native client session cache (utls.ClientSessionCache
// is a distinct interface from crypto/tls's, so globalSessionCache cannot be reused here).
var globalUTLSSessionCache = utls.NewLRUClientSessionCache(128)

func copyConfig(c *tls.Config) *utls.Config {
	config := &utls.Config{
		DynamicRecordSizingDisabled:    true,
		Rand:                           c.Rand,
		RootCAs:                        c.RootCAs,
		ServerName:                     c.ServerName,
		InsecureSkipVerify:             c.InsecureSkipVerify,
		VerifyPeerCertificate:          c.VerifyPeerCertificate,
		KeyLogWriter:                   c.KeyLogWriter,
		EncryptedClientHelloConfigList: c.EncryptedClientHelloConfigList,
		NextProtos:                     c.NextProtos,
		SessionTicketsDisabled:         c.SessionTicketsDisabled,
		OmitEmptyPsk:                   true,
	}
	if c.ClientSessionCache != nil { // as in crypto/tls, no session cache means no resumption
		config.ClientSessionCache = globalUTLSSessionCache
		config.AlwaysIncludePSK = !c.SessionTicketsDisabled
	}
	if c.GetClientCertificate != nil {
		config.GetClientCertificate = func(info *utls.CertificateRequestInfo) (*utls.Certificate, error) {
			schemes := make([]tls.SignatureScheme, len(info.SignatureSchemes))
			for i, s := range info.SignatureSchemes {
				schemes[i] = tls.SignatureScheme(s)
			}
			cert, err := c.GetClientCertificate(&tls.CertificateRequestInfo{
				AcceptableCAs:    info.AcceptableCAs,
				SignatureSchemes: schemes,
				Version:          info.Version,
			})
			if err != nil || cert == nil {
				return &utls.Certificate{}, err
			}
			return &utls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey, Leaf: cert.Leaf}, nil
		}
	}
	return config
}

func init() {
	bigInt, _ := rand.Int(rand.Reader, big.NewInt(int64(len(ModernFingerprints))))
	stopAt := int(bigInt.Int64())
	i := 0
	for _, v := range ModernFingerprints {
		if i == stopAt {
			PresetFingerprints["random"] = v
			break
		}
		i++
	}
	weights := utls.DefaultWeights
	weights.TLSVersMax_Set_VersionTLS13 = 1
	weights.FirstKeyShare_Set_CurveP256 = 0
	randomized := utls.HelloRandomizedALPN
	randomized.Seed, _ = utls.NewPRNGSeed()
	randomized.Weights = &weights
	randomizednoalpn := utls.HelloRandomizedNoALPN
	randomizednoalpn.Seed, _ = utls.NewPRNGSeed()
	randomizednoalpn.Weights = &weights
	PresetFingerprints["randomized"] = &randomized
	PresetFingerprints["randomizednoalpn"] = &randomizednoalpn
}

func GetFingerprint(name string) (fingerprint *utls.ClientHelloID) {
	if name == "" {
		return &utls.HelloChrome_Auto
	}
	if fingerprint = PresetFingerprints[name]; fingerprint != nil {
		return
	}
	if fingerprint = ModernFingerprints[name]; fingerprint != nil {
		return
	}
	if fingerprint = OtherFingerprints[name]; fingerprint != nil {
		return
	}
	return
}

var PresetFingerprints = map[string]*utls.ClientHelloID{
	// Recommended preset options in GUI clients
	"chrome":           &utls.HelloChrome_Auto,
	"firefox":          &utls.HelloFirefox_Auto,
	"safari":           &utls.HelloSafari_Auto,
	"ios":              &utls.HelloIOS_Auto,
	"android":          &utls.HelloAndroid_11_OkHttp,
	"edge":             &utls.HelloEdge_Auto,
	"360":              &utls.Hello360_Auto,
	"qq":               &utls.HelloQQ_Auto,
	"random":           nil,
	"randomized":       nil,
	"randomizednoalpn": nil,
	"unsafe":           nil,
}

var ModernFingerprints = map[string]*utls.ClientHelloID{
	// One of these will be chosen as `random` at startup
	// All of them must have X25519MLKEM768 before optional X25519, otherwise REALITY servers (since v26.9.9) will reject them
	"hellofirefox_148": &utls.HelloFirefox_148,
	"hellochrome_131":  &utls.HelloChrome_131,
	"hellochrome_133":  &utls.HelloChrome_133,
	"hellochrome_155":  &utls.HelloChrome_155,
	"hellosafari_26_3": &utls.HelloSafari_26_3,
}

var OtherFingerprints = map[string]*utls.ClientHelloID{
	// Golang, randomized, auto, and fingerprints that are too old
	"hellogolang":             &utls.HelloGolang,
	"hellorandomized":         &utls.HelloRandomized,
	"hellorandomizedalpn":     &utls.HelloRandomizedALPN,
	"hellorandomizednoalpn":   &utls.HelloRandomizedNoALPN,
	"hellofirefox_auto":       &utls.HelloFirefox_Auto,
	"hellofirefox_55":         &utls.HelloFirefox_55,
	"hellofirefox_56":         &utls.HelloFirefox_56,
	"hellofirefox_63":         &utls.HelloFirefox_63,
	"hellofirefox_65":         &utls.HelloFirefox_65,
	"hellofirefox_99":         &utls.HelloFirefox_99,
	"hellofirefox_102":        &utls.HelloFirefox_102,
	"hellofirefox_105":        &utls.HelloFirefox_105,
	"hellofirefox_120":        &utls.HelloFirefox_120,
	"hellochrome_auto":        &utls.HelloChrome_Auto,
	"hellochrome_58":          &utls.HelloChrome_58,
	"hellochrome_62":          &utls.HelloChrome_62,
	"hellochrome_70":          &utls.HelloChrome_70,
	"hellochrome_72":          &utls.HelloChrome_72,
	"hellochrome_83":          &utls.HelloChrome_83,
	"hellochrome_87":          &utls.HelloChrome_87,
	"hellochrome_96":          &utls.HelloChrome_96,
	"hellochrome_100":         &utls.HelloChrome_100,
	"hellochrome_102":         &utls.HelloChrome_102,
	"hellochrome_106_shuffle": &utls.HelloChrome_106_Shuffle,
	"hellochrome_120":         &utls.HelloChrome_120,
	"helloios_auto":           &utls.HelloIOS_Auto,
	"helloios_11_1":           &utls.HelloIOS_11_1,
	"helloios_12_1":           &utls.HelloIOS_12_1,
	"helloios_13":             &utls.HelloIOS_13,
	"helloios_14":             &utls.HelloIOS_14,
	"helloandroid_11_okhttp":  &utls.HelloAndroid_11_OkHttp,
	"helloedge_85":            &utls.HelloEdge_85,
	"helloedge_106":           &utls.HelloEdge_106,
	"helloedge_auto":          &utls.HelloEdge_Auto,
	"hellosafari_16_0":        &utls.HelloSafari_16_0,
	"hellosafari_auto":        &utls.HelloSafari_Auto,
	"hello360_auto":           &utls.Hello360_Auto,
	"hello360_7_5":            &utls.Hello360_7_5,
	"hello360_11_0":           &utls.Hello360_11_0,
	"helloqq_auto":            &utls.HelloQQ_Auto,
	"helloqq_11_1":            &utls.HelloQQ_11_1,

	// Chrome betas
	"hellochrome_100_psk":              &utls.HelloChrome_100_PSK,
	"hellochrome_112_psk_shuf":         &utls.HelloChrome_112_PSK_Shuf,
	"hellochrome_114_padding_psk_shuf": &utls.HelloChrome_114_Padding_PSK_Shuf,
	"hellochrome_115_pq":               &utls.HelloChrome_115_PQ,
	"hellochrome_115_pq_psk":           &utls.HelloChrome_115_PQ_PSK,
	"hellochrome_120_pq":               &utls.HelloChrome_120_PQ,
}
