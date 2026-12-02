package hello

import (
	"bytes"
	"errors"
	"testing"

	"github.com/lingulingo/tlsprint"
	"github.com/lingulingo/tlsprint/iana"
)

// Real compress_certificate extension bodies, captured from live handshakes
// against a local TLS server.
//
// Chrome 158.0.8127.36 on macOS offers brotli only.
// Firefox 153.8.0esr on macOS offers zlib, brotli and zstd.
//
// RFC 8879 §3.1 declares the algorithm vector with a one-byte length prefix
// (`CertificateCompressionAlgorithm algorithms<2..2^8-2>`). These two vectors
// are the regression guard for that framing: a two-byte reader rejects both.
var certCompressionVectors = []struct {
	name string
	body string
	want []uint16
}{
	{"chrome158", "020002", []uint16{2}},
	{"firefox153", "06000100020003", []uint16{1, 2, 3}},
}

func TestDecodeCertCompressionRealClients(t *testing.T) {
	for _, v := range certCompressionVectors {
		t.Run(v.name, func(t *testing.T) {
			raw, err := hexDecode(v.body)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecodeCertCompression(raw)
			if err != nil {
				t.Fatalf("DecodeCertCompression(%s): %v", v.body, err)
			}
			if len(got) != len(v.want) {
				t.Fatalf("algorithms = %v, want %v", got, v.want)
			}
			for i := range got {
				if got[i] != v.want[i] {
					t.Fatalf("algorithms = %v, want %v", got, v.want)
				}
			}
		})
	}
}

func TestCertCompressionRoundTrip(t *testing.T) {
	for _, v := range certCompressionVectors {
		t.Run(v.name, func(t *testing.T) {
			encoded := EncodeCertCompression(v.want)
			want, err := hexDecode(v.body)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(encoded, want) {
				t.Fatalf("EncodeCertCompression(%v) = %x, want %s", v.want, encoded, v.body)
			}
			back, err := DecodeCertCompression(encoded)
			if err != nil {
				t.Fatal(err)
			}
			if len(back) != len(v.want) {
				t.Fatalf("round trip = %v, want %v", back, v.want)
			}
			for i := range back {
				if back[i] != v.want[i] {
					t.Fatalf("round trip = %v, want %v", back, v.want)
				}
			}
		})
	}
}

func TestEncodeCertCompressionEmpty(t *testing.T) {
	if got := EncodeCertCompression(nil); got != nil {
		t.Fatalf("EncodeCertCompression(nil) = %x, want nil", got)
	}
}

func TestCertCompressionErrors(t *testing.T) {
	if _, err := DecodeCertCompression(nil); !errors.Is(err, ErrShortData) {
		t.Fatalf("empty body error = %v, want ErrShortData", err)
	}
	// Odd byte count: the vector length must cover whole two-byte identifiers.
	if _, err := DecodeCertCompression([]byte{0x03, 0x00, 0x01, 0x00}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("odd length error = %v, want ErrMalformed", err)
	}
	// Declared length runs past the end of the body.
	if _, err := DecodeCertCompression([]byte{0x06, 0x00, 0x01}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("truncated body error = %v, want ErrMalformed", err)
	}
}

// TestProfileWireRoundTripCertCompression drives the extension through the
// full profile -> wire -> profile path, which is the direction that used to
// emit an empty body (no encoder) before the framing fix.
func TestProfileWireRoundTripCertCompression(t *testing.T) {
	p := &tlsprint.TLSProfile{
		LegacyVersion: 0x0303,
		CipherSuites:  []uint16{iana.GreaseMarker, 0x1301, 0x1302, 0x1303},
		Extensions: []uint16{
			iana.ExtServerName,
			iana.ExtSupportedGroups,
			iana.ExtSignatureAlgorithms,
			iana.ExtSupportedVersions,
			iana.ExtCompressCertificate,
			iana.ExtPSKKeyExchangeModes,
		},
		SupportedGroups:     []uint16{iana.GreaseMarker, 0x11ec, 29, 23},
		SignatureAlgorithms: []uint16{0x0403, 0x0503, 0x0804},
		SupportedVersions:   []uint16{iana.GreaseMarker, 0x0304, 0x0303},
		CertCompression:     []uint16{1, 2, 3},
		PSKKeyExchangeModes: []byte{1},
	}

	ch, err := ToClientHello(p)
	if err != nil {
		t.Fatal(err)
	}
	ext, ok := ch.FindExtension(iana.ExtCompressCertificate)
	if !ok {
		t.Fatal("compress_certificate extension missing from built hello")
	}
	body := ext.Data
	if want, _ := hexDecode("06000100020003"); !bytes.Equal(body, want) {
		t.Fatalf("wire body = %x, want %x", body, want)
	}

	record, err := ch.MarshalRecord(0x0301)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(record)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got, err := back.TLSProfile()
	if err != nil {
		t.Fatalf("TLSProfile: %v", err)
	}
	if len(got.CertCompression) != 3 || got.CertCompression[0] != 1 || got.CertCompression[1] != 2 || got.CertCompression[2] != 3 {
		t.Fatalf("CertCompression = %v, want [1 2 3]", got.CertCompression)
	}
}

// hexDecode is a tiny local hex helper so the golden vectors stay readable.
func hexDecode(s string) ([]byte, error) {
	out := make([]byte, len(s)/2)
	for i := 0; i < len(out); i++ {
		hi, err := hexVal(s[2*i])
		if err != nil {
			return nil, err
		}
		lo, err := hexVal(s[2*i+1])
		if err != nil {
			return nil, err
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func hexVal(c byte) (byte, error) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', nil
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, nil
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, nil
	}
	return 0, errors.New("invalid hex digit")
}
