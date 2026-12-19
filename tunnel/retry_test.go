package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestRetryStopsImmediatelyOnNonRecoverableErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"canceled", context.Canceled},
		{"deadline", context.DeadlineExceeded},
		{"not_support", C.ErrNotSupport},
		{"conn_refused", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}},
		{"x509_unknown_ca", x509.UnknownAuthorityError{}},
		{"tls_cert_verify", &tls.CertificateVerificationError{Err: errors.New("bad cert")}},
		{"tls_record_header", tls.RecordHeaderError{Msg: "not tls"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			attempts := 0
			_, err := retry(context.Background(), func(ctx context.Context) (int, error) {
				attempts++
				return 0, tc.err
			}, nil)
			if err == nil {
				t.Fatalf("expected error")
			}
			if attempts != 1 {
				t.Fatalf("expected 1 attempt for non-recoverable error %s, got %d", tc.name, attempts)
			}
		})
	}
}

func TestRetryRetriesTransientError(t *testing.T) {
	attempts := 0
	val, err := retry(context.Background(), func(ctx context.Context) (int, error) {
		attempts++
		if attempts < 3 {
			return 0, fmt.Errorf("temporary network glitch")
		}
		return 42, nil
	}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != 42 || attempts != 3 {
		t.Fatalf("expected val=42 attempts=3, got val=%d attempts=%d", val, attempts)
	}
}
