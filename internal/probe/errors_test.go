package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
)

func TestClassify(t *testing.T) {
	op := func(err error) error { return &net.OpError{Op: "dial", Net: "tcp", Err: err} }
	cases := []struct {
		name string
		err  error
		op   Op
		want Kind
	}{
		{"canceled", context.Canceled, OpConnect, KindCanceled},
		{"deadline", context.DeadlineExceeded, OpConnect, KindTimeout},
		{"os deadline", os.ErrDeadlineExceeded, OpTLS, KindTimeout},
		{"refused", op(os.NewSyscallError("connect", syscall.ECONNREFUSED)), OpConnect, KindRefused},
		{"reset", op(syscall.ECONNRESET), OpTLS, KindReset},
		{"unreachable", op(syscall.ENETUNREACH), OpConnect, KindUnreachable},
		{"emfile", op(syscall.EMFILE), OpConnect, KindLocal},
		{"eaddrnotavail", op(syscall.EADDRNOTAVAIL), OpConnect, KindLocal},
		{"alert", tls.AlertError(40), OpTLS, KindTLS},
		{"record header", tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}, OpTLS, KindTLS},
		{"eof in tls", io.EOF, OpTLS, KindTLS},
		{"eof in http", fmt.Errorf("read: %w", io.ErrUnexpectedEOF), OpHTTP, KindReset},
		{"unknown in tls", errors.New("boom"), OpTLS, KindTLS},
		{"unknown", errors.New("boom"), OpHTTP, KindOther},
	}
	for _, c := range cases {
		if got := KindOf(wrap(c.op, c.err)); got != c.want {
			t.Errorf("%s: kind = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestWrapKeepsExistingClassification(t *testing.T) {
	inner := NewError(OpConnect, KindRefused, errors.New("x"))
	outer := wrap(OpTrace, fmt.Errorf("get: %w", inner))
	var pe *Error
	if !errors.As(outer, &pe) || pe.Op != OpConnect || pe.Kind != KindRefused {
		t.Fatalf("classification lost: %v", outer)
	}
	if wrap(OpTLS, nil) != nil {
		t.Fatal("wrap(nil) != nil")
	}
}
