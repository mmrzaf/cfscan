package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
)

// Op names the step of a probe that failed.
type Op string

// Probe steps.
const (
	OpConnect  Op = "connect"
	OpTLS      Op = "tls"
	OpHTTP     Op = "http"
	OpTrace    Op = "trace"
	OpHold     Op = "hold"
	OpDownload Op = "download"
	OpUpload   Op = "upload"
	OpOrigin   Op = "origin"
)

// Kind classifies why a probe failed. The distinction matters: a timeout
// usually means the address is filtered, a reset or TLS failure usually means
// deep packet inspection interfered, a certificate error means something other
// than Cloudflare answered, and a local error means our own machine ran out of
// sockets and the address is not to blame.
type Kind uint8

// Failure kinds.
const (
	KindOther Kind = iota
	KindTimeout
	KindRefused
	KindReset
	KindUnreachable
	KindTLS
	KindCert
	KindHTTP
	KindProtocol
	KindLocal
	KindCanceled
)

var kindNames = [...]string{
	KindOther:       "other",
	KindTimeout:     "timeout",
	KindRefused:     "refused",
	KindReset:       "reset",
	KindUnreachable: "unreachable",
	KindTLS:         "tls",
	KindCert:        "cert",
	KindHTTP:        "http",
	KindProtocol:    "protocol",
	KindLocal:       "local",
	KindCanceled:    "canceled",
}

func (k Kind) String() string {
	if int(k) < len(kindNames) {
		return kindNames[k]
	}
	return fmt.Sprintf("kind(%d)", k)
}

// Error is a classified probe failure.
type Error struct {
	Op   Op
	Kind Kind
	Err  error
}

func (e *Error) Error() string { return string(e.Op) + ": " + e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// NewError returns a classified error.
func NewError(op Op, kind Kind, err error) error { return &Error{Op: op, Kind: kind, Err: err} }

// Errorf returns a classified error with a formatted message.
func Errorf(op Op, kind Kind, format string, args ...any) error {
	return &Error{Op: op, Kind: kind, Err: fmt.Errorf(format, args...)}
}

// KindOf returns the failure kind of err.
func KindOf(err error) Kind {
	var pe *Error
	if errors.As(err, &pe) {
		return pe.Kind
	}
	return classify(err, "")
}

// wrap classifies err as a failure of op, unless it already is classified.
func wrap(op Op, err error) error {
	if err == nil {
		return nil
	}
	var pe *Error
	if errors.As(err, &pe) {
		return err
	}
	return &Error{Op: op, Kind: classify(err, op), Err: err}
}

func classify(err error, op Op) Kind {
	switch {
	case errors.Is(err, context.Canceled):
		return KindCanceled
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return KindTimeout
	case errors.Is(err, syscall.ECONNREFUSED):
		return KindRefused
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNABORTED), errors.Is(err, syscall.EPIPE):
		return KindReset
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return KindUnreachable
	case errors.Is(err, syscall.EMFILE), errors.Is(err, syscall.ENFILE),
		errors.Is(err, syscall.EADDRNOTAVAIL), errors.Is(err, syscall.ENOBUFS):
		return KindLocal
	}

	var (
		verr *tls.CertificateVerificationError
		uerr x509.UnknownAuthorityError
		herr x509.HostnameError
		ierr x509.CertificateInvalidError
	)
	if errors.As(err, &verr) || errors.As(err, &uerr) || errors.As(err, &herr) || errors.As(err, &ierr) {
		return KindCert
	}

	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return KindTimeout
	}

	var (
		aerr tls.AlertError
		rerr tls.RecordHeaderError
	)
	if errors.As(err, &aerr) || errors.As(err, &rerr) {
		return KindTLS
	}

	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		if op == OpTLS {
			return KindTLS
		}
		return KindReset
	}
	if op == OpTLS {
		return KindTLS
	}
	return KindOther
}
