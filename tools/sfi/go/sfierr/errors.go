// Package sfierr holds the typed errors shared by every SFI package.
//
// Callers test the class of a failure with errors.Is against one of the
// sentinel values; *Error carries the detail.
package sfierr

import "errors"

// Error classes. Compare with errors.Is.
var (
	// ErrKeyFile: the key file is not 64 hex characters (+ optional line ending).
	ErrKeyFile = errors.New("key file must hold 64 hex characters")
	// ErrArgument: a caller passed an invalid value (key size, suite, nonce, limit).
	ErrArgument = errors.New("invalid argument")
	// ErrHeader: the visible header is malformed or unsupported.
	ErrHeader = errors.New("not a sealed index")
	// ErrDamaged: any failure after the header (tag, packing, decrypted stream).
	ErrDamaged = errors.New("wrong key or damaged index file")
	// ErrQuery: a search query is not 1-24 letters, marks or digits.
	ErrQuery = errors.New("query must be 1-24 letters, marks or digits")
	// ErrStream: a decoded stroke stream or word list breaks the format rules.
	ErrStream = errors.New("invalid stroke stream")
)

// Error is a classified failure with an optional detail.
//
// For ErrDamaged the detail is never part of Error(): every failure after
// the header reads the same to the outside (no oracle, spec §5). The detail
// stays in the Detail field for local diagnosis and tests.
type Error struct {
	Kind   error
	Detail string
}

func (e *Error) Error() string {
	if e.Kind == ErrDamaged || e.Detail == "" {
		return e.Kind.Error()
	}
	return e.Kind.Error() + ": " + e.Detail
}

func (e *Error) Unwrap() error { return e.Kind }

// New returns a classified error.
func New(kind error, detail string) *Error { return &Error{Kind: kind, Detail: detail} }

// Damaged turns any error into ErrDamaged, keeping its text as the detail.
func Damaged(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		if e.Kind == ErrDamaged {
			return e
		}
		return &Error{Kind: ErrDamaged, Detail: e.Detail}
	}
	return &Error{Kind: ErrDamaged, Detail: err.Error()}
}
