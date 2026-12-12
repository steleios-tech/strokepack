package sfierr

import (
	"errors"
	"testing"
)

func TestErrorMessages(t *testing.T) {
	tests := []struct {
		name string
		err  error
		kind error
		msg  string
	}{
		{"header with detail", New(ErrHeader, "wrong magic"), ErrHeader, "not a sealed index: wrong magic"},
		{"damaged hides detail", New(ErrDamaged, "tag mismatch"), ErrDamaged, "wrong key or damaged index file"},
		{"damaged from stream error", Damaged(New(ErrStream, "repeated word")), ErrDamaged, "wrong key or damaged index file"},
		{"damaged from plain error", Damaged(errors.New("x")), ErrDamaged, "wrong key or damaged index file"},
		{"no detail", New(ErrQuery, ""), ErrQuery, "query must be 1-24 letters, marks or digits"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if !errors.Is(tc.err, tc.kind) {
				t.Fatalf("errors.Is failed for %v", tc.err)
			}
			if tc.err.Error() != tc.msg {
				t.Fatalf("message %q", tc.err.Error())
			}
		})
	}
	var e *Error
	if !errors.As(Damaged(New(ErrStream, "repeated word")), &e) || e.Detail != "repeated word" {
		t.Fatal("detail lost")
	}
}
