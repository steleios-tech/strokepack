package surface

import (
	"encoding/hex"
	"errors"
	"testing"

	"lang/sfi/internal/vectors"
	"lang/sfi/sfierr"
)

func TestSuitesMatchVectors(t *testing.T) {
	v := vectors.Load(t)
	if len(v.Suites) != len(Suites()) {
		t.Fatalf("vectors list %d suites, reader %d", len(v.Suites), len(Suites()))
	}
	for _, s := range v.Suites {
		got, ok := SuiteByID(s.ID)
		if !ok || got.Name != s.Name || got.TagBytes != s.TagBytes || got.Hash.Size() != s.TagBytes {
			t.Errorf("suite %d: got %+v", s.ID, got)
		}
		if want := map[string]string{"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}[s.Hash]; got.Hash.String() != want {
			t.Errorf("suite %d: hash %v, vectors %q", s.ID, got.Hash, s.Hash)
		}
	}
	if v.KDFLabel != KDFLabel {
		t.Errorf("kdf label %q", v.KDFLabel)
	}
}

func TestSubKeys(t *testing.T) {
	v := vectors.Load(t)
	key := vectors.Hex(t, v.Key)
	for _, s := range v.Suites {
		t.Run(s.Name, func(t *testing.T) {
			c, err := NewByName(key, s.Name)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(c.EncKey()); got != s.EncKey {
				t.Errorf("encKey = %s", got)
			}
			if got := hex.EncodeToString(c.MacKey()); got != s.MacKey {
				t.Errorf("macKey = %s", got)
			}
			if len(c.MacKey()) != s.TagBytes {
				t.Errorf("macKey is %d bytes", len(c.MacKey()))
			}
		})
	}
}

func TestRawKeystreamBytes(t *testing.T) {
	v := vectors.Load(t)
	nonce := vectors.Hex(t, v.Nonce)
	for _, s := range v.Suites {
		t.Run(s.Name, func(t *testing.T) {
			suite, _ := SuiteByID(s.ID)
			got, err := RawKeystream(suite, vectors.Hex(t, s.EncKey), nonce, 32)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(got) != s.KeystreamBytes {
				t.Errorf("keystream bytes = %x", got)
			}
		})
	}
}

func TestKeystreamTrits(t *testing.T) {
	v := vectors.Load(t)
	key, nonce := vectors.Hex(t, v.Key), vectors.Hex(t, v.Nonce)
	for _, s := range v.Suites {
		t.Run(s.Name, func(t *testing.T) {
			c, err := NewByName(key, s.Name)
			if err != nil {
				t.Fatal(err)
			}
			ks, err := c.Keystream(nonce, 40)
			if err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(ks))
			for i, x := range ks {
				got[i] = '0' + x
			}
			if string(got) != s.Keystream {
				t.Errorf("keystream = %s", got)
			}
			// Longer streams cross chunk boundaries and must keep the prefix.
			long, err := c.Keystream(nonce, 50_000)
			if err != nil {
				t.Fatal(err)
			}
			for i := range ks {
				if long[i] != ks[i] {
					t.Fatalf("prefix differs at %d", i)
				}
			}
		})
	}
}

func TestBadArguments(t *testing.T) {
	key := make([]byte, 32)
	tests := []struct {
		name string
		run  func() error
	}{
		{"short key", func() error { _, err := NewByName(key[:31], "chacha20"); return err }},
		{"long key", func() error { _, err := NewByName(append(key, 0), "chacha20"); return err }},
		{"unknown suite name", func() error { _, err := NewByName(key, "rc4"); return err }},
		{"unknown suite id", func() error { _, err := New(key, Suite{ID: 5, Name: "x"}); return err }},
		{"suite with the wrong hash", func() error {
			s, _ := SuiteByID(3)
			s.Hash = 0
			_, err := New(key, s)
			return err
		}},
		{"mislabelled suite", func() error { _, err := New(key, Suite{ID: 1, Name: "chacha20"}); return err }},
		{"short nonce", func() error {
			c, _ := NewByName(key, "chacha20")
			_, err := c.Keystream(make([]byte, 11), 5)
			return err
		}},
		{"negative count", func() error {
			c, _ := NewByName(key, "aes-256-ctr")
			_, err := c.Keystream(make([]byte, 12), -1)
			return err
		}},
		{"non-trit ciphertext", func() error {
			c, _ := NewByName(key, "aes-256-ctr")
			return c.DecryptInPlace([]uint8{3}, make([]byte, 12))
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(); !errors.Is(err, sfierr.ErrArgument) {
				t.Fatalf("want ErrArgument, got %v", err)
			}
		})
	}
	for _, id := range []uint8{0, 5, 255} {
		if _, ok := SuiteByID(id); ok {
			t.Errorf("suite id %d accepted", id)
		}
	}
}

func TestVerifyAndDecryptRoundTrip(t *testing.T) {
	c, err := NewByName(make([]byte, 32), "chacha20")
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("header and body")
	tag := c.Tag(data)
	if !c.Verify(data, tag) {
		t.Fatal("good tag refused")
	}
	if c.Verify(data, tag[:31]) {
		t.Fatal("short tag accepted")
	}
	tag[0] ^= 1
	if c.Verify(data, tag) {
		t.Fatal("bad tag accepted")
	}
	nonce := make([]byte, 12)
	plain := []uint8{0, 1, 2, 2, 1, 0, 1}
	k, _ := c.Keystream(nonce, len(plain))
	ct := make([]uint8, len(plain))
	for i := range plain {
		ct[i] = (plain[i] + k[i]) % 3
	}
	if err := c.DecryptInPlace(ct, nonce); err != nil {
		t.Fatal(err)
	}
	for i := range plain {
		if ct[i] != plain[i] {
			t.Fatalf("round trip differs at %d", i)
		}
	}
}
