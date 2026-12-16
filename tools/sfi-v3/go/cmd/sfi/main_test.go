package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommandLine(t *testing.T) {
	data, err := os.ReadFile("../../../../../tests/search-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Key, Hex string }
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	raw, err := hex.DecodeString(v.Hex)
	if err != nil {
		t.Fatal(err)
	}
	file := write("a.sfi", string(raw))
	key := write("a.key", v.Key)
	short := write("short.key", v.Key[1:])
	big := write("big.key", strings.Repeat("0", 129))

	for _, c := range []struct {
		args []string
		key  string
		code int
		want string // in stdout for code 0, otherwise in stderr
	}{
		{[]string{"search", file, "和", "en", "1"}, key, 0, "1.0000\t和\ten\n"},
		{[]string{"search", file, "chat"}, key, 0, "1.0000\tchat\ten\n"},
		{[]string{"info", file}, "", 0, `"suite":"aes-256-ctr-sha384"`},
		{[]string{"search", file, "a"}, "", 1, "INDEX_KEY_FILE"},
		{[]string{"search", file, "a"}, short, 1, "64 hex"},
		{[]string{"search", file, "a"}, big, 1, "too large"},
		{[]string{"search", file, "a"}, filepath.Join(dir, "none"), 1, "error:"},
		{[]string{"search", file, "a", "en", "x"}, key, 1, "whole number"},
		{[]string{"search", file, "a", "en", "0"}, key, 1, "limit must be"},
		{[]string{"search", file, "a b"}, key, 1, "unsupported character"},
		{[]string{"search", key, "a"}, key, 1, "not a sealed index"},
		{[]string{"info", key}, "", 1, "not a sealed index"},
		{nil, key, 2, "usage"},
		{[]string{"build", file}, key, 2, "usage"},
		{[]string{"build", file, "--sha512"}, key, 2, "usage"},
		{[]string{"info"}, key, 2, "usage"},
		{[]string{"search", file, "a", "en", "1", "more"}, key, 2, "usage"},
		{[]string{"typed", file, "chat"}, key, 0, "0\tchat\ten\n"},
		{[]string{"typed", file, "a"}, "", 1, "INDEX_KEY_FILE"},
		{[]string{"typed", file, "a", "en", "0"}, key, 1, "limit must be"},
		{[]string{"typed", file, "a b"}, key, 1, "unsupported character"},
		{[]string{"typed", file}, key, 2, "usage"},
		{[]string{"typed", file, "a", "en", "1", "more"}, key, 2, "usage"},
	} {
		var stdout, stderr strings.Builder
		code := run(c.args, c.key, &stdout, &stderr)
		got := stdout.String()
		if code != 0 {
			got = stderr.String()
		}
		if code != c.code || !strings.Contains(got, c.want) {
			t.Errorf("%q: exit %d, %q; want exit %d, %q", c.args, code, got, c.code, c.want)
		}
		if strings.Contains(stderr.String(), v.Key[1:]) {
			t.Errorf("%q printed the key", c.args)
		}
	}
}

func TestBuild(t *testing.T) {
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	write := func(name, content string) string {
		if err := os.WriteFile(at(name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return at(name)
	}
	secret := strings.Repeat("ab", 32)
	key := write("key", secret+"\n")
	words := write("words.txt", "chat\tfr\nchat\r\nchar\n\nशांति\n🚀\n")
	do := func(args ...string) (int, string, string) {
		var stdout, stderr strings.Builder
		code := run(args, key, &stdout, &stderr)
		if strings.Contains(stdout.String()+stderr.String(), secret) {
			t.Errorf("%q printed the key", args)
		}
		return code, stdout.String(), stderr.String()
	}

	file := at("a.sfi")
	for _, c := range []struct {
		args  []string
		suite string
	}{{nil, "aes-256-ctr-sha384"}, {[]string{"--sha512"}, "aes-256-ctr-sha512"}} {
		code, out, stderr := do(append([]string{"build", file, words}, c.args...)...)
		if code != 0 || stderr != "" || !strings.Contains(out, c.suite) || !strings.Contains(out, `"words":5`) {
			t.Errorf("build %q: exit %d, %q, %q", c.args, code, out, stderr)
		}
		_, found, _ := do("search", file, "chat", "fr", "3")
		if want := "1.0000\tchat\tfr\n1.0000\tchat\ten\n0.9808\tchar\ten\n"; found != want {
			t.Errorf("found %q", found)
		}
		_, found, _ = do("typed", file, "chta", "fr", "3")
		if want := "1\tchat\tfr\n1\tchat\ten\n2\tchar\ten\n"; found != want {
			t.Errorf("typed found %q", found)
		}
	}

	long := write("long.txt", strings.Repeat("a", 24)+"\n"+strings.Repeat("a", 25)+"\n")
	code, out, stderr := do("build", at("long.sfi"), long)
	if code != 0 || !strings.Contains(out, `"words":1`) || !strings.Contains(stderr, "left out 1 words") {
		t.Errorf("long: exit %d, %q, %q", code, out, stderr)
	}

	// A failed build keeps the old file and leaves nothing behind.
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	// The rename onto a folder that is not empty is the last step that can fail.
	if err := os.MkdirAll(at("folder.sfi/inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ out, list, want string }{
		{file, write("bad.txt", "fine\n\nnot fine\n"), "word list line 3: "},
		{file, write("empty.txt", "\n"), "at least one word"},
		{file, write("latin1.txt", "caf\xe9"), "UTF-8"},
		{file, at("none.txt"), "error: "},
		{words, words, "end in .sfi"},
		{at("folder.sfi"), words, "error: "},
	} {
		if code, _, stderr := do("build", c.out, c.list); code != 1 || !strings.Contains(stderr, c.want) {
			t.Errorf("%s: exit %d, %q", c.list, code, stderr)
		}
	}
	if code, _, stderr := do("build", file, words, "xx"); code != 1 || !strings.Contains(stderr, "unknown language") {
		t.Errorf("exit %d, %q", code, stderr)
	}
	if after, err := os.ReadFile(file); err != nil || string(after) != string(before) {
		t.Error("a failed build changed the old file")
	}
	if left, err := filepath.Glob(at("*.tmp-*")); err != nil || len(left) > 0 {
		t.Errorf("left behind: %q", left)
	}
}
