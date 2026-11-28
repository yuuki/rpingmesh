package registry

import (
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/yuuki/rpingmesh/internal/config"
)

// FuzzRedactDatabaseURI checks config.RedactDatabaseURI against the parsers
// that read a database_uri: whatever password pgx finds in the string, as a
// URI or as a keyword/value connection string, and whatever password net/url
// finds in it (rqlite's client reads URIs with net/url), must not survive the
// redaction that the controller's startup log and errors apply.
func FuzzRedactDatabaseURI(f *testing.F) {
	// The password must come from the URI alone. Setenv restores the
	// environment for the package's other tests.
	for _, env := range []string{"PGPASSWORD", "PGSERVICE", "PGSERVICEFILE"} {
		f.Setenv(env, "")
	}
	f.Setenv("PGPASSFILE", os.DevNull)
	for _, seed := range []string{
		"postgres://rpm:s3cret@db.example/rpingmesh",
		"postgres://rpm:2024#Spring@db.example/rpingmesh",
		"postgres://rpm:?s3cret@db.example/rpingmesh",
		"postgres://rpm:42?s3cret@db.example/rpingmesh",
		"postgres://rpm:s3%23cret@db.example/rpingmesh",
		"postgresql://db.example/rpingmesh?user=rpm&password=s3;cret",
		"postgres://db.example/rpingmesh?pass%77ord=s3cret&sslmode=disable",
		"postgres://rpm:s3cret@[2001:db8::1]:5432,[2001:db8::2]:5432/rpingmesh",
		"postgres://rpm:s3/cret@db.example/rpingmesh",
		"postgres://db.example/rpingmesh?sslpassword=s3key&password=s3cret",
		"http://rq:s3cret@rqlite.example:4001",
		"https://rq:s3%63ret@rqlite.example:4001/?level=strong",
		"host=db.example password=s3cret dbname=rpingmesh",
		"host=db.example options=-cx://y password=s3cret",
		`password='a b\'s3cret' host=db.example`,
		"x://y='z'password=s3cret",
		"POSTGRES://db.example password=s3cret",
		"postgres://rpm:s3cret/rpingmesh",
		"postgres://db1.example:5432,db2.example:5433/rpingmesh",
		"postgres://[2001:db8::1]:5432/rpingmesh",
		"postgres://rpm:s3cret@db.example/rp;password=s3cret",
		"postgres://db.example/\xdarp?password=s3cret",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, uri string) {
		redacted := config.RedactDatabaseURI(uri)
		if cfg, err := pgconn.ParseConfig(uri); err == nil {
			checkNotLeaked(t, "pgx", uri, redacted, cfg.Password)
		}
		if u, err := url.Parse(uri); err == nil {
			if pw, ok := u.User.Password(); ok {
				checkNotLeaked(t, "net/url", uri, redacted, pw)
			}
			for key, values := range u.Query() {
				if strings.EqualFold(key, "password") || strings.EqualFold(key, "sslpassword") {
					for _, v := range values {
						checkNotLeaked(t, "net/url query "+key, uri, redacted, v)
					}
				}
			}
		}
		checkWrittenSecrets(t, uri, redacted)
	})
}

// checkWrittenSecrets fails t when redacted shows text that a person wrote
// as a secret, whether or not a parser reads it as a password: the value of
// any password= or sslpassword= (key of any case, value up to the next '&',
// ';', '#', whitespace or the end), and the port of scheme://host:port[/...]
// without an '@' when that port is not decimal digits (a password whose
// "user:" and '@' were forgotten).
func checkWrittenSecrets(t *testing.T, uri, redacted string) {
	t.Helper()
	var written []string
	// Only ASCII letters are lowered, so that an index into lower is an
	// index into uri (strings.ToLower changes the length of invalid UTF-8).
	lowerBytes := []byte(uri)
	for i, c := range lowerBytes {
		if 'A' <= c && c <= 'Z' {
			lowerBytes[i] = c + 'a' - 'A'
		}
	}
	lower := string(lowerBytes)
	for i := strings.Index(lower, "password="); i >= 0; {
		v := uri[i+len("password="):]
		if end := strings.IndexAny(v, "&;# \t\n\v\f\r"); end >= 0 {
			v = v[:end]
		}
		written = append(written, v)
		next := strings.Index(lower[i+1:], "password=")
		if next < 0 {
			break
		}
		i += 1 + next
	}
	if _, rest, ok := strings.Cut(uri, "://"); ok && !strings.Contains(uri, "@") {
		authority := rest
		if end := strings.IndexAny(authority, "/?#"); end >= 0 {
			authority = authority[:end]
		}
		// A host list (host1:5432,host2:5432) has a port per host.
		for _, host := range strings.Split(authority, ",") {
			if i := strings.LastIndexByte(host, ':'); i >= 0 {
				if port := host[i+1:]; strings.Trim(port, "0123456789") != "" && !strings.Contains(port, "]") {
					written = append(written, port)
				}
			}
		}
	}
	shown := strings.NewReplacer("(not shown)", "\x00", "xxxxx", "\x00").Replace(redacted)
	for _, v := range written {
		// A short value, or one that also spells other parts of the URI,
		// would match the redacted text by coincidence.
		if len(v) < 3 || strings.Count(uri, v) != 1 || strings.Contains("xxxxx(not shown)", v) {
			continue
		}
		if strings.Contains(shown, v) {
			t.Fatalf("RedactDatabaseURI(%q) = %q keeps %q, which is written as a secret", uri, redacted, v)
		}
	}
}

// checkNotLeaked fails t when redacted shows the password pw that the parser
// named by reader found in uri, as written or in a spelling that decodes to
// it, or shows one half of a long password.
func checkNotLeaked(t *testing.T, reader, uri, redacted, pw string) {
	t.Helper()
	// The texts RedactDatabaseURI writes in place of a secret must not match
	// a password by coincidence: replace them with a NUL, which neither pgx
	// nor a password holds.
	shown := strings.NewReplacer("(not shown)", "\x00", "xxxxx", "\x00").Replace(redacted)
	uriReadings := spellings(uri)
	shownReadings := spellings(shown)
	for _, part := range secretParts(pw) {
		// A short part, or one that also spells other parts of the URI (a
		// host, a user), would match the redacted text by coincidence.
		if len(part) < 4 || strings.ContainsRune(part, 0) {
			continue
		}
		unique := true
		for _, r := range uriReadings {
			if strings.Count(r, part) > 1 {
				unique = false
			}
		}
		if !unique {
			continue
		}
		for _, r := range shownReadings {
			if strings.Contains(r, part) {
				t.Fatalf("RedactDatabaseURI(%q) = %q keeps %q of the password %q that %s reads", uri, redacted, part, pw, reader)
			}
		}
	}
}

// secretParts returns the password and, for a password of 8 bytes or more,
// its two halves, so that a redaction that cuts a password in two is found.
func secretParts(pw string) []string {
	parts := []string{pw}
	if len(pw) >= 8 {
		parts = append(parts, pw[:len(pw)/2], pw[len(pw)/2:])
	}
	return parts
}

// spellings returns s as written, with its valid percent escapes decoded
// (the URI forms), and with its backslash escapes removed (the keyword/value
// form), so that a password is found in whichever form the text holds it.
func spellings(s string) []string {
	return []string{s, percentDecode(s), backslashUnescape(s)}
}

// percentDecode decodes every %XX escape with two hex digits in s and keeps
// every other byte, as the parsers do for a well-formed component.
func percentDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// backslashUnescape removes the backslash before each escaped byte of s, as
// libpq and pgx do in a keyword/value string.
func backslashUnescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}
