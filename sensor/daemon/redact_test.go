// redact_test.go: what the redaction of command lines (redact.go) replaces and what it leaves
// alone, how long it takes at worst, and whether the DCR transform, the second line, agrees
// with it.

package main

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// area is the argument area of a process as the kernel programs capture it: a zero byte behind
// every argument.
func area(args ...string) []byte { return []byte(strings.Join(args, "\x00") + "\x00") }

// redactArgs runs the redaction on arguments. exe is the name of the file that runs.
func redactArgs(r *redactor, exe string, args ...string) string {
	b := area(args...)
	line, _, _ := joinArgv(b, true, false)
	return r.command(line, b, exe, false)
}

// newTestRedactor is newRedactor for a test that needs one that works.
func newTestRedactor(tb testing.TB) *redactor {
	tb.Helper()
	r, err := newRedactor(true)
	if err != nil {
		tb.Fatal(err)
	}
	return r
}

// a makes a list of arguments. In the table below the arguments are written one by one, because
// where one ends is what matters.
func a(args ...string) []string { return args }

// TestRedactArgs: the command line of a process, with its arguments known. An empty want means
// that the line must come back as it is.
func TestRedactArgs(t *testing.T) {
	r := newTestRedactor(t)
	for _, c := range []struct {
		args []string
		want string
	}{
		// A flag and its value in the next argument: all of it goes, whatever is in it.
		{a("app", "--password", "hunter2", "run"), "app --password [REDACTED] run"},
		{a("app", "--password", "correct horse battery", "run"), "app --password [REDACTED] run"},
		{a("app", "--password", `it's "quoted"`, "run"), "app --password [REDACTED] run"},
		{a("app", "--password", "pässwörd ü", "run"), "app --password [REDACTED] run"},
		{a("app", "--password", "\xff\xfe", "run"), "app --password [REDACTED] run"},
		{a("app", "--password", "-hunter2"), "app --password [REDACTED]"},
		{a("app", "--password", "--S3cret"), "app --password [REDACTED]"},
		{a("app", "--Password", "x"), "app --Password [REDACTED]"},
		{a("app", "--db-password", "hunter2"), "app --db-password [REDACTED]"},
		{a("app", "--db_password", "hunter2"), "app --db_password [REDACTED]"},
		{a("app", "--dbpassword", "hunter2"), "app --dbpassword [REDACTED]"},
		{a("app", "-password", "x"), "app -password [REDACTED]"},
		{a("app", "--passphrase", "x"), "app --passphrase [REDACTED]"},
		{a("app", "--access-key", "x", "--secret-key", "y"), "app --access-key [REDACTED] --secret-key [REDACTED]"},
		{a("app", "--password", "--token", "x"), "app --password --token [REDACTED]"}, // a value left out: the next flag still counts
		{a("app", "--password", "-token", "x"), "app --password -token [REDACTED]"},
		{a("keytool", "-storepass", "x", "-keypass", "y"), "keytool -storepass [REDACTED] -keypass [REDACTED]"},
		// A flag that has no value, or none that is secret.
		{a("app", "--password", "", "run"), ""},
		{a("app", "--password"), ""},
		{a("app", "--password", "-"), ""},
		{a("app", "--password", "--", "x"), ""},
		{a("psql", "--password", "-h", "db"), ""},
		{a("app", "--password", "--verbose", "run"), ""},
		{a("app", "--token", "--log-level=3", "run"), ""},
		{a("gh", "auth", "login", "--with-token", "x"), ""},
		{a("ansible-playbook", "--ask-become-pass", "site.yml"), ""},
		{a("app", "--bypass", "x", "--password-file", "/x", "--token-ttl", "300", "--pass-through", "x"), ""},
		{a("app", "-xpassword", "y"), ""},
		// A flag or a name and its value in one argument.
		{a("app", "--password=hunter2", "run"), "app --password=[REDACTED] run"},
		{a("app", `--password=ab"cd'ef`, "run"), "app --password=[REDACTED] run"},
		{a("app", "--password=a b c", "run"), "app --password=[REDACTED] run"},
		{a("app", "--password==x", "run"), "app --password=[REDACTED] run"},
		{a("app", "--password=", "run"), ""},
		{a("app", "--password=--verbose"), "app --password=[REDACTED]"},
		{a("app", "--ask-pass=x"), "app --ask-pass=[REDACTED]"},
		{a("env", "DB_PASSWORD=a b", "run"), "env DB_PASSWORD=[REDACTED] run"},
		{a("env", "db_password=x", "run"), "env db_password=[REDACTED] run"},
		{a("env", "DB_PASSWORD= a", "run"), "env DB_PASSWORD=[REDACTED] run"},
		{a("env", "DB_PASSWORD='", "run"), "env DB_PASSWORD=[REDACTED] run"},
		{a("env", "MYSQL_PWD=x", "DB_PASS=y", "PASS=z", "run"), "env MYSQL_PWD=[REDACTED] DB_PASS=[REDACTED] PASS=[REDACTED] run"},
		{a("env", "AWS_SECRET_ACCESS_KEY=a/b+c=", "run"), "env AWS_SECRET_ACCESS_KEY=[REDACTED] run"},
		{a("env", "PWD=/srv/app", "OLDPWD=/", "COMPASS=1", "BYPASS=1", "run"), ""},
		{a("docker", "run", "-e", "DB_PASSWORD=a b", "img"), "docker run -e DB_PASSWORD=[REDACTED] img"},
		{a("docker", "run", "-eDB_PASSWORD=a b", "img"), "docker run -eDB_PASSWORD=[REDACTED] img"},
		{a("java", "-Ddb.password=a b", "-jar", "x"), "java -Ddb.password=[REDACTED] -jar x"},
		{a("mount", "-o", "username=u,password=a b", "//h/s"), "mount -o username=u,password=[REDACTED] //h/s"},
		{a("psql", "host=db password=x dbname=y"), "psql host=db password=[REDACTED] dbname=y"},
		{a("psql", "host=db password='a b' dbname=y"), "psql host=db password=[REDACTED] dbname=y"},
		{a("curl", "https://h/?x-api-key=k"), "curl https://h/?x-api-key=[REDACTED]"},
		{a("pip", "install", "tokenizers==0.15"), ""},
		// curl
		{a("curl", "-u", "admin:x"), "curl -u admin:[REDACTED]"},
		{a("curl", "-u", "admin:a b:c'd"), "curl -u admin:[REDACTED]"},
		{a("curl", "-u", ":x"), "curl -u :[REDACTED]"},
		{a("curl", "-u", "admin"), ""},
		{a("curl", "-u", "admin:"), ""},
		{a("curl", "-u", "sk_live_4fakeKEY:"), "curl -u [REDACTED]:"},
		{a("curl", "-uadmin:x"), "curl -uadmin:[REDACTED]"},
		{a("curl", "-su", "admin:x"), "curl -su admin:[REDACTED]"},
		{a("curl", "-sSLuadmin:x"), "curl -sSLuadmin:[REDACTED]"},
		{a("curl", "-Uadmin:x"), "curl -Uadmin:[REDACTED]"},
		{a("curl", "-U", "u:x", "-u", "v:y"), "curl -U u:[REDACTED] -u v:[REDACTED]"},
		{a("curl", "--user", "admin:x"), "curl --user admin:[REDACTED]"},
		{a("curl", "--user=admin:x"), "curl --user=admin:[REDACTED]"},
		{a("curl", "--proxy-user", "u:x"), "curl --proxy-user u:[REDACTED]"},
		{a("curl", "--oauth2-bearer", "x"), "curl --oauth2-bearer [REDACTED]"},
		{a("curl", "-E", "c.pem:x"), "curl -E c.pem:[REDACTED]"},
		{a("curl", "-ou:x", "-d", "u:x", "--user-agent", "a:b"), ""}, // -o takes the rest of the argument
		{a("curl", "-o", "/tmp/mysql", "-u", "admin:x"), "curl -o /tmp/mysql -u admin:[REDACTED]"},
		{a("/opt/curl-8.5/bin/curl", "-u", "a:x"), "/opt/curl-8.5/bin/curl -u a:[REDACTED]"},
		{a("curl.real", "-u", "a:x"), "curl.real -u a:[REDACTED]"},
		{a("docker", "run", "-u", "1000:1000", "curlimages/curl", "-u", "a:x"), "docker run -u 1000:1000 curlimages/curl -u a:[REDACTED]"},
		{a("wget", "--user=a:b", "-U", "a:b"), ""},
		// mysql
		{a("mysql", "-uroot", "-px", "db"), "mysql -uroot -p[REDACTED] db"},
		{a("mysql", "-pa b", "db"), "mysql -p[REDACTED] db"},
		{a("mysql", "-p-x", "db"), "mysql -p[REDACTED] db"},
		{a("mysql", "-sNpx", "db"), "mysql -sNp[REDACTED] db"},
		{a("mysql", "-p123456"), "mysql -p[REDACTED]"},
		{a("mysql", "-psecret", "db"), "mysql -p[REDACTED] db"}, // and not a flag called psecret whose value is db
		{a("mariadb", "-px"), "mariadb -p[REDACTED]"},
		{a("mariadb-dump", "-px"), "mariadb-dump -p[REDACTED]"},
		{a("mysql80", "-px"), "mysql80 -p[REDACTED]"},
		{a("mysql", "-port", "3306"), "mysql -p[REDACTED] 3306"}, // what mysql makes of it too: the password "ort"
		{a("mysql", "-u", "root", "-p", "shop", "-P", "3306"), ""},
		{a("docker", "run", "--name", "mysql", "-p3306:3306", "-p127.0.0.1:3306:3306", "-p80:80/tcp", "img"), ""},
		{a("sudo", "-u", "mysql", "tar", "-pxf", "x.tar"), ""},
		{a("find", "/", "-name", "mysql", "-perm", "4000"), ""},
		{a("tar", "cf", "mysql.tar", "-pv", "/var/lib/mysql", "-pv"), ""},
		{a("curl", "https://x.example/mysql", "-pv"), ""},
		{a("mkdir", "-p", "dir"), ""},
		// sshpass: its own flags end where the command it runs begins
		{a("sshpass", "-p", "two words", "ssh", "-p", "22", "h"), "sshpass -p [REDACTED] ssh -p 22 h"},
		{a("sshpass", "-px", "ssh", "h"), "sshpass -p[REDACTED] ssh h"},
		{a("sshpass", "-v", "-p", "x", "ssh", "h"), "sshpass -v -p [REDACTED] ssh h"},
		{a("sshpass", "-vp", "x", "ssh", "h"), "sshpass -vp [REDACTED] ssh h"},
		{a("sshpass", "-P", "word", "-p", "-x", "ssh"), "sshpass -P word -p [REDACTED] ssh"},
		{a("sshpass", "-e", "ssh", "-p", "22", "h"), ""},
		// openssl, redis-cli, docker login
		{a("openssl", "enc", "-k", "a b", "-kfile", "f"), "openssl enc -k [REDACTED] -kfile f"},
		{a("openssl", "rsa", "-passin", "pass:a b", "-passout", "file:/x"), "openssl rsa -passin pass:[REDACTED] -passout file:/x"},
		{a("openssl", "rsa", "-passin", "stdin", "-passout", "env:PW", "-key", "f"), ""},
		{a("grep", "-k", "x", "-passin", "pass:x"), ""},
		{a("redis-cli", "-a", "x", "-p", "6379"), "redis-cli -a [REDACTED] -p 6379"},
		{a("docker", "login", "-u", "bot", "-p", "x", "r"), "docker login -u bot -p [REDACTED] r"},
		{a("docker", "run", "-p", "80:80", "login", "-u", "bot"), ""},
		// A program started by another one.
		{a("sudo", "-u", "x", "mysql", "-psecret"), "sudo -u x mysql -p[REDACTED]"},
		{a("sudo", "/usr/bin/mysql", "-psecret"), "sudo /usr/bin/mysql -p[REDACTED]"},
		{a("env", "A=b", "curl", "-u", "a:b"), "env A=b curl -u a:[REDACTED]"},
		{a("timeout", "5", "sshpass", "-p", "x", "ssh", "h"), "timeout 5 sshpass -p [REDACTED] ssh h"},
		{a("docker", "exec", "c", "mysql", "-psecret"), "docker exec c mysql -p[REDACTED]"},
		{a("find", ".", "-exec", "curl", "-u", "a:b", "{}", ";"), "find . -exec curl -u a:[REDACTED] {} ;"},
		{a("ssh", "h", "mysql", "-psecret"), "ssh h mysql -p[REDACTED]"},
		// Scripts.
		{a("sh", "-c", "mysql -psecret"), "sh -c mysql -p[REDACTED]"},
		{a("sh", "-c", "mysql -psecret;id"), "sh -c mysql -p[REDACTED];id"}, // the next command stays
		{a("sh", "-c", `mysql --password="a b" db|sort`), "sh -c mysql --password=[REDACTED] db|sort"},
		{a("sh", "-c", `mysql -p'a b' db`), "sh -c mysql -p'[REDACTED]' db"},
		{a("sh", "-c", `mysql -pa\ b db`), "sh -c mysql -p[REDACTED] db"},
		{a("sh", "-c", `curl -u "admin:a b" x`), `sh -c curl -u "admin:[REDACTED]" x`},
		{a("sh", "-c", `curl -u"admin:a b" x`), `sh -c curl -u"admin:[REDACTED]" x`},
		{a("sh", "-c", `curl -H "Authorization: Bearer x" h`), `sh -c curl -H "Authorization: Bearer [REDACTED]" h`},
		{a("sh", "-c", "DB_PASSWORD=x ./run --fast"), "sh -c DB_PASSWORD=[REDACTED] ./run --fast"},
		{a("sh", "-c", "mysql -h db; tar -pxf x"), ""},
		{a("sh", "-c", `\mysql -psecret`), `sh -c \mysql -p[REDACTED]`},
		{a("sh", "-c", `$MYSQL -psecret; ${MYSQL} -psecret`), `sh -c $MYSQL -p[REDACTED]; ${MYSQL} -p[REDACTED]`},
		{a("sh", "-c", `$TAR -pxf x; $ -pxf x; ${} -pxf x`), ""},
		{a("mysql: -psecret x"), "mysql: -p[REDACTED] x"},
		{a("x", "--password", "--hunter2xq9", "--fast"), "x --password [REDACTED] --fast"},
		{a("x", "--password", "--no-prompt", "--fast"), ""},
		{a("x", "x-api-key:[REDACTEDx-api-key:[REDACTED"), "x x-api-key:[REDACTED]"},
		{a("sh", "-c", "x=$(mysql -psecret)"), "sh -c x=$(mysql -p[REDACTED])"},
		{a("sh", "-c", `echo "it's"; mysql -psecret; echo "it's"`), `sh -c echo "it's"; mysql -p[REDACTED]; echo "it's"`},
		{a("sh", "-c", "PASSWORD="), ""},
		{a("sh", "-c", `PASSWORD="" ./run`), ""},
		{a("bash", "-lc", "TOKEN=x ./run"), "bash -lc TOKEN=[REDACTED] ./run"},
		{a("su", "-", "bob", "-c", "TOKEN=x ./run"), "su - bob -c TOKEN=[REDACTED] ./run"},
		{a("ssh", "h", "TOKEN=x ./run"), "ssh h TOKEN=[REDACTED] ./run"},
		{a("ssh", "h", `sh -c 'mysql -p"a b"' && id`), `ssh h sh -c 'mysql -p"[REDACTED]"' && id`},
		{a("ssh", "-o", "ProxyCommand=sshpass -p x ssh -W %h:%p b", "h"), "ssh -o ProxyCommand=sshpass -p [REDACTED] ssh -W %h:%p b h"},
		{a("python3.11", "-c", "token='a b'; run(token)"), "python3.11 -c token=[REDACTED]; run(token)"},
		{a("awk", "/token=/ {print $2}", "f"), "awk /token=[REDACTED] {print $2} f"},
		{a("watch", "mysql -psecret -e x"), "watch mysql -p[REDACTED] -e x"},
		{a("git", "commit", "-m", "don't use --password hunter2, isn't safe"), "git commit -m don't use --password [REDACTED] isn't safe"},
		// Headers and JSON.
		{a("curl", "-H", "Authorization: Bearer x"), "curl -H Authorization: Bearer [REDACTED]"},
		{a("curl", "-H", "AUTHORIZATION:   basic   x y"), "curl -H AUTHORIZATION:   basic   [REDACTED]"},
		{a("curl", "-H", "Authorization: ApiKey x"), "curl -H Authorization: ApiKey [REDACTED]"},
		{a("curl", "-H", "Authorization: Mine x"), "curl -H Authorization: [REDACTED]"}, // a scheme nobody listed
		{a("curl", "-H", "Authorization:x"), "curl -H Authorization:[REDACTED]"},
		{a("curl", "-HAuthorization: Bearer x", "h"), "curl -HAuthorization: Bearer [REDACTED] h"},
		{a("curl", "-H", "Proxy-Authorization: Basic x"), "curl -H Proxy-Authorization: Basic [REDACTED]"},
		{a("curl", "-H", "Authorization:", "Bearer", "x", "h"), "curl -H Authorization: Bearer [REDACTED] h"}, // quotes forgotten
		{a("curl", "-H", "Authorization:"), ""},
		{a("git", "-c", "http.extraheader=AUTHORIZATION: basic x", "fetch"), "git -c http.extraheader=AUTHORIZATION: basic [REDACTED] fetch"},
		{a("curl", "-H", "X-Api-Key: x"), "curl -H X-Api-Key: [REDACTED]"},
		{a("curl", "-H", "x-vault-token:x"), "curl -H x-vault-token:[REDACTED]"},
		{a("curl", "-H", "PRIVATE-TOKEN: x y", "-H", "DD-API-KEY: x"), "curl -H PRIVATE-TOKEN: [REDACTED] -H DD-API-KEY: [REDACTED]"},
		{a("docker", "pull", "acme/my-token:1.2", "acme/x-token-service:1"), ""},
		{a("curl", "-d", `{"password" : "a b" , "pass":"x"}`), `curl -d {"password" : "[REDACTED]" , "pass":"[REDACTED]"}`},
		{a("x", "-c", `get(u, headers={'Authorization': 'Bearer x'}, n=1)`), `x -c get(u, headers={'Authorization': '[REDACTED]'}, n=1)`},
		{a("curl", "-H", "X-Request-Id: x", "-H", "Accept: */*"), ""},
		{a("curl", "-d", `{"user":"u","password":"a b","n":1}`), `curl -d {"user":"u","password":"[REDACTED]","n":1}`},
		{a("curl", "-d", `{"user": "u", "password": "a \"b", "n": 1}`), `curl -d {"user": "u", "password": "[REDACTED]", "n": 1}`},
		{a("curl", "-d", `{"password": null, "token": "", "n": "x"}`), ""},
		{a("sh", "-c", `curl -d "{\"token\":\"x y\"}" h`), `sh -c curl -d "{\"token\":\"[REDACTED]\"}" h`},
		// Addresses.
		{a("x", "postgres://app:x@h/db"), "x postgres://app:[REDACTED]@h/db"},
		{a("x", "redis://:x@h"), "x redis://:[REDACTED]@h"},
		{a("x", "https://u:a@b@h/p@q"), "x https://u:[REDACTED]@h/p@q"},
		{a("x", "https://u:a/b@h/p@q"), "x https://u:[REDACTED]@h/p@q"},
		{a("x", "https://u:12a/b@h"), "x https://u:[REDACTED]@h"},
		{a("x", `https://u:a'b"c@h`), "x https://u:[REDACTED]@h"},
		{a("x", "https://u:pä@h"), "x https://u:[REDACTED]@h"},
		{a("x", "https://TOKEN@h/p"), "x https://[REDACTED]@h/p"},
		{a("x", "git+https://0123456789abcdef01234567@h/p@v1"), "x git+https://[REDACTED]@h/p@v1"},
		{a("x", "https://ghp_1a2b:x-oauth-basic@h/p"), "x https://[REDACTED]@h/p"},
		{a("x", "https://oauth2:tok@h/p"), "x https://oauth2:[REDACTED]@h/p"},
		{a("x", "amqp://u:a@h1,amqp://u:b@h2"), "x amqp://u:[REDACTED]@h1,amqp://u:[REDACTED]@h2"},
		{a("x", "--url=https://u:a@h"), "x --url=https://u:[REDACTED]@h"},
		{a("x", `{"url":"https://h:8080","mail":"a@b"}`), ""},
		{a("x", "https://u@h", "https://bob.smith@h", "ssh://git@h:22/x", "sftp://User1x@h"), ""},
		{a("x", "http://h:8080/a@b", "http://[::1]:80/a@b", "h:22", "a@b:c", "file:///a:b@c", "docker://r:5000/a@sha256:0"), ""},
		{a("x", "sqlserver://h:1433;user=a@b;database=c"), ""},
		{a("x", "https://h:80", "https://", "://", "https://u:@h", "https://h:port/x"), ""},
		{a("sh", "-c", "curl http://h:$PORT/a@b http://${H}:${P}/a@b"), ""},
		// By shape alone.
		{a("x", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.c2lnbmF0dXJl"), "x [REDACTED-JWT]"},
		{a("x", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIi", "xeyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.c2lnbmF0dXJl"), ""},
		{a("x", "AKIAABCDEFGHIJKLMNOP", "ASIAABCDEFGHIJKLMNO2"), "x [REDACTED-AWS-KEY-ID] [REDACTED-AWS-KEY-ID]"},
		{a("x", "AKIAABCDEFGHIJKLMNOPQ", "AKIAabcdefghijklmnop", "XAKIAABCDEFGHIJKLMNOP"), ""},
	} {
		want := c.want
		if want == "" {
			want = strings.Join(c.args, " ")
		}
		got := redactArgs(r, "", c.args...)
		if got != want {
			t.Errorf("%q\n got %q\nwant %q", c.args, got, want)
		}
		// Off means off, and what has been replaced once stays as it is.
		off := &redactor{}
		if s := redactArgs(off, "", c.args...); s != strings.Join(c.args, " ") {
			t.Errorf("redaction is off, and %q became %q", c.args, s)
		}
	}
}

// TestRedactProgramName: the program is known by its file or by its first argument, whichever
// says something. The first argument is the caller's choice, and so is the name of a link.
func TestRedactProgramName(t *testing.T) {
	r := newTestRedactor(t)
	for _, c := range []struct {
		exe  string
		args []string
		want string
	}{
		{"mariadb", a("db", "-px"), "db -p[REDACTED]"},
		{"db", a("mysql", "-px"), "mysql -p[REDACTED]"},
		{"db", a("db", "-px"), "db -px"},
		{"sshpass", a("s", "-p", "x", "ssh", "-p", "22"), "s -p [REDACTED] ssh -p 22"},
		{"bash", a("-bash", "-c", "PASSWORD=x run"), "-bash -c PASSWORD=[REDACTED] run"},
		{"docker", a("d", "login", "-p", "x"), "d login -p [REDACTED]"},
		{"x", a("--password", "x"), "--password x"},                     // the first argument is a name, not a flag
		{"x", a("x: --password y run"), "x: --password [REDACTED] run"}, // unless all of them are in it
	} {
		if got := redactArgs(r, c.exe, c.args...); got != c.want {
			t.Errorf("%s started as %q: got %q, want %q", c.exe, c.args, got, c.want)
		}
	}
}

// TestRedactText: a text whose arguments are not known. Quotes are all there is to go by.
func TestRedactText(t *testing.T) {
	r := newTestRedactor(t)
	for in, want := range map[string]string{
		`app --password "a b" run`:          `app --password "[REDACTED]" run`,
		`app --password 'a b'`:              "app --password '[REDACTED]'",
		`app --password="a b" run`:          "app --password=[REDACTED] run",
		`env DB_PASSWORD='a b' run`:         "env DB_PASSWORD=[REDACTED] run",
		`curl -u 'admin:a b' h`:             "curl -u 'admin:[REDACTED]' h",
		`sh -c 'mysql -psecret;id' x`:       "sh -c 'mysql -p[REDACTED];id' x",
		`mysql -psecret; tar -pxf x`:        "mysql -p[REDACTED]; tar -pxf x",
		`mysql -psecret&& tar -pxf x`:       "mysql -p[REDACTED]&& tar -pxf x",
		`curl -u u:x; ;y -u:a`:              "curl -u u:[REDACTED]; ;y -u:a", // the end of a command stays, or the next look sees another line
		`mysql -h db ; tar -pxf x`:          "",
		`curl -H Authorization: Bearer x h`: "curl -H Authorization: Bearer [REDACTED] h",
		`curl -H Authorization:x h`:         "curl -H Authorization:[REDACTED] h",
		"//bob:x@files.example/x":           "", // no scheme: this one is not an address
		"https://bob:x@files.example/x":     "https://bob:[REDACTED]@files.example/x",
		`app --password it's isn't`:         "app --password [REDACTED]",
		`app --password="unfinished run`:    "app --password=[REDACTED] run",
		"app  --password \t x\n--token\ny":  "app  --password \t [REDACTED]\n--token\n[REDACTED]",
		`ssh h "sh -c 'mysql -p\"a b\"'"`:   `ssh h "sh -c 'mysql -p[REDACTED]'"`,
		`a "b 'c \"d --password x\" e' f"`:  `a "b 'c \"d --password [REDACTED]\" e' f"`,
		"":                                  "",
		" ":                                 "",
		"'":                                 "",
		`\`:                                 "",
	} {
		if want == "" {
			want = in
		}
		if got := r.apply(in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}

// TestRedactTruncated: a command line longer than what the kernel programs capture has lost its
// end. An address there has no @ any more that would say it holds a password. The same text at
// the end of a line that is all there is a host and a port, or a mistake, and stays.
func TestRedactTruncated(t *testing.T) {
	r := newTestRedactor(t)
	for _, c := range []struct{ end, want string }{
		{"https://bob:hunt", "https://bob:[REDACTED]"},
		{"https://bob:12", "https://bob:[REDACTED]"},
		{"https://bob:hunt/er", "https://bob:[REDACTED]"},
		{"https://ghp_1a2B", "https://[REDACTED]"},
		{"redis://:hunt", "redis://:[REDACTED]"},
		{"https://example.com/a", "https://example.com/a"},
		{"https://example.com:8080/a", "https://example.com:8080/a"},
		{"https://Example.com", "https://Example.com"},
		{"https://bob:", "https://bob:"},
		{"--password=hunt", "--password=[REDACTED]"},
		{`{"password":"hunt er`, `{"password":"[REDACTED]`},
		{`{"password": "hunt er`, `{"password": "[REDACTED]`},
		{`mysql --password="hunt er`, "mysql --password=[REDACTED]"},
		{`mysql -p'hunt er`, "mysql -p[REDACTED]"},
		{`"mysql -phunt`, `"mysql -p[REDACTED]`},
	} {
		b := []byte("app\x00" + c.end)
		line, _, _ := joinArgv(b, true, true)
		if got := r.command(line, b, "", true); got != "app "+c.want {
			t.Errorf("cut off: got %q, want %q", got, "app "+c.want)
		}
		if strings.Contains(c.end, "://") {
			if got := r.command(line, b, "", false); got != line {
				t.Errorf("not cut off: %q became %q", line, got)
			}
		}
	}
}

// TestRedactInEvents: the sensor hands the arguments over, not only the joined line, with the
// name of the executed file and with the fact that the end is missing. The marks of the line
// (ArgCount) are about the arguments as they were.
func TestRedactInEvents(t *testing.T) {
	s, c := testSensor(t)
	feed(t, s,
		execRec(200, 1, 6e9, 6e9, 1000, "/usr/bin/app", "app", "--password", "correct horse battery"),
		execRec(201, 1, 6e9, 6e9, 1000, "/usr/bin/mariadb", "db", "-phunter2"),
		newRec(YE_K_EXEC, YE_FL_ARGV_TRUNC, 6e9, 202, 6e9, 1000).ids(1, 1000, 4, credSet{}).path(YE_F_EXE_PATH, "/usr/bin/app", 0).
			field(YE_F_ARGV, []byte("app\x00https://bob:hunt")).bytes())
	var got []string
	for _, e := range c.events(t) {
		if e["ActionType"] == "ProcessCreated" {
			got = append(got, fmt.Sprint(e["ProcessCommandLine"], " ", strings.Contains(fmt.Sprint(e["AdditionalFields"]), `"ArgCount":3`)))
		}
	}
	want := "app --password [REDACTED] true|db -p[REDACTED] false|app https://bob:[REDACTED] false"
	if strings.Join(got, "|") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, "|"), want)
	}
}

// TestRedactionCorpus: the embedded corpus, which redaction.py runs through the transform's
// patterns, passes here too. A self-test that cannot fail says nothing, so it also has to
// notice a redactor that does nothing and one that takes too much.
func TestRedactionCorpus(t *testing.T) {
	r := newTestRedactor(t)
	pos, neg, bad, msgs := r.selftest()
	if bad != 0 || pos < 70 || neg < 50 {
		t.Fatalf("redaction corpus: %d positive, %d negative: %v", pos, neg, msgs)
	}
	r.on = false
	if _, _, bad, _ := r.selftest(); bad < pos {
		t.Errorf("redaction is off, and the self-test finds only %d failures", bad)
	}
	r = newTestRedactor(t)
	r.rules.Negative = append(r.rules.Negative, r.rules.Positive...)
	if _, _, bad, _ := r.selftest(); bad != len(r.rules.Positive) {
		t.Errorf("%d lines were changed that should not be, and the self-test finds %d", len(r.rules.Positive), bad)
	}
}

// transform does what the DCR transform does, with Go's expressions, which have the dialect of
// Azure's.
func transform(tb testing.TB, r *redactor) func(string) string {
	tb.Helper()
	res := make([]*regexp.Regexp, len(r.rules.Transform))
	for i, p := range r.rules.Transform {
		re, err := regexp.Compile(p.Pattern)
		if err != nil {
			tb.Fatalf("pattern %s: %v", p.Name, err)
		}
		res[i] = re
	}
	number := regexp.MustCompile(`\\(\d)`) // \1 is ${1} in Go
	return func(s string) string {
		for i, p := range r.rules.Transform {
			if len(s) > p.Longer && strings.Contains(strings.ToLower(s), p.Guard) {
				s = res[i].ReplaceAllString(s, number.ReplaceAllString(p.Rewrite, `$${$1}`))
			}
		}
		return s
	}
}

// TestTransformPatterns: the patterns of the DCR transform compile in the dialect it has, pass
// the corpus, and leave alone what the sensor has redacted: a second pass over the sensor's
// output changes nothing.
func TestTransformPatterns(t *testing.T) {
	r := newTestRedactor(t)
	second := transform(t, r)
	for _, c := range r.rules.Positive {
		for _, line := range []string{c.Line, strings.Join(c.Args, " ")} {
			if out := second(line); strings.Contains(out, c.Secret) || !strings.Contains(out, "[REDACTED") {
				t.Errorf("transform: %q -> %q", line, out)
			}
		}
	}
	for _, c := range r.rules.Negative {
		for _, line := range []string{c.Line, strings.Join(c.Args, " ")} {
			if out := second(line); out != line {
				t.Errorf("transform: %q -> %q", line, out)
			}
		}
	}
	for _, l := range [][]redactCase{r.rules.Positive, r.rules.PositiveArgs} {
		for _, c := range l {
			first := redactArgs(r, "", c.Args...)
			if out := second(first); out != first {
				t.Errorf("the transform changes the sensor's %q into %q", first, out)
			}
		}
	}
	long := "app " + strings.Repeat("x", 4070) + " https://bob:hunt" // cut off, as in TestRedactTruncated
	if out := second(long); strings.Contains(out, "hunt") || second("app https://bob:hunt") != "app https://bob:hunt" {
		t.Error("an address without its end")
	}
}

// TestRedactTime: the time grows with the length and with nothing else. Each made-up line of
// hostile() is made 96 times as long as the kernel programs capture, and takes some hundredths
// of a second. Where the work for one byte depends on how many there are, it takes many seconds.
func TestRedactTime(t *testing.T) {
	r := newTestRedactor(t)
	for name, line := range hostile() {
		line = strings.Repeat(line, 96)
		args := []byte(strings.ReplaceAll(line, " ", "\x00"))
		script := append([]byte("sh\x00-c\x00"), line...)
		start := time.Now()
		r.command(string(args), args, "sh", true)
		r.command(string(script), script, "sh", true)
		r.apply(line)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: %v for three times %d bytes", name, d, len(line))
		}
	}
}

// TestRedactRules: a mistake in the embedded file is an error at start. A daemon that starts
// without its rules and says nothing would write every password.
func TestRedactRules(t *testing.T) {
	saved := redactJSON
	defer func() { redactJSON = saved }()
	good := string(saved)
	for what, bad := range map[string]string{
		"not JSON":                 good[:len(good)/2],
		"no words":                 strings.Replace(good, `"words": [`, `"words": [], "old": [`, 1),
		"an empty flag":            strings.Replace(good, `"flags": [`, `"flags": ["",`, 1),
		"an unknown kind of value": strings.Replace(good, `"attached"`, `"atached"`, 1),
	} {
		if bad == good {
			t.Fatalf("%s: the text to replace is not in redact_rules.json", what)
		}
		redactJSON = []byte(bad)
		if _, err := newRedactor(true); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
}
