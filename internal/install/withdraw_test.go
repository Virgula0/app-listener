package install

import (
	"slices"
	"testing"
)

func TestWithdraw(t *testing.T) {
	users := []User{{Name: "u", Home: "/home/u"}, {Name: "v", Home: "/home/v"}}
	fields := func(paths ...string) obj {
		return obj{"whitelist": all(paths...), "launch_rules": nil, "lib_dir_rel_paths": []string{".aws-libs"},
			"watch_rel_paths": []string{".aws/db"}}
	}
	old := fields("/usr/bin/aws", "%HOME%/bin/aws")
	old["lib_dir_writers"], old["scoped_whitelist"] = []string{"/usr/bin/w"}, obj{".aws/db": all("/usr/bin/s")}
	cur := fields("/usr/bin/aws", "%HOME%/bin/aws", "/opt/*/aws")
	cur["lib_dir_writers"], cur["scoped_whitelist"] = []string{"/usr/bin/w", "/usr/bin/w2"}, obj{".aws/db": all("/usr/bin/s", "/usr/bin/s2")}
	older, newer := decode(t, changed(t, "aws", old)), decode(t, changed(t, "aws", cur))
	name := older.Entry("aws").Name

	conf := `# top
[watch "/home/u/.aws"]
watch: /home/u/.aws/db

"/usr/bin/aws"
/opt/v1/aws READ,WRITE
"/opt/v 2/aws"
/opt/v1/other
scoped_binary "/home/u/.aws/db" "/usr/bin/s"
scoped_binary "/home/u/.aws/db" "/usr/bin/s2"
need_encryption: true

[narrow /home/u/.aws/db/x]
/usr/bin/aws READ
/opt/v1/aws READ

[watch /home/v/.aws]
/home/v/bin/aws
/opt/v1/aws

[watch /srv/own]
/opt/v1/aws

[libraries "` + name + ` (u)"]
lib_dir "/home/u/.aws-libs"
lib_binary "/usr/bin/w"
lib_binary "/usr/bin/w2"

[libraries "Mine"]
lib_binary "/usr/bin/w2"
`
	want := `# top
[watch "/home/u/.aws"]
watch: /home/u/.aws/db

"/usr/bin/aws"
/opt/v1/other
scoped_binary "/home/u/.aws/db" "/usr/bin/s"
need_encryption: true

[narrow /home/u/.aws/db/x]
"/usr/bin/aws" READ

[watch /home/v/.aws]
/home/v/bin/aws

[watch /srv/own]
/opt/v1/aws

[libraries "` + name + ` (u)"]
lib_dir "/home/u/.aws-libs"
lib_binary "/usr/bin/w"

[libraries "Mine"]
lib_binary "/usr/bin/w2"
`
	got, changes := older.Withdraw(conf, newer, users)
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	var dropped []string
	for _, c := range changes {
		dropped = append(dropped, c.Dropped...)
	}
	if w := []string{"/opt/v1/aws", "/opt/v 2/aws", "/usr/bin/s2", "/opt/v1/aws", "/usr/bin/w2"}; !slices.Equal(dropped, w) {
		t.Errorf("dropped %q, want %q", dropped, w)
	}
	if same, changes := older.Withdraw(conf, older, users); same != conf || changes != nil {
		t.Errorf("the same catalog withdraws %+v", changes)
	}
}
