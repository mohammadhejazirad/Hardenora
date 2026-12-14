package rules

import (
	"context"
	"fmt"
	"strings"

	"hardenora/internal/adapters/fsys"
	"hardenora/internal/finding"
	"hardenora/internal/hostview"
)

func stackRules() []Rule {
	return []Rule{
		webNginxTokens(), webNginxAutoindex(), webApache(),
		phpExpose(), phpDisplay(), phpFPM(),
		appDebug(), appEnvPerms(), appGit(), appPublic(),
		dbMySQL(), dbPostgres(), dbRedis(), dbMongo(),
		ctrSocket(), ctrPublished(),
	}
}

func webNginxTokens() Rule {
	m := Meta{ID: "WEB-001", Title: "Nginx server tokens", Category: "web",
		Severity: finding.Low, ChangeRisk: finding.RiskLow,
		Rationale:  "server_tokens on advertises the Nginx version. Changing it requires a validated reload.",
		Impact:     "Nginx is not reloaded or edited.",
		References: []finding.Reference{ref("ngx_http_core_module", "https://nginx.org/en/docs/http/ngx_http_core_module.html")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		files := nginxFiles(v)
		if len(files) == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "nginx configuration was not found"}}
			return f
		}
		off := false
		for _, file := range files {
			b, err := v.Read(file)
			if err != nil {
				continue
			}
			if strings.Contains(strings.ToLower(string(b)), "server_tokens off") {
				off = true
			}
		}
		if off {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "server_tokens off is present", Detail: "a later include could override it; nginx -t is not run during audit"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: "server_tokens off was not found", Expected: "off"}}
		f.ManualSteps = "Set server_tokens off and run nginx -t before a reload."
		return f
	}}
}

func webNginxAutoindex() Rule {
	m := Meta{ID: "WEB-002", Title: "Nginx directory listing", Category: "web",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:  "autoindex on exposes file names that were not meant to be browsed.",
		Impact:     "Nginx is not edited or reloaded.",
		References: []finding.Reference{ref("ngx_http_autoindex_module", "https://nginx.org/en/docs/http/ngx_http_autoindex_module.html")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		files := nginxFiles(v)
		if len(files) == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			return f
		}
		var hits []string
		for _, file := range files {
			b, err := v.Read(file)
			if err != nil {
				continue
			}
			if strings.Contains(strings.ToLower(string(b)), "autoindex on") {
				hits = append(hits, file)
			}
		}
		if len(hits) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "autoindex on was not found in the bounded config set"}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(hits, ",")}}
		f.ManualSteps = "Turn autoindex off and validate with nginx -t before a reload."
		return f
	}}
}

func webApache() Rule {
	m := Meta{ID: "WEB-003", Title: "Apache signature exposure", Category: "web",
		Severity: finding.Low, ChangeRisk: finding.RiskLow,
		Rationale:  "ServerSignature and ServerTokens reveal version details.",
		Impact:     "Apache is not reloaded.",
		References: []finding.Reference{ref("Apache core", "https://httpd.apache.org/docs/2.4/mod/core.html")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		var files []string
		for _, p := range []string{"/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf"} {
			if _, err := v.Lstat(p); err == nil {
				files = append(files, p)
			}
		}
		if len(files) == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "Apache configuration was not found"}}
			return f
		}
		b, err := v.Read(files[0])
		if err != nil {
			return skeleton(m, finding.StatusUnknown)
		}
		low := strings.ToLower(string(b))
		if strings.Contains(low, "serversignature off") && strings.Contains(low, "servertokens prod") {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "signature settings found in " + files[0]}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: "ServerSignature Off and ServerTokens Prod were not both found"}}
		f.ManualSteps = "Change the signature only after apachectl configtest."
		return f
	}}
}

func phpFiles(v hostview.View) []string {
	var files []string
	entries, err := v.ReadDir("/etc/php")
	if err != nil {
		return nil
	}
	for _, ver := range entries {
		if !ver.Dir || strings.Contains(ver.Name, "/") {
			continue
		}
		for _, name := range []string{"cli/php.ini", "fpm/php.ini", "apache2/php.ini"} {
			p := "/etc/php/" + ver.Name + "/" + name
			if _, err := v.Lstat(p); err == nil {
				files = append(files, p)
			}
		}
	}
	return files
}

func phpExpose() Rule {
	m := Meta{ID: "PHP-001", Title: "PHP expose_php", Category: "php",
		Severity: finding.Low, ChangeRisk: finding.RiskLow,
		Rationale:  "expose_php adds a version header. Several PHP versions can be installed at once.",
		Impact:     "PHP-FPM is not restarted and disable_functions is not changed.",
		References: []finding.Reference{ref("PHP expose_php", "https://www.php.net/manual/en/ini.core.php")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		files := phpFiles(v)
		if len(files) == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "no /etc/php ini files were found"}}
			return f
		}
		var on []string
		for _, file := range files {
			b, err := v.Read(file)
			if err != nil {
				continue
			}
			val := strings.ToLower(KeyValue(string(b))["expose_php"])
			if val == "on" || val == "1" || val == "" {
				on = append(on, file)
			}
		}
		if len(on) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "expose_php is off in the checked ini files"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: "expose_php on or unset in " + strings.Join(on, ",")}}
		f.ManualSteps = "Set expose_php = Off per version and reload PHP-FPM only after a config test."
		return f
	}}
}

func phpDisplay() Rule {
	m := Meta{ID: "PHP-002", Title: "PHP display_errors", Category: "php",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:  "display_errors can reveal paths and queries to visitors.",
		Impact:     "PHP settings are not changed.",
		References: []finding.Reference{ref("PHP display_errors", "https://www.php.net/manual/en/errorfunc.configuration.php")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		files := phpFiles(v)
		if len(files) == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			return f
		}
		var on []string
		for _, file := range files {
			b, err := v.Read(file)
			if err != nil {
				continue
			}
			val := strings.ToLower(KeyValue(string(b))["display_errors"])
			if val == "on" || val == "1" {
				on = append(on, file)
			}
		}
		if len(on) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "display_errors is not on in the checked ini files"}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(on, ",")}}
		f.ManualSteps = "Turn display_errors off for production pools. Do not change upload limits globally."
		return f
	}}
}

func phpFPM() Rule {
	m := Meta{ID: "PHP-003", Title: "PHP-FPM listen scope", Category: "php",
		Severity: finding.Medium, ChangeRisk: finding.RiskHigh,
		Rationale:  "A PHP-FPM pool listening on every interface can be reached beyond the web server.",
		Impact:     "Pools are not edited and PHP-FPM is not restarted.",
		References: []finding.Reference{ref("PHP-FPM configuration", "https://www.php.net/manual/en/install.fpm.configuration.php")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		entries, err := v.ReadDir("/etc/php")
		if err != nil {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "/etc/php is not present"}}
			return f
		}
		var wide []string
		seen := 0
		for _, ver := range entries {
			if !ver.Dir {
				continue
			}
			poolDir := "/etc/php/" + ver.Name + "/fpm/pool.d"
			pools, err := v.ReadDir(poolDir)
			if err != nil {
				continue
			}
			for _, p := range pools {
				if p.Dir || !strings.HasSuffix(p.Name, ".conf") {
					continue
				}
				seen++
				b, err := v.Read(poolDir + "/" + p.Name)
				if err != nil {
					continue
				}
				listen := strings.ToLower(KeyValue(string(b))["listen"])
				if strings.HasPrefix(listen, "0.0.0.0:") || strings.HasPrefix(listen, "[::]") || listen == "9000" {
					wide = append(wide, ver.Name+"/"+p.Name)
				}
			}
		}
		if seen == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "no PHP-FPM pool files were found"}}
			return f
		}
		if len(wide) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "checked pools do not listen on every interface"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(wide, ",")}}
		f.ManualSteps = "Move the pool to a local socket or loopback address and test the site before reloading."
		return f
	}}
}

func appRoots(v hostview.View) []string {
	roots := v.ScanRoots
	if len(roots) == 0 {
		roots = v.Policy.ScanRoots
	}
	if len(roots) == 0 {
		roots = []string{"/var/www", "/srv/www"}
	}
	return roots
}

func findLaravel(v hostview.View) []string {
	var found []string
	scanned := 0
	var walk func(path string, depth int)
	walk = func(path string, depth int) {
		if depth > 4 || scanned > 2000 || len(found) >= 10 {
			return
		}
		entries, err := v.ReadDir(path)
		if err != nil {
			return
		}
		for _, e := range entries {
			if scanned > 2000 || len(found) >= 10 {
				return
			}
			scanned++
			if e.Name == "vendor" || e.Name == "node_modules" || strings.HasPrefix(e.Name, ".") {
				continue
			}
			child := path + "/" + e.Name
			if e.Name == "composer.json" && !e.Dir {
				b, err := v.Read(child)
				if err == nil && strings.Contains(string(b), "laravel/framework") {
					found = append(found, path)
				}
				continue
			}
			if e.Dir {
				walk(child, depth+1)
			}
		}
	}
	for _, root := range appRoots(v) {
		walk(root, 0)
	}
	return found
}

func appDebug() Rule {
	m := Meta{ID: "APP-001", Title: "Laravel APP_DEBUG", Category: "application",
		Severity: finding.High, ChangeRisk: finding.RiskModerate,
		Rationale:  "APP_DEBUG true can show stack traces and configuration to visitors. Only APP_DEBUG and APP_ENV are read.",
		Impact:     "artisan, composer, and migrations are not run. Secret values are not stored.",
		References: []finding.Reference{ref("Laravel deployment", "https://laravel.com/docs/deployment")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		roots := findLaravel(v)
		if len(roots) == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "no Laravel composer.json was found under the configured roots"}}
			return f
		}
		var debug []string
		unknown := 0
		for _, root := range roots {
			b, err := v.Read(root + "/.env")
			if err != nil {
				unknown++
				continue
			}
			vals := ParseEnvAllowlist(string(b), []string{"APP_DEBUG", "APP_ENV"})
			env := strings.ToLower(vals["APP_ENV"])
			dbg := strings.ToLower(vals["APP_DEBUG"])
			if dbg == "" {
				unknown++
				continue
			}
			if (dbg == "true" || dbg == "1") && env != "local" && env != "testing" {
				debug = append(debug, root)
			}
		}
		if len(debug) > 0 {
			f := skeleton(m, finding.StatusFail)
			f.Evidence = []finding.Evidence{{Observed: "APP_DEBUG is true outside local/testing", Detail: "project paths are listed; other .env values are discarded"}}
			f.Evidence = append(f.Evidence, finding.Evidence{Observed: strings.Join(debug, ",")})
			f.ManualSteps = "Set APP_DEBUG=false for production and rebuild the config cache through the application deploy process."
			return f
		}
		if unknown == len(roots) {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "APP_DEBUG could not be proven from the allowlisted keys"}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: "checked projects do not set APP_DEBUG true for a non-local environment"}}
		return f
	}}
}

func appEnvPerms() Rule {
	m := Meta{ID: "APP-002", Title: "Laravel .env permissions", Category: "application",
		Severity: finding.High, ChangeRisk: finding.RiskModerate,
		Rationale:  "A world-readable .env exposes secrets to local users.",
		Impact:     "The file is not chmodded and its contents are not copied.",
		References: []finding.Reference{ref("Laravel configuration", "https://laravel.com/docs/configuration")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		roots := findLaravel(v)
		if len(roots) == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			return f
		}
		var bad []string
		for _, root := range roots {
			info, err := v.Lstat(root + "/.env")
			if err != nil {
				continue
			}
			if info.Mode.Perm()&0o044 != 0 {
				bad = append(bad, root)
			}
		}
		if len(bad) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "visible .env files are not group or world readable"}}
			return f
		}
		f := skeleton(m, finding.StatusFail)
		f.Evidence = []finding.Evidence{{Observed: "world or group readable .env under " + strings.Join(bad, ",")}}
		f.ManualSteps = "Restrict the mode without printing the file."
		return f
	}}
}

func appGit() Rule {
	m := Meta{ID: "APP-003", Title: "Version control metadata in the application tree", Category: "application",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:  "A .git directory inside a web tree can leak source if the document root is wrong.",
		Impact:     "Nothing is deleted.",
		References: []finding.Reference{ref("Laravel deployment", "https://laravel.com/docs/deployment")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		roots := findLaravel(v)
		if len(roots) == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			return f
		}
		var hits []string
		for _, root := range roots {
			if _, err := v.Lstat(root + "/.git"); err == nil {
				hits = append(hits, root+"/.git")
			}
			if _, err := v.Lstat(root + "/public/.git"); err == nil {
				hits = append(hits, root+"/public/.git")
			}
		}
		if len(hits) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "no .git directory in the checked project roots"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(hits, ",")}}
		f.ManualSteps = "Keep the document root on public/ and do not publish .git. Do not delete it automatically."
		return f
	}}
}

func appPublic() Rule {
	m := Meta{ID: "APP-004", Title: "Laravel public directory", Category: "application",
		Severity: finding.Medium, ChangeRisk: finding.RiskModerate,
		Rationale:  "The HTTP document root should be the public directory so .env and source are not the web root.",
		Impact:     "Web server configuration and deployment symlinks are not changed.",
		References: []finding.Reference{ref("Laravel deployment", "https://laravel.com/docs/deployment")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		roots := findLaravel(v)
		if len(roots) == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			return f
		}
		var missing []string
		for _, root := range roots {
			info, err := v.Lstat(root + "/public")
			if err != nil || !info.IsDir {
				missing = append(missing, root)
			}
		}
		if len(missing) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "public/ exists", Detail: "this does not prove the web server root points there"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: "public/ missing under " + strings.Join(missing, ",")}}
		return f
	}}
}

func dbFile(v hostview.View, paths []string) (string, []byte, bool) {
	for _, p := range paths {
		b, err := v.Read(p)
		if err == nil {
			return p, b, true
		}
	}
	return "", nil, false
}

func dbMySQL() Rule {
	m := Meta{ID: "DB-001", Title: "MySQL or MariaDB bind address", Category: "database",
		Severity: finding.High, ChangeRisk: finding.RiskHigh,
		Rationale:  "A database listening beyond loopback needs an explicit access model. Credentials are not read.",
		Impact:     "Users, grants, and credentials are not changed.",
		References: []finding.Reference{ref("MySQL bind-address", "https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		_, b, ok := dbFile(v, []string{"/etc/mysql/mysql.conf.d/mysqld.cnf", "/etc/mysql/my.cnf", "/etc/my.cnf"})
		if !ok {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "MySQL configuration was not found"}}
			return f
		}
		bind := strings.ToLower(KeyValue(string(b))["bind-address"])
		if bind == "" {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: "bind-address was not found; the effective value is unknown"}}
			return f
		}
		if isLoopback(bind) || bind == "localhost" {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "bind-address is local"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: "bind-address is not loopback", Expected: "loopback unless remote clients are reviewed"}}
		f.ManualSteps = "Do not restart the database from Hardenora."
		return f
	}}
}

func dbPostgres() Rule {
	m := Meta{ID: "DB-002", Title: "PostgreSQL listen addresses", Category: "database",
		Severity: finding.High, ChangeRisk: finding.RiskHigh,
		Rationale:  "listen_addresses controls which interfaces accept connections.",
		Impact:     "Roles, data, and credentials are not changed.",
		References: []finding.Reference{ref("PostgreSQL runtime config", "https://www.postgresql.org/docs/current/runtime-config-connection.html")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		var files []string
		vers, err := v.ReadDir("/etc/postgresql")
		if err != nil {
			f := skeleton(m, finding.StatusNotApplicable)
			return f
		}
		for _, ver := range vers {
			if !ver.Dir {
				continue
			}
			clusters, err := v.ReadDir("/etc/postgresql/" + ver.Name)
			if err != nil {
				continue
			}
			for _, c := range clusters {
				if c.Dir {
					files = append(files, "/etc/postgresql/"+ver.Name+"/"+c.Name+"/postgresql.conf")
				}
			}
		}
		if len(files) == 0 {
			f := skeleton(m, finding.StatusNotApplicable)
			return f
		}
		var wide []string
		for _, file := range files {
			body, err := v.Read(file)
			if err != nil {
				continue
			}
			listen := strings.ToLower(strings.Trim(KeyValue(string(body))["listen_addresses"], "'\""))
			if listen == "*" || strings.Contains(listen, "0.0.0.0") {
				wide = append(wide, file)
			}
		}
		if len(wide) == 0 {
			f := skeleton(m, finding.StatusPass)
			f.Evidence = []finding.Evidence{{Observed: "checked clusters do not listen on every interface", Detail: "a missing key uses the server default and may still be local"}}
			return f
		}
		f := skeleton(m, finding.StatusWarning)
		f.Evidence = []finding.Evidence{{Observed: strings.Join(wide, ",")}}
		f.ManualSteps = "Review pg_hba.conf with the operator. Do not change roles."
		return f
	}}
}

func dbRedis() Rule {
	m := Meta{ID: "DB-003", Title: "Redis or Valkey authentication and bind", Category: "database",
		Severity: finding.High, ChangeRisk: finding.RiskHigh,
		Rationale:  "An open Redis on a network interface is a common data-loss path. The password value is never recorded.",
		Impact:     "Redis is not restarted and no ACL is written.",
		References: []finding.Reference{ref("Redis security", "https://redis.io/docs/latest/operate/oss_and_stack/management/security/")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		path, body, ok := dbFile(v, []string{"/etc/redis/redis.conf", "/etc/valkey/valkey.conf"})
		if !ok {
			f := skeleton(m, finding.StatusNotApplicable)
			return f
		}
		text := string(body)
		kv := KeyValue(text)
		bind := kv["bind"]
		protected := strings.ToLower(kv["protected-mode"])
		auth := strings.Contains(strings.ToLower(text), "requirepass ") || strings.Contains(strings.ToLower(text), "user ")
		local := bind == "" || strings.Contains(bind, "127.0.0.1") || strings.Contains(bind, "::1")
		if !local && !auth {
			f := skeleton(m, finding.StatusFail)
			f.Evidence = []finding.Evidence{{Observed: path + " binds beyond loopback without an authentication directive", Detail: "secret values are not included"}}
			f.ManualSteps = "Add an ACL or bind locally, then restart only in a maintenance window."
			return f
		}
		if protected == "no" && !auth {
			f := skeleton(m, finding.StatusWarning)
			f.Evidence = []finding.Evidence{{Observed: "protected-mode no without an authentication directive"}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: "bind and authentication markers were reviewed", Detail: "the password was not read into the finding"}}
		return f
	}}
}

func dbMongo() Rule {
	m := Meta{ID: "DB-004", Title: "MongoDB bind address", Category: "database",
		Severity: finding.High, ChangeRisk: finding.RiskHigh,
		Rationale:  "MongoDB bound to every interface is reachable beyond the application.",
		Impact:     "Users and data are not changed.",
		References: []finding.Reference{ref("MongoDB bindIp", "https://www.mongodb.com/docs/manual/core/security-mongodb-configuration/")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		_, body, ok := dbFile(v, []string{"/etc/mongod.conf"})
		if !ok {
			f := skeleton(m, finding.StatusNotApplicable)
			return f
		}
		low := strings.ToLower(string(body))
		if strings.Contains(low, "bindip: 0.0.0.0") || strings.Contains(low, "bindip: ::") {
			f := skeleton(m, finding.StatusWarning)
			f.Evidence = []finding.Evidence{{Observed: "bindIp is all interfaces"}}
			f.ManualSteps = "Restrict bindIp after confirming clients. Do not change credentials."
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: "bindIp is not set to every interface in the checked file", Detail: "authorization mode is not fully evaluated"}}
		return f
	}}
}

func ctrSocket() Rule {
	m := Meta{ID: "CTR-001", Title: "Docker socket permissions", Category: "containers",
		Severity: finding.Critical, ChangeRisk: finding.RiskHigh,
		Rationale:  "A world-accessible Docker socket is equivalent to root on the host.",
		Impact:     "Containers are not restarted, pruned, or reconfigured.",
		References: []finding.Reference{ref("Docker socket", "https://docs.docker.com/engine/security/")}}
	return fnRule{meta: m, audit: func(_ context.Context, v hostview.View) finding.Finding {
		var info fsys.FileInfo
		var err error
		for _, p := range []string{"/run/docker.sock", "/var/run/docker.sock"} {
			info, err = v.Lstat(p)
			if err == nil {
				break
			}
		}
		if err != nil {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "Docker socket was not found"}}
			return f
		}
		if info.Mode.Perm()&0o007 != 0 {
			f := skeleton(m, finding.StatusFail)
			f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("socket mode %o", info.Mode.Perm()), Expected: "not accessible by others"}}
			return f
		}
		f := skeleton(m, finding.StatusPass)
		f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("socket mode %o", info.Mode.Perm())}}
		return f
	}}
}

func ctrPublished() Rule {
	m := Meta{ID: "CTR-002", Title: "Published container ports", Category: "containers",
		Severity: finding.Medium, ChangeRisk: finding.RiskHigh,
		Rationale:  "Published ports can bypass a host firewall. The list is evidence, not a shutdown order.",
		Impact:     "No container is stopped or recreated.",
		References: []finding.Reference{ref("Docker packet filtering", "https://docs.docker.com/engine/network/packet-filtering-firewalls/")}}
	return fnRule{meta: m, audit: func(ctx context.Context, v hostview.View) finding.Finding {
		if !v.HasTool("docker") && !v.HasTool("podman") {
			f := skeleton(m, finding.StatusNotApplicable)
			f.Evidence = []finding.Evidence{{Detail: "docker and podman are not installed"}}
			return f
		}
		name := "docker"
		if !v.HasTool("docker") {
			name = "podman"
		}
		res, err := v.Command(ctx, name, "ps", "--format", "{{.ID}}\t{{.Names}}\t{{.Ports}}\t{{.Status}}")
		if err != nil {
			f := skeleton(m, finding.StatusUnknown)
			f.Evidence = []finding.Evidence{{Detail: name + " ps could not be read; this is not a pass"}}
			return f
		}
		var published int
		for _, line := range strings.Split(res.Stdout, "\n") {
			if strings.Contains(line, "->") || strings.Contains(line, "0.0.0.0:") || strings.Contains(line, "[::]:") {
				published++
			}
		}
		f := skeleton(m, finding.StatusPass)
		if published > 0 {
			f.Status = finding.StatusWarning
		}
		f.Evidence = []finding.Evidence{{Observed: fmt.Sprintf("%d running containers publish ports", published), Detail: "container names are omitted from the default finding"}}
		f.ManualSteps = "Review published ports with the operator. Do not prune or restart containers."
		return f
	}}
}
