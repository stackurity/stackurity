package confcheck

import (
	"path"
	"regexp"
	"sort"

	"github.com/stackurity/stackurity/internal/model"
)

// Files added to a PaperCut NG or MF server's lib-ext folder. PaperCut's
// December 2026 flaws (CVE-2026-160619, CVE-2026-160616, CVE-2026-160618
// and CVE-2026-94182, in CISA's KEV catalogue since 30 Dec 2026) were
// chained to run code on internet-facing servers, and Tenable names
// unfamiliar files in [install dir]/server/lib-ext as a sign of compromise.
// The server loads that folder's JARs, and upgrading does not remove them.
//
// The Linux installer ships server/lib-ext holding only the folder
// data-integrations with data-integrations.properties.template and an
// empty data folder (checked in pcng-setup-25.0.11.75758.sh, read as data
// and never run). PaperCut's database guide has administrators copy a
// MySQL or Oracle JDBC driver there, so a JAR named like one is medium and
// anything else is high:
//
//   - papercut-lib-ext-file: each entry directly in server/lib-ext other
//     than data-integrations, and each file in data-integrations other
//     than its .template and .properties files.
//
// Installations are the directories holding server/version.txt beside
// server/server.properties (the apps scanner's test, papercut.go there)
// among the application directories and PaperCut's documented folders.
// Only directory listings are read; no file is opened or run.

// RulePaperCutLibExt is a file in a PaperCut server's lib-ext folder that
// PaperCut does not ship.
const RulePaperCutLibExt = "papercut-lib-ext-file"

// PaperCutLibExtDoc is the how-to every finding of this rule links to.
const PaperCutLibExtDoc = "https://stackurity.ai/docs/config-checks#papercut-lib-ext"

// Bounds of one host's look.
const (
	maxPaperCutInstalls = 20 // installations checked per host
	maxPaperCutFound    = 50 // findings per host
)

// paperCutDefaultHomes are the installation directories PaperCut's Linux
// install guide names.
var paperCutDefaultHomes = []string{"/home/papercut", "/opt/papercut", "/usr/local/papercut"}

// paperCutJDBCJar is a JDBC driver's file name (MySQL Connector/J,
// MariaDB, Oracle, SQL Server, jTDS, PostgreSQL, Db2): what PaperCut's
// database guide puts in lib-ext.
var paperCutJDBCJar = regexp.MustCompile(`(?i)^(mysql-connector-(j-)?|mariadb-java-client-|ojdbc\d*|mssql-jdbc-|sqljdbc\d*|jtds-|postgresql-|db2jcc\d*)[a-z0-9._-]*\.jar$`)

// paperCutIntegrationConfig is a configuration file in
// lib-ext/data-integrations, where PaperCut ships a .template.
var paperCutIntegrationConfig = regexp.MustCompile(`(?i)\.(template|properties)$`)

// paperCutLibExt reports the files in each PaperCut installation's lib-ext
// folder that PaperCut does not ship.
func (h *hostFS) paperCutLibExt(appDirs []string) []model.ConfigFinding {
	var cands []string
	for _, d := range appDirs {
		cands = append(cands, path.Clean("/"+d))
	}
	cands = append(cands, paperCutDefaultHomes...)
	var out []model.ConfigFinding
	seen := map[string]bool{}
	installs := 0
	limit := func() []model.ConfigFinding {
		h.problem("PaperCut servers", "were not all checked for files added to lib-ext (limit reached)")
		return out
	}
	add := func(f model.ConfigFinding) bool {
		if len(out) >= maxPaperCutFound {
			return false
		}
		out = append(out, f)
		return true
	}
	for _, dir := range cands {
		if _, ok := h.regular(path.Join(dir, "server", "version.txt")); !ok {
			continue
		}
		if _, ok := h.regular(path.Join(dir, "server", "server.properties")); !ok {
			continue
		}
		real, err := h.resolve(dir)
		if err != nil || seen[real] {
			continue
		}
		seen[real] = true
		if installs >= maxPaperCutInstalls {
			return limit()
		}
		installs++
		libExt := path.Join(dir, "server", "lib-ext")
		entries := h.readDir(libExt)
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			p := path.Join(libExt, e.Name())
			if e.Name() == "data-integrations" && e.IsDir() {
				for _, d := range h.readDir(p) {
					if d.Name() == "data" && d.IsDir() || d.Type().IsRegular() && paperCutIntegrationConfig.MatchString(d.Name()) {
						continue
					}
					if !add(paperCutLibExtFinding(dir, path.Join(p, d.Name()), d.IsDir(), false)) {
						return limit()
					}
				}
				continue
			}
			jdbc := e.Type().IsRegular() && paperCutJDBCJar.MatchString(e.Name())
			if !add(paperCutLibExtFinding(dir, p, e.IsDir(), jdbc)) {
				return limit()
			}
		}
	}
	return out
}

func paperCutLibExtFinding(install, p string, isDir, jdbc bool) model.ConfigFinding {
	name := path.Base(p)
	kind := "file"
	if isDir {
		kind = "folder"
	}
	why := name + " is a " + kind + " in the PaperCut server's lib-ext folder, which PaperCut ships empty apart from " +
		"data-integrations and which the server loads code from. The December 2026 PaperCut NG/MF flaws " +
		"(CVE-2026-160619 and three more, exploited, in CISA KEV since 30 Dec 2026) run code on the server, Tenable " +
		"names unfamiliar files here as a sign of compromise, and upgrading does not remove them."
	severity := "high"
	if jdbc {
		severity = "medium"
		why = name + " is named like a JDBC database driver, which PaperCut's database guide has administrators copy " +
			"into lib-ext for a MySQL or Oracle database. Check that your team put it there: the server loads code from " +
			"this folder, the December 2026 PaperCut NG/MF flaws (CVE-2026-160619 and three more, exploited, in CISA KEV " +
			"since 30 Dec 2026) run code on the server, and Tenable names unfamiliar files here as a sign of compromise."
	}
	fix := "If nobody on your team put it there, treat the PaperCut server at " + install + " as compromised: keep a copy " +
		"of " + p + " for investigation and remove it, follow PaperCut's bulletin of 29 Dec 2026 to check for other " +
		"signs of compromise, rotate the admin password and any credentials in server/server.properties, upgrade to " +
		"26.0.8 or 25.0.15 or later and keep ports 9191 and 9192 off the internet. If it is yours (a database driver " +
		"or an integration you added), dismiss this finding with a note."
	return finding(RulePaperCutLibExt, model.ConfigAttackTool, "File added to a PaperCut server's lib-ext folder",
		severity, p, 0, name+" in "+path.Dir(p), why, fix)
}
