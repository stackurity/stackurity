package confcheck

import (
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// ExtendThemes notification feed poisoning (Wordfence, 9 Dec 2026; first
// confirmed compromise 6 Dec). Eight WordPress plugins from ExtendThemes
// (Kubio, Colibri Page Builder, Mesmerize, Materialis and One Page Express
// Companion, SiteLeads, iConvert Email Marketer and Promoter) show
// promotional notices fetched from the vendor's feeds without escaping
// them. Attackers put a notice on the feeds whose script, run in a logged-in
// administrator's browser, creates administrator accounts, installs a fake
// plugin named "WP Object Cache Extension" (never activated) and writes a
// must-use plugin that hides one of the new administrators:
// wp-content/mu-plugins/<name>-<6 hex>.php, <name> being
// class-wp-query-filter, wp-session-handler, class-wp-cache or
// wp-core-utils. Must-use plugins run on every request and cannot be
// turned off from the dashboard, and updating the plugins removes neither
// file nor the accounts.
//
// Only directory listings and the first bytes of plugin files are read.
// The must-use plugin's name pattern (one of four names, a dash and six
// hex digits) is what the attack writes, so it is high. A plugin whose
// header names it "WP Object Cache Extension" is only a name, so medium.
// The administrator accounts are in the site's database, which is not read.

// ExtendThemes feed backdoor rules.
const (
	// RuleWPFeedBackdoorMuPlugin: a must-use plugin named as the poisoned
	// ExtendThemes notice writes it.
	RuleWPFeedBackdoorMuPlugin = "wp-extendthemes-backdoor-mu-plugin"
	// RuleWPFeedBackdoorFakePluginName: a plugin whose header calls it
	// "WP Object Cache Extension", the fake plugin the notice installs.
	RuleWPFeedBackdoorFakePluginName = "wp-extendthemes-fake-plugin-name"
)

// WPFeedBackdoorDoc is the how-to every finding of these rules links to.
const WPFeedBackdoorDoc = "https://stackurity.ai/docs/config-checks#wordpress-feed-backdoor"

// wpFeedMuPlugin is the must-use plugin's file name.
var wpFeedMuPlugin = regexp.MustCompile(`^(class-wp-query-filter|wp-session-handler|class-wp-cache|wp-core-utils)-[0-9a-fA-F]{6}\.php$`)

// wpFakePluginHeader is the fake plugin's header line, as WordPress reads
// a "Plugin Name:" field.
var wpFakePluginHeader = regexp.MustCompile(`(?mi)^(?:[ \t]*<\?php)?[ \t/*#@]*Plugin Name:[ \t]*WP Object Cache Extension[ \t]*(?:\*/|\?>)?[ \t]*$`)

// Bounds of one host's look.
const (
	maxWPRoots         = 200  // WordPress installs looked at
	maxWPPluginFolders = 2000 // plugin folders per install
	maxWPPluginHeaders = 4000 // plugin files opened for their header, per host
	maxWPPluginPHPEach = 20   // top-level .php files opened per plugin folder
	wpHeaderBytes      = 8 << 10
)

// wpDefaultRoots are where WordPress is installed when the agent reports
// no application there: the distribution's default site, and each site
// folder under /var/www.
var wpDefaultRoots = []string{"/var/www/html", "/var/www", "/srv/www"}

// wordpressRoots lists WordPress installs (directories with wp-content)
// among the application directories, their direct subdirectories, and the
// default web roots.
func (h *hostFS) wordpressRoots(appDirs []string) []string {
	var cands []string
	for _, d := range appDirs {
		cands = append(cands, path.Clean("/"+d))
	}
	cands = append(cands, wpDefaultRoots...)
	seen := map[string]bool{}
	var out []string
	add := func(dir string) {
		if len(out) >= maxWPRoots {
			return
		}
		real, err := h.resolve(path.Join(dir, "wp-content"))
		if err != nil || seen[real] || len(h.readDir(path.Join(dir, "wp-content"))) == 0 {
			return
		}
		seen[real] = true
		out = append(out, dir)
	}
	for _, d := range cands {
		add(d)
		for _, e := range h.readDir(d) {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && e.Name() != "wp-content" {
				add(path.Join(d, e.Name()))
			}
		}
	}
	if len(out) >= maxWPRoots {
		h.problem("WordPress installs", "were not all checked for the ExtendThemes feed backdoor (limit reached)")
	}
	return out
}

// wpFeedBackdoor reports the must-use plugin and the fake plugin the
// poisoned ExtendThemes notices install, in each WordPress install.
func (h *hostFS) wpFeedBackdoor(appDirs []string) []model.ConfigFinding {
	var out []model.ConfigFinding
	opened := 0
	for _, root := range h.wordpressRoots(appDirs) {
		mu := path.Join(root, "wp-content", "mu-plugins")
		for _, e := range h.readDir(mu) {
			if e.Type().IsRegular() && wpFeedMuPlugin.MatchString(e.Name()) {
				out = append(out, wpFeedMuPluginFinding(root, path.Join(mu, e.Name())))
			}
		}
		plugins := path.Join(root, "wp-content", "plugins")
		folders := h.readDir(plugins)
		if len(folders) > maxWPPluginFolders {
			h.problem(plugins, "has more than 2000 entries; the first were checked for the ExtendThemes fake plugin")
			folders = folders[:maxWPPluginFolders]
		}
		for _, f := range folders {
			var files []string
			dir := plugins
			if f.IsDir() {
				dir = path.Join(plugins, f.Name())
				for _, e := range h.readDir(dir) {
					if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".php") {
						files = append(files, e.Name())
					}
				}
				sort.Strings(files)
				if len(files) > maxWPPluginPHPEach {
					files = files[:maxWPPluginPHPEach]
				}
			} else if f.Type().IsRegular() && strings.HasSuffix(f.Name(), ".php") {
				files = []string{f.Name()}
			}
			for _, name := range files {
				if opened >= maxWPPluginHeaders {
					h.problem(plugins, "was not fully checked for the ExtendThemes fake plugin (file limit reached)")
					return out
				}
				opened++
				p := path.Join(dir, name)
				data, err := h.read(p, wpHeaderBytes)
				if err != nil || data == nil {
					continue
				}
				if len(data) > wpHeaderBytes {
					data = data[:wpHeaderBytes]
				}
				if wpFakePluginHeader.Match([]byte(strings.ReplaceAll(string(data), "\r", "\n"))) {
					out = append(out, wpFakePluginFinding(root, p))
					break
				}
			}
		}
	}
	return out
}

func wpFeedMuPluginFinding(root, p string) model.ConfigFinding {
	why := path.Base(p) + " is a must-use plugin with the name the poisoned ExtendThemes notification feeds write " +
		"(December 2026: Kubio, Colibri, Mesmerize, Materialis, One Page Express, SiteLeads, iConvert). WordPress runs " +
		"must-use plugins on every request and they cannot be turned off in the dashboard. This one hides an " +
		"administrator account the attack created from the Users list and from Wordfence."
	fix := "Treat the site at " + root + " as compromised: delete " + p + " and the \"WP Object Cache Extension\" plugin, " +
		"then remove administrator accounts nobody on your team created (wp user list --role=administrator, which " +
		"the deleted file no longer hides), rotate every administrator password, log out all sessions, and update " +
		"the ExtendThemes plugins (Kubio 2.9.5.1 or later)."
	return finding(RuleWPFeedBackdoorMuPlugin, model.ConfigAttackTool, "WordPress backdoor from the ExtendThemes feed attack",
		"high", p, 0, path.Base(p), why, fix)
}

func wpFakePluginFinding(root, p string) model.ConfigFinding {
	why := "This plugin's header names it \"WP Object Cache Extension\", the fake plugin that the poisoned ExtendThemes " +
		"notification feeds (December 2026) install, unactivated, next to a hidden administrator account. Only the " +
		"name matches, which another plugin could share."
	fix := "If nobody on your team installed it, treat the site at " + root + " as compromised: delete the plugin, look " +
		"in wp-content/mu-plugins for class-wp-query-filter-, wp-session-handler-, class-wp-cache- or wp-core-utils- " +
		"files, remove administrator accounts nobody created, and rotate administrator passwords. If it is yours, " +
		"dismiss this finding with a note."
	return finding(RuleWPFeedBackdoorFakePluginName, model.ConfigAttackTool, "WordPress plugin named like the ExtendThemes attack's fake plugin",
		"medium", p, 0, "Plugin Name: WP Object Cache Extension", why, fix)
}
