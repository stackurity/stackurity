package confcheck

import (
	"bytes"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// PHP planted where WordPress never puts it (WP Rocket CVE-2026-125812).
// WP Rocket before 3.24.2 (fixed 19 Nov 2026) lets an unauthenticated
// attacker write and run PHP when LazyLoad for CSS background images or
// Host Fonts Locally is on. Exploitation began on 25 Nov 2026, and on 23 Dec
// a campaign used it to rewrite links in thousands of posts. Patchstack says
// updating does not remove files already planted, and names wp-media-*.php
// in wp-content/wp-rocket-config/, wp-content/uploads/ and wp-content/.
// Other upload flaws leave their web shells in wp-content/uploads too:
// WordPress stores only media there and never a PHP file of its own.
//
// Two rules, for each WordPress install wordpressRoots finds:
//
//   - wp-uploads-php: a PHP file (.php, .phtml, .phar, .php3 to .php8,
//     .pht) anywhere under wp-content/uploads, down to wpUploadsDepth
//     folders. A file that runs nothing is left out: one of at most
//     wpPHPHeadBytes holding only PHP comments (the "Silence is golden"
//     index.php some plugins and backup tools leave), or one whose first
//     statement is exit or die (the guard Sucuri and others put in front
//     of the data they keep in .php files).
//   - wp-rocket-planted-php: a wp-media-*.php file directly in wp-content
//     or in wp-content/wp-rocket-config (high), and any other PHP file in
//     wp-rocket-config that is not a WP Rocket config (medium). WP Rocket
//     names its configs <host><path>.php and writes $rocket_cookie_hash
//     into each (inc/functions/files.php, get_rocket_config_file), so a
//     file without that line is not one.
//
// Only directory listings and the first wpPHPHeadBytes of the PHP files
// found there are read, never run. Links are not followed below uploads.
// Whether the web server runs PHP from uploads is not checked.

// Planted PHP rules.
const (
	// RuleWPUploadsPHP: a PHP file in a WordPress site's uploads folder.
	RuleWPUploadsPHP = "wp-uploads-php"
	// RuleWPRocketPlantedPHP: a PHP file where the WP Rocket attack writes
	// them that WP Rocket did not write.
	RuleWPRocketPlantedPHP = "wp-rocket-planted-php"
)

// WPPlantedPHPDoc is the how-to every finding of these rules links to.
const WPPlantedPHPDoc = "https://stackurity.ai/docs/config-checks#php-planted-in-wordpress"

// Bounds of one host's look.
const (
	wpUploadsDepth    = 8     // folders below wp-content/uploads (uploads/2026/12 is 2)
	maxWPUploadDirs   = 20000 // upload folders listed per host
	maxWPPlantedFound = 200   // findings per host
	maxWPPHPReads     = 2000  // PHP files opened per host
	wpPHPHeadBytes    = 4 << 10
)

// wpPHPFile is a name the web server's PHP handler usually runs.
var wpPHPFile = regexp.MustCompile(`(?i)\.(php[345678]?|phtml|phar|pht)$`)

// wpMediaPlanted is the file name the WP Rocket attack writes.
var wpMediaPlanted = regexp.MustCompile(`(?i)^wp-media-.*\.php$`)

// wpRocketConfigLine is in every config WP Rocket writes.
var wpRocketConfigLine = []byte("$rocket_cookie_hash = '")

// phpComment and phpExitGuard read the start of a PHP file.
var (
	// A comment: //, # (not #[, a PHP 8 attribute) or /* */.
	phpComment = regexp.MustCompile(`(?s)^(?:\s+|//[^\n]*|#(?:[^\[\n][^\n]*)?(?:\n|$)|/\*.*?\*/)`)
	// exit or die with no argument, a number or a plain string: an
	// expression argument would run first.
	phpExitGuard = regexp.MustCompile(`(?i)^(?:exit|die)\s*(?:\(\s*(?:\d{1,3}|'[^'\\]{0,64}'|"[^"\\$]{0,64}")?\s*\))?\s*(?:;|\?>)`)
)

// phpRunsNothing reports whether the head of a PHP file runs nothing: only
// comments (when the whole file was read), or exit or die first.
func phpRunsNothing(head []byte, whole bool) bool {
	s := bytes.TrimPrefix(head, []byte("\xef\xbb\xbf"))
	s = bytes.TrimLeft(s, " \t\r\n")
	if len(s) == 0 {
		return whole
	}
	if !bytes.HasPrefix(bytes.ToLower(s), []byte("<?php")) {
		// Text with no PHP tag is printed, not run; a short tag is code.
		return whole && !bytes.Contains(s, []byte("<?"))
	}
	s = s[len("<?php"):]
	for {
		m := phpComment.Find(s)
		if m == nil {
			break
		}
		s = s[len(m):]
	}
	if len(s) == 0 || bytes.HasPrefix(s, []byte("?>")) && whole && !bytes.Contains(s[2:], []byte("<?")) {
		return whole
	}
	return phpExitGuard.Match(s)
}

// wpPlantedPHP reports the PHP files planted in each WordPress install's
// uploads folder, in wp-content and in WP Rocket's config folder.
func (h *hostFS) wpPlantedPHP(appDirs []string) []model.ConfigFinding {
	var out []model.ConfigFinding
	listed, reads := 0, 0
	unread := false // a PHP file was reported without being read
	// head reads the start of a PHP file within the host's read budget;
	// ok is false when it was not read.
	head := func(p string) (data []byte, whole, ok bool) {
		if reads >= maxWPPHPReads {
			unread = true
			return nil, false, false
		}
		reads++
		data, whole, err := h.readHead(p, wpPHPHeadBytes)
		return data, whole, err == nil
	}
	// limit stops the look when the host's bound on folders or findings is
	// reached, in any of the folders read: files sprayed into wp-content
	// must not fill the host's list and push every other finding out.
	limit := func() []model.ConfigFinding {
		h.problem("WordPress uploads", "were not all checked for planted PHP files (limit reached)")
		return out
	}
	for _, root := range h.wordpressRoots(appDirs) {
		content := path.Join(root, "wp-content")
		// The site's WP Rocket release, read only for a site with a finding.
		noted, rocket := false, ""
		note := func() string {
			if !noted {
				noted, rocket = true, h.wpRocketNote(content)
			}
			return rocket
		}
		for _, e := range h.readDir(content) {
			if e.Type().IsRegular() && wpMediaPlanted.MatchString(e.Name()) {
				if len(out) >= maxWPPlantedFound {
					return limit()
				}
				out = append(out, wpRocketPlantedFinding(root, path.Join(content, e.Name()), "high", note()))
			}
		}
		config := path.Join(content, "wp-rocket-config")
		for _, e := range h.readDir(config) {
			if !e.Type().IsRegular() || !wpPHPFile.MatchString(e.Name()) {
				continue
			}
			p := path.Join(config, e.Name())
			data, whole, ok := head(p)
			severity := ""
			switch {
			case ok && bytes.Contains(data, wpRocketConfigLine):
				// WP Rocket's own config.
			case wpMediaPlanted.MatchString(e.Name()):
				severity = "high"
			case !ok || !phpRunsNothing(data, whole):
				severity = "medium"
			}
			if severity == "" {
				continue
			}
			if len(out) >= maxWPPlantedFound {
				return limit()
			}
			out = append(out, wpRocketPlantedFinding(root, p, severity, note()))
		}
		// Uploads, breadth first. Links are not followed: a DirEntry that
		// is a link is not a directory.
		type dir struct {
			p     string
			depth int
		}
		queue := []dir{{path.Join(content, "uploads"), 0}}
		for len(queue) > 0 {
			if listed >= maxWPUploadDirs {
				return limit()
			}
			d := queue[0]
			queue = queue[1:]
			listed++
			for _, e := range h.readDir(d.p) {
				p := path.Join(d.p, e.Name())
				if e.IsDir() {
					if d.depth < wpUploadsDepth {
						queue = append(queue, dir{p, d.depth + 1})
					}
					continue
				}
				if !e.Type().IsRegular() || !wpPHPFile.MatchString(e.Name()) {
					continue
				}
				if data, whole, ok := head(p); ok && phpRunsNothing(data, whole) {
					continue
				}
				if len(out) >= maxWPPlantedFound {
					return limit()
				}
				out = append(out, wpUploadsPHPFinding(root, p, note()))
			}
		}
	}
	if unread {
		h.problem("WordPress uploads", "had more PHP files than were read; those not read are reported")
	}
	return out
}

func wpUploadsPHPFinding(root, p, rocket string) model.ConfigFinding {
	name := path.Base(p)
	why := name + " is a PHP file in the WordPress uploads folder, where WordPress keeps only media and never a PHP file " +
		"of its own. Upload flaws such as WP Rocket's CVE-2026-125812 (exploited since November 2026) leave web shells " +
		"there, and updating the plugin does not remove them."
	if wpMediaPlanted.MatchString(name) {
		why += " Its wp-media- name is the one the WP Rocket attack writes."
	}
	why += rocket
	fix := "If nobody on your team put it there, treat the site at " + root + " as compromised: delete " + p + ", look for " +
		"other PHP files under wp-content/uploads and administrator accounts nobody created, rotate administrator " +
		"passwords, update WP Rocket to 3.24.2 or later, and stop the web server running PHP from uploads. If a plugin " +
		"you use keeps it there, dismiss this finding with a note."
	return finding(RuleWPUploadsPHP, model.ConfigAttackTool, "PHP file in a WordPress uploads folder", "high", p, 0,
		name, why, fix)
}

func wpRocketPlantedFinding(root, p, severity, rocket string) model.ConfigFinding {
	name := path.Base(p)
	why := name + " is not a configuration WP Rocket wrote (WP Rocket names them after the site's host and sets " +
		"$rocket_cookie_hash in each). WP Rocket before 3.24.2 lets an unauthenticated attacker write and run PHP " +
		"(CVE-2026-125812, exploited since November 2026), and updating does not remove what was planted."
	if wpMediaPlanted.MatchString(name) {
		why = name + " has the wp-media- name the WP Rocket attack writes into wp-content and wp-content/wp-rocket-config " +
			"(CVE-2026-125812: unauthenticated PHP upload in WP Rocket before 3.24.2, exploited since November 2026). " +
			"Updating WP Rocket does not remove it."
	}
	why += rocket
	fix := "Treat the site at " + root + " as compromised: delete " + p + ", look for PHP files under wp-content/uploads " +
		"and administrator accounts nobody created, rotate administrator passwords, and update WP Rocket to 3.24.2 or " +
		"later. If the file is yours, dismiss this finding with a note."
	return finding(RuleWPRocketPlantedPHP, model.ConfigAttackTool, "PHP file planted where the WP Rocket attack writes them",
		severity, p, 0, name, why, fix)
}

// WP Rocket's main file and the release that fixes CVE-2026-125812.
const (
	wpRocketMain  = "plugins/wp-rocket/wp-rocket.php"
	wpRocketFixed = "3.24.2"
)

var (
	// The main file defines WP_ROCKET_VERSION and repeats it in the plugin
	// header ("Version: 3.24.1").
	wpRocketDefine = regexp.MustCompile(`define\(\s*'WP_ROCKET_VERSION'\s*,\s*'([^'\n]{0,32})'\s*\)`)
	wpRocketHeader = regexp.MustCompile(`(?mi)^[ \t/*#@]*Version:[ \t]*(\S{1,32})`)
	wpRocketRel    = regexp.MustCompile(`^\d{1,4}(?:\.\d{1,4}){1,3}$`)
)

// wpRocketNote says which WP Rocket release the site at content
// (its wp-content folder) runs and whether it has the CVE-2026-125812 fix,
// for the text of a planted-PHP finding. It is "" when WP Rocket is not
// installed there, and says so when its release cannot be read: an unread
// release is never presented as fixed.
func (h *hostFS) wpRocketNote(content string) string {
	data, _, err := h.readHead(path.Join(content, wpRocketMain), wpHeaderBytes)
	if err != nil {
		return " WP Rocket's release on this site could not be read."
	}
	if data == nil {
		return "" // not installed
	}
	v := ""
	if m := wpRocketDefine.FindSubmatch(data); m != nil {
		v = string(m[1])
	} else if m := wpRocketHeader.FindSubmatch(data); m != nil {
		v = string(m[1])
	}
	if !wpRocketRel.MatchString(v) {
		return " WP Rocket is installed on this site, but its release could not be read from " + wpRocketMain + "."
	}
	if dottedLess(v, wpRocketFixed) {
		return " WP Rocket " + v + " is installed on this site, before " + wpRocketFixed +
			": it is still open to CVE-2026-125812, so update it first or the files come back."
	}
	return " WP Rocket " + v + " is installed on this site and has the fix (" + wpRocketFixed +
		" or later); the file may have been planted before the update."
}

// dottedLess compares two releases of dotted numbers (wpRocketRel), a
// missing part counting as 0.
func dottedLess(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		x, y := 0, 0
		if i < len(as) {
			x, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			y, _ = strconv.Atoi(bs[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}
