package apps

import (
	"context"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// openMage20 is the version code of OpenMage 20.x's app/Mage.php
// (as in v20.19.1): two release arrays, picked by the branch's major
// number.
func openMage20(major, minor, patch, branch string) string {
	return `<?php
/**
 * @category   Mage
 * @package    Mage_Core
 */
final class Mage
{
    public static function getVersion()
    {
        $i = self::getVersionInfo();
        return trim("{$i['major']}.{$i['minor']}.{$i['revision']}" . ($i['patch'] != '' ? ".{$i['patch']}" : ''), '.-');
    }

    public static function getOpenMageVersionInfo(): array
    {
        /**
         * This code construct is to make merging for forward porting of changes easier.
         */
        if (self::getOpenMageMajorVersion() === 20) {
            return [
                'major'     => '` + major + `',
                'minor'     => '` + minor + `',
                'patch'     => '` + patch + `',
                'stability' => '', // beta,alpha,rc
                'number'    => '', // 1,2,3,0.3.7,x.7.z.92 @see https://semver.org/#spec-item-9
            ];
        }

        return [
            'major'     => '19',
            'minor'     => '5',
            'patch'     => '3',
            'stability' => '', // beta,alpha,rc
            'number'    => '', // 1,2,3,0.3.7,x.7.z.92 @see https://semver.org/#spec-item-9
        ];
    }

    /**
     * @return int<19,20>
     */
    public static function getOpenMageMajorVersion(): int
    {
        return ` + branch + `;
    }
}
`
}

// openMage21 is the version code of OpenMage 21.x's app/Mage.php (as in
// v21.0.0-beta6): one release array.
func openMage21(stability string) string {
	return `<?php
final class Mage
{
    public static function getOpenMageVersionInfo(): array
    {
        return [
            'major'     => '21',
            'minor'     => '0',
            'patch'     => '0',
            'stability' => '` + stability + `', // beta,alpha,rc
            'number'    => '', // 1,2,3,0.3.7,x.7.z.92 @see https://semver.org/#spec-item-9
        ];
    }

    public static function getOpenMageMajorVersion(): int
    {
        return 21;
    }
}
`
}

func TestParseOpenMageVersion(t *testing.T) {
	for _, c := range []struct {
		name, php, want string
		openMage        bool
	}{
		{"20.x", openMage20("20", "19", "1", "20"), "20.19.1", true},
		{"20.x on its 19 branch", openMage20("20", "19", "1", "19"), "19.5.3", true},
		{"21 beta", openMage21("beta6"), "21.0.0-beta6", true},
		{"21 release", openMage21(""), "21.0.0", true},
		// OpenMage's function, but no release this reader can trust.
		{"no branch function", strings.Replace(openMage20("20", "19", "1", "20"), "getOpenMageMajorVersion(): int", "otherFunction(): int", 1), "", true},
		{"branch matches no array", openMage20("20", "19", "1", "18"), "", true},
		{"computed version", strings.Replace(openMage21(""), "'21'", "self::MAJOR", 1), "", true},
		{"odd stability", openMage21("nightly"), "", true},
		// Magento 1 itself and other PHP files are not OpenMage.
		{"Magento 1", "<?php\nfinal class Mage {\n public static function getVersionInfo() {\n  return ['major' => '1', 'minor' => '9', 'revision' => '4', 'patch' => '5', 'stability' => ''];\n }\n}\n", "", false},
		{"empty", "", "", false},
	} {
		got, ok := parseOpenMageVersion([]byte(c.php))
		if got != c.want || ok != c.openMage {
			t.Errorf("%s: %q %v, want %q %v", c.name, got, ok, c.want, c.openMage)
		}
	}
}

// An OpenMage store deployed from its own repository reports its release
// from app/Mage.php as pkg:composer/openmage/magento-lts, so the Packagist
// advisories for OpenMage match it.
func TestOpenMageRelease(t *testing.T) {
	tr := newTree(t)
	tr.file("var/www/shop/composer.json", `{"name":"openmage/magento-lts","description":"A fork of Magento-1"}`)
	tr.file("var/www/shop/index.php", "<?php require 'app/Mage.php';")
	tr.file("var/www/shop/app/Mage.php", openMage20("20", "19", "1", "20"))
	tr.file("var/www/beta/composer.json", `{"name":"openmage/magento-lts"}`)
	tr.file("var/www/beta/app/Mage.php", openMage21("beta6"))
	s := &Scanner{Root: tr.root}
	for dir, want := range map[string]string{"/var/www/shop": "20.19.1", "/var/www/beta": "21.0.0-beta6"} {
		a := s.ScanApp(context.Background(), dir)
		o, ok := purls(a.Observations)["pkg:composer/openmage/magento-lts@"+want]
		if !ok {
			t.Fatalf("%s: OpenMage %s missing from %v", dir, want, keys(purls(a.Observations)))
		}
		if o.Version != want || o.Location != dir+"/app/Mage.php" || o.Confidence != model.ConfidenceConfirmed ||
			o.Direct == nil || !*o.Direct || o.Evidence["kind"] != KindCMS || o.Evidence["product"] != "OpenMage" ||
			o.Evidence["source"] != "version-file" {
			t.Errorf("%s: %+v", dir, o)
		}
		validate(t, a)
	}
}

// A project that requires OpenMage through Composer reports it from
// vendor/composer/installed.json only; a Mage.php whose release cannot be
// read is coverage, never a release; a linked Mage.php or one an OS
// package installed is not read.
func TestOpenMageNotRead(t *testing.T) {
	tr := newTree(t)
	tr.file("srv/project/composer.json", `{"name":"acme/shop","require":{"openmage/magento-lts":"^20.19"}}`)
	tr.file("srv/project/vendor/composer/installed.json", `{"packages":[{"name":"openmage/magento-lts","version":"v20.19.4"}]}`)
	tr.file("srv/project/app/Mage.php", openMage20("20", "19", "1", "20"))
	tr.file("srv/odd/composer.json", `{"name":"openmage/magento-lts"}`)
	tr.file("srv/odd/app/Mage.php", openMage20("20", "19", "1", "18"))
	tr.file("secret/app/Mage.php", openMage20("20", "1", "0", "20"))
	tr.file("srv/linked/composer.json", `{"name":"openmage/magento-lts"}`)
	tr.link("srv/linked/app/Mage.php", tr.root+"/secret/app/Mage.php")
	tr.file("usr/share/openmage/composer.json", `{"name":"openmage/magento-lts"}`)
	tr.file("usr/share/openmage/app/Mage.php", openMage20("20", "2", "0", "20"))
	s := &Scanner{Root: tr.root, Owned: func(p string) bool { return strings.HasPrefix(p, "/usr/share/openmage/") }}

	var om []string
	for p := range purls(s.ScanApp(context.Background(), "/srv/project").Observations) {
		if strings.HasPrefix(p, "pkg:composer/openmage/magento-lts@") {
			om = append(om, p)
		}
	}
	if len(om) != 1 || om[0] != "pkg:composer/openmage/magento-lts@20.19.4" {
		t.Errorf("project requiring OpenMage: %v, want only the installed 20.19.4", om)
	}

	a := s.ScanApp(context.Background(), "/srv/odd")
	for p := range purls(a.Observations) {
		if strings.HasPrefix(p, "pkg:composer/openmage/") {
			t.Errorf("unknown release reported as %s", p)
		}
	}
	found := false
	for _, c := range a.Coverage {
		if c.Scope == OpenMageScope+"/srv/odd/app/Mage.php" && c.Status == "failed" && strings.Contains(c.Reason, "not known") {
			found = true
		}
	}
	if !found {
		t.Errorf("no coverage for the unreadable release: %+v", a.Coverage)
	}

	for _, dir := range []string{"/srv/linked", "/usr/share/openmage"} {
		for p := range purls(s.ScanApp(context.Background(), dir).Observations) {
			if strings.HasPrefix(p, "pkg:composer/openmage/") {
				t.Errorf("%s: reported %s", dir, p)
			}
		}
	}
}
