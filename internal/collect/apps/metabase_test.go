package apps

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// metabaseProps is version.properties as Metabase's build writes it at the
// root of metabase.jar (0.63.5's: tag, hash, date).
func metabaseProps(tag string) []byte {
	return []byte("tag=" + tag + "\nhash=1dca717\ndate=2026-08-05\n")
}

// A Metabase jar is found wherever the walk reaches a directory holding
// metabase.jar (the official image's /app, /opt/metabase on a host), and
// its release is the tag in version.properties, open-source 0.x and
// Enterprise 1.x alike. A jar whose release cannot be read is coverage,
// never a release; a link is not followed; a jar directly in /opt does not
// make /opt an application.
func TestMetabaseRelease(t *testing.T) {
	tr := newTree(t)
	tr.file("app/metabase.jar", string(zipOf(t, map[string][]byte{
		"META-INF/MANIFEST.MF": []byte("Main-Class: metabase.core.bootstrap\n"),
		"version.properties":   metabaseProps("v0.63.4"),
		"metabase/core.clj":    []byte("(ns metabase.core)"),
	})))
	tr.file("app/run_metabase.sh", "#!/bin/bash\n")
	tr.file("opt/metabase/metabase.jar", string(zipOf(t, map[string][]byte{"version.properties": metabaseProps("v1.62.8")})))
	tr.file("srv/bi/metabase.jar", string(zipOf(t, map[string][]byte{"version.properties": metabaseProps("vUNKNOWN")})))
	tr.file("opt/nover/metabase.jar", string(zipOf(t, map[string][]byte{"metabase/version.properties": metabaseProps("v0.63.4")})))
	tr.file("home/bi/metabase/metabase.jar", "PK not a zip")
	tr.file("srv/real/metabase.jar", string(zipOf(t, map[string][]byte{"version.properties": metabaseProps("v0.58.1")})))
	tr.link("opt/linked/metabase.jar", tr.root+"/srv/real/metabase.jar")
	tr.file("opt/metabase.jar", string(zipOf(t, map[string][]byte{"version.properties": metabaseProps("v0.60.2")})))

	s := &Scanner{Root: tr.root}
	found := s.Discover()
	for _, want := range []string{"/app", "/opt/metabase", "/srv/bi", "/opt/nover", "/home/bi/metabase"} {
		if !slices.Contains(found, want) {
			t.Errorf("%s not discovered: %v", want, found)
		}
	}
	for _, not := range []string{"/opt", "/opt/linked"} {
		if slices.Contains(found, not) {
			t.Errorf("%s discovered as Metabase: %v", not, found)
		}
	}

	for dir, c := range map[string]struct{ version, loc string }{
		"/app":          {"0.63.4", "/app/metabase.jar"},
		"/opt/metabase": {"1.62.8", "/opt/metabase/metabase.jar"},
	} {
		a := s.ScanApp(context.Background(), dir)
		validate(t, a)
		o := findPurl(a, "pkg:generic/metabase@")
		if o == nil {
			t.Fatalf("%s: no Metabase: %+v %+v", dir, a.Observations, a.Coverage)
		}
		if o.Purl != "pkg:generic/metabase@"+c.version || o.Version != c.version || o.Location != c.loc || o.Confidence != model.ConfidenceConfirmed ||
			o.Evidence["kind"] != KindJavaWebapp || o.Evidence["product"] != "Metabase" || o.Evidence["source"] != "version-file" ||
			o.Evidence["archive_path"] != "version.properties" {
			t.Errorf("%s: %+v", dir, *o)
		}
		for _, cov := range a.Coverage {
			if strings.HasPrefix(cov.Scope, MetabaseScope) {
				t.Errorf("%s: coverage beside a release: %+v", dir, cov)
			}
		}
	}

	for dir, why := range map[string]string{
		"/srv/bi":           `the tag "vUNKNOWN" is not a release`,
		"/opt/nover":        "no version.properties",
		"/home/bi/metabase": "not a readable zip archive",
	} {
		a := s.ScanApp(context.Background(), dir)
		validate(t, a)
		if o := findPurl(a, "pkg:generic/metabase"); o != nil {
			t.Errorf("%s: unreadable release reported as %s", dir, o.Purl)
		}
		var cov *model.CoverageItem
		for i := range a.Coverage {
			if a.Coverage[i].Scope == MetabaseScope+dir+"/metabase.jar" {
				cov = &a.Coverage[i]
			}
		}
		if cov == nil || cov.Status != "failed" || !strings.Contains(cov.Reason, why) {
			t.Errorf("%s: want failed coverage saying %q: %+v", dir, why, a.Coverage)
		}
	}
}

func TestParseMetabaseVersion(t *testing.T) {
	for in, want := range map[string]string{
		"tag=v0.63.5\nhash=1dca717\n":   "0.63.5",
		"tag=v1.62.8\n":                 "1.62.8",
		"tag=v0.46.6.1\n":               "0.46.6.1",
		"tag = v0.58.24\n":              "0.58.24",
		"# build\ntag=0.61.10\n":        "0.61.10",
		"tag=v0.64.0-RC1\n":             "",
		"tag=vUNKNOWN\n":                "",
		"tag=\n":                        "",
		"hash=1dca717\n":                "",
		"tag=v0.63\n":                   "",
		"tag=v0.63.5\ntag=v0.63.5-x\n":  "",
		"version=v0.63.5\nbranch=x\n":   "",
		"tag=v0.63.5 ; injected=1\n":    "",
		"tag=v0.63.5\n\x00\xff garbage": "0.63.5",
	} {
		got, err := parseMetabaseVersion([]byte(in))
		if got != want || (want == "") != (err != nil) {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
}

// The jar's central directory is streamed: a zip64 archive with more
// entries than archive/zip is allowed to hold in memory here is read, with
// the entry last; the entry bound, the size bound, stored entries and the
// checksum hold.
func TestZipRootEntry(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := range 70_000 {
		if _, err := zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("metabase/f%05d.class", i), Method: zip.Store}); err != nil {
			t.Fatal(err)
		}
	}
	w, err := zw.Create("version.properties")
	if err != nil {
		t.Fatal(err)
	}
	w.Write(metabaseProps("v0.63.4"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	big := buf.Bytes()
	r := bytes.NewReader(big)
	data, err := zipRootEntry(r, int64(len(big)), "version.properties", maxMetabaseEntries, maxPropertiesSize)
	if err != nil || !bytes.Equal(data, metabaseProps("v0.63.4")) {
		t.Fatalf("zip64: %q, %v", data, err)
	}
	if _, err := zipRootEntry(r, int64(len(big)), "version.properties", 50_000, maxPropertiesSize); err == nil || !strings.Contains(err.Error(), "more than 50000 entries") {
		t.Errorf("entry bound: %v", err)
	}
	if _, err := zipRootEntry(r, int64(len(big)), "version.properties", maxMetabaseEntries, 16); err == nil || !strings.Contains(err.Error(), "larger than 16 bytes") {
		t.Errorf("size bound: %v", err)
	}

	// A stored entry, read as is; the same entry with a byte changed fails
	// its checksum.
	buf.Reset()
	zw = zip.NewWriter(&buf)
	w, _ = zw.CreateHeader(&zip.FileHeader{Name: "version.properties", Method: zip.Store})
	w.Write(metabaseProps("v0.62.8"))
	zw.Close()
	stored := bytes.Clone(buf.Bytes())
	if data, err := zipRootEntry(bytes.NewReader(stored), int64(len(stored)), "version.properties", 10, maxPropertiesSize); err != nil || !bytes.Equal(data, metabaseProps("v0.62.8")) {
		t.Errorf("stored: %q, %v", data, err)
	}
	i := bytes.Index(stored, []byte("v0.62.8"))
	stored[i+1] = '9'
	if _, err := zipRootEntry(bytes.NewReader(stored), int64(len(stored)), "version.properties", 10, maxPropertiesSize); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("checksum: %v", err)
	}

	// A bomb: a deflated entry larger than its header claims is cut at the
	// limit.
	buf.Reset()
	zw = zip.NewWriter(&buf)
	w, _ = zw.Create("version.properties")
	w.Write(bytes.Repeat([]byte("a"), 1<<20))
	zw.Close()
	bomb := bytes.Clone(buf.Bytes())
	cd := bytes.LastIndex(bomb, []byte("PK\x01\x02"))
	copy(bomb[cd+24:cd+28], []byte{10, 0, 0, 0}) // uncompressed size: 10
	if _, err := zipRootEntry(bytes.NewReader(bomb), int64(len(bomb)), "version.properties", 10, maxPropertiesSize); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("bomb: %v", err)
	}

	for _, junk := range [][]byte{nil, []byte("PK"), bytes.Repeat([]byte{0}, 100), big[:len(big)/2]} {
		if _, err := zipRootEntry(bytes.NewReader(junk), int64(len(junk)), "version.properties", maxMetabaseEntries, maxPropertiesSize); err == nil {
			t.Errorf("read %d bytes of junk", len(junk))
		}
	}
}
