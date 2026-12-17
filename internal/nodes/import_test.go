// SPDX-License-Identifier: AGPL-3.0-or-later

package nodes

import (
	"archive/zip"
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
)

func TestParseCSV(t *testing.T) {
	csv := "\xef\xbb\xbfHostname,Port,Tags,Description\n" +
		"10.0.0.5,,prod;web,first\n" +
		"\n" +
		"web-02.example.com,9000,\"prod, db\",\n" +
		"https://10.0.0.7:8443,,,\n" +
		"http://bad,,,\n"
	rows, err := ParseImportFile("servers.csv", []byte(csv))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("want 4 rows, got %d: %+v", len(rows), rows)
	}
	want := []struct{ name, url string }{
		{"10-0-0-5", "https://10.0.0.5:8989"},
		{"web-02", "https://web-02.example.com:9000"},
		{"10-0-0-7", "https://10.0.0.7:8443"},
	}
	for i, w := range want {
		if rows[i].Name != w.name || rows[i].URL != w.url || rows[i].Error != "" {
			t.Errorf("row %d = %+v, want %v", i, rows[i], w)
		}
	}
	if strings.Join(rows[1].Tags, ",") != "prod,db" || rows[0].Notes != "first" {
		t.Errorf("tags/notes: %+v %+v", rows[0], rows[1])
	}
	if rows[3].Error == "" || rows[3].Line != 6 {
		t.Errorf("http row should error on line 6: %+v", rows[3])
	}
}

func TestParseSemicolonCSVAndMissingHeader(t *testing.T) {
	rows, err := ParseImportFile("x.csv", []byte("name;ip\nalpha;10.1.1.1\n"))
	if err != nil || len(rows) != 1 || rows[0].Name != "alpha" || rows[0].URL != "https://10.1.1.1:8989" {
		t.Fatalf("semicolon CSV: %v %+v", err, rows)
	}
	if _, err := ParseImportFile("x.csv", []byte("10.0.0.1\n10.0.0.2\n")); err == nil {
		t.Fatal("file without header should be rejected")
	}
	if _, err := ParseImportFile("x.xls", []byte("junk")); err == nil || !strings.Contains(err.Error(), ".xlsx") {
		t.Fatalf("xls should be refused with advice: %v", err)
	}
}

func TestParseXLSX(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files := map[string]string{
		"xl/workbook.xml":            `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Servers" sheetId="1" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Target="worksheets/sheet1.xml" Type="x"/></Relationships>`,
		"xl/sharedStrings.xml":       `<sst><si><t>Name</t></si><si><t>Address</t></si><si><t>db-01</t></si><si><r><t>10.0.0.</t></r><r><t>9</t></r></si></sst>`,
		"xl/worksheets/sheet1.xml": `<worksheet><sheetData>
			<row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="s"><v>1</v></c></row>
			<row r="3"><c r="A3" t="s"><v>2</v></c><c r="C3" t="s"><v>3</v></c></row>
			<row r="4"><c r="C4" t="inlineStr"><is><t>10.0.0.10:8000</t></is></c></row>
		</sheetData></worksheet>`,
	}
	for name, body := range files {
		w, _ := zw.Create(name)
		w.Write([]byte(body))
	}
	zw.Close()
	rows, err := ParseImportFile("Servers.XLSX", buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Name != "db-01" || rows[0].URL != "https://10.0.0.9:8989" || rows[0].Line != 3 {
		t.Fatalf("xlsx rows: %+v", rows)
	}
	if rows[1].URL != "https://10.0.0.10:8000" || rows[1].Name != "10-0-0-10" {
		t.Fatalf("inline string row: %+v", rows[1])
	}
}

func TestExpandTargets(t *testing.T) {
	a, err := ExpandTargets("10.0.0.0/30, 10.0.1.5 10.0.2.1-10.0.2.3")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range a {
		got = append(got, x.String())
	}
	if strings.Join(got, " ") != "10.0.0.1 10.0.0.2 10.0.1.5 10.0.2.1 10.0.2.2 10.0.2.3" {
		t.Fatalf("got %v", got)
	}
	if a, err := ExpandTargets("10.0.0.0/22"); err != nil || len(a) != 1022 {
		t.Fatalf("/22: %d %v", len(a), err)
	}
	if _, err := ExpandTargets("10.0.0.0/21"); err == nil {
		t.Fatal("/21 should be refused")
	}
	if _, err := ExpandTargets("fe80::1"); err == nil {
		t.Fatal("IPv6 should be refused")
	}
}

func TestUniqueNames(t *testing.T) {
	cs := []Candidate{
		{ImportRow: ImportRow{Name: "localhost", URL: "https://127.0.0.1:8990"}},
		{ImportRow: ImportRow{Name: "localhost", URL: "https://127.0.0.1:8989"}},
		{ImportRow: ImportRow{Name: "web", URL: "https://10.0.0.1:8989"}},
	}
	uniqueNames(cs)
	got := []string{cs[0].Name, cs[1].Name, cs[2].Name}
	if strings.Join(got, ",") != "web,localhost-8989,localhost-8990" {
		t.Fatalf("got %v", got)
	}
}

func TestCertHostname(t *testing.T) {
	cases := []struct {
		cn   string
		dns  []string
		want string
	}{
		{"web-01", []string{"web-01", "localhost"}, "web-01"},
		{"", []string{"localhost", "db01.example.lan"}, "db01.example.lan"},
		{"localhost", []string{"localhost"}, ""},
		{"10.0.0.5", nil, ""},
		{"*.example.com", []string{"api.example.com"}, "api.example.com"},
	}
	for _, c := range cases {
		cert := &x509.Certificate{Subject: pkix.Name{CommonName: c.cn}, DNSNames: c.dns}
		if got := certHostname(cert); got != c.want {
			t.Errorf("certHostname(%q,%v) = %q, want %q", c.cn, c.dns, got, c.want)
		}
	}
	if got := SuggestName("db01.example.lan"); got != "db01" {
		t.Errorf("SuggestName = %q", got)
	}
	if got := ipName("https://10.0.0.5:8989"); got != "10-0-0-5" {
		t.Errorf("ipName = %q", got)
	}
	if got := ipName("https://web-01:8989"); got != "" {
		t.Errorf("ipName(host) = %q", got)
	}
}
