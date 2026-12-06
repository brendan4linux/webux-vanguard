// SPDX-License-Identifier: AGPL-3.0-or-later

package nodes

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// DefaultWebuxPort is used when an imported address has no port.
const DefaultWebuxPort = "8989"

// MaxImportRows caps one import so a bad file can't trigger thousands of probes.
const MaxImportRows = 1000

// ImportRow is one server parsed from a CSV/XLSX file.
type ImportRow struct {
	Line        int      `json:"line"`
	Name        string   `json:"name"`
	URL         string   `json:"url"`
	Fingerprint string   `json:"fingerprint"` // optional; if present it must match the live cert
	Tags        []string `json:"tags"`
	Notes       string   `json:"notes"`
	Error       string   `json:"error,omitempty"`
}

// Header aliases, lower-case. A file needs a header row with at least an
// address column (url / address / ip / host / hostname).
var columnAliases = map[string]string{
	"name": "name", "server": "name", "label": "name",
	"url": "url", "address": "url", "ip": "url", "ip address": "url", "host": "url", "hostname": "url", "fqdn": "url",
	"port": "port",
	"tags": "tags", "tag": "tags", "groups": "tags", "group": "tags", "environment": "tags",
	"notes": "notes", "note": "notes", "description": "notes", "comment": "notes",
	"fingerprint": "fingerprint", "sha256": "fingerprint", "sha-256": "fingerprint", "cert fingerprint": "fingerprint",
}

var tagSplit = regexp.MustCompile(`[;,|\s]+`)

// ParseImportFile reads a .csv or .xlsx file into rows. Old binary .xls
// (Excel 97-2003) isn't supported: re-save it as .xlsx or .csv.
func ParseImportFile(filename string, data []byte) ([]ImportRow, error) {
	var records [][]string
	var lines []int // file line of each record (CSV skips blank lines)
	var err error
	switch strings.ToLower(path.Ext(filename)) {
	case ".csv", ".txt":
		records, lines, err = readCSV(data)
	case ".xlsx":
		records, err = readXLSX(data)
	case ".xls":
		return nil, errors.New("old .xls files aren't supported: save the sheet as .xlsx or .csv and try again")
	default:
		return nil, errors.New("upload a .csv or .xlsx file")
	}
	if err != nil {
		return nil, err
	}
	if lines == nil {
		for i := range records {
			lines = append(lines, i+1)
		}
	}
	return rowsFromRecords(records, lines)
}

func readCSV(data []byte) ([][]string, []int, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // Excel's UTF-8 BOM
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	// Excel in many locales writes ';'-separated "CSV".
	if first, _, _ := bytes.Cut(data, []byte("\n")); bytes.Count(first, []byte(";")) > bytes.Count(first, []byte(",")) {
		r.Comma = ';'
	}
	var recs [][]string
	var lines []int
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("CSV: %w", err)
		}
		line, _ := r.FieldPos(0)
		recs, lines = append(recs, rec), append(lines, line)
		if len(recs) > MaxImportRows+50 {
			return nil, nil, fmt.Errorf("too many rows: import at most %d servers at a time", MaxImportRows)
		}
	}
	return recs, lines, nil
}

func rowsFromRecords(records [][]string, lines []int) ([]ImportRow, error) {
	// Skip leading blank lines, then the first row is the header.
	start := 0
	for start < len(records) && isBlank(records[start]) {
		start++
	}
	if start >= len(records) {
		return nil, errors.New("the file is empty")
	}
	cols := map[string]int{}
	for i, h := range records[start] {
		if field, ok := columnAliases[strings.ToLower(strings.TrimSpace(h))]; ok {
			if _, dup := cols[field]; !dup {
				cols[field] = i
			}
		}
	}
	if _, ok := cols["url"]; !ok {
		return nil, errors.New("no address column found: the first row must be a header with a column named url, address, ip or host")
	}
	get := func(rec []string, field string) string {
		if i, ok := cols[field]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}

	out := []ImportRow{}
	for li, rec := range records[start+1:] {
		if isBlank(rec) {
			continue
		}
		if len(out) >= MaxImportRows {
			return nil, fmt.Errorf("too many rows: import at most %d servers at a time", MaxImportRows)
		}
		row := ImportRow{Line: lines[start+1+li], Notes: get(rec, "notes"), Tags: []string{}}
		for _, t := range tagSplit.Split(get(rec, "tags"), -1) {
			if t != "" {
				row.Tags = append(row.Tags, strings.ToLower(t))
			}
		}
		u, host, err := NormaliseAddress(get(rec, "url"), get(rec, "port"))
		if err != nil {
			row.URL, row.Error = get(rec, "url"), err.Error()
		} else {
			row.URL = u
		}
		row.Name = get(rec, "name")
		if row.Name == "" {
			row.Name = SuggestName(host)
		}
		if fp := get(rec, "fingerprint"); fp != "" {
			n, err := NormaliseFingerprint(fp)
			if err != nil && row.Error == "" {
				row.Error = err.Error()
			}
			row.Fingerprint = n
		}
		out = append(out, row)
	}
	if len(out) == 0 {
		return nil, errors.New("no servers found below the header row")
	}
	return out, nil
}

func isBlank(rec []string) bool {
	for _, f := range rec {
		if strings.TrimSpace(f) != "" {
			return false
		}
	}
	return true
}

// NormaliseAddress turns "10.0.0.5", "web-01:8989" or "https://web-01" into
// https://host:port, adding the default Webux port when none is given.
func NormaliseAddress(addr, port string) (string, string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", "", errors.New("address is empty")
	}
	if !strings.Contains(addr, "://") {
		addr = "https://" + addr
	}
	u, err := url.Parse(addr)
	if err != nil || u.Hostname() == "" {
		return "", "", fmt.Errorf("can't read address %q", addr)
	}
	if u.Scheme != "https" {
		return "", "", errors.New("only https addresses are allowed")
	}
	p := u.Port()
	if p == "" {
		p = strings.TrimSpace(port)
	}
	if p == "" {
		p = DefaultWebuxPort
	}
	if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("invalid port %q", p)
	}
	return "https://" + net.JoinHostPort(u.Hostname(), p), u.Hostname(), nil
}

var nameClean = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// SuggestName derives a node name from a hostname or IP.
func SuggestName(host string) string {
	host = strings.TrimSuffix(host, ".")
	if ip := net.ParseIP(host); ip != nil {
		host = strings.NewReplacer(".", "-", ":", "-").Replace(ip.String())
	} else if i := strings.IndexByte(host, '.'); i > 0 {
		host = host[:i] // short hostname
	}
	host = strings.Trim(nameClean.ReplaceAllString(host, "-"), "-._")
	if len(host) > 63 {
		host = host[:63]
	}
	return host
}

// ── Minimal XLSX reader (first worksheet, values only) ──────────────────────

func readXLSX(data []byte) ([][]string, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, errors.New("not a valid .xlsx file")
	}
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		files[f.Name] = f
	}
	read := func(name string) ([]byte, error) {
		f, ok := files[name]
		if !ok {
			return nil, fmt.Errorf("xlsx: missing %s", name)
		}
		if f.UncompressedSize64 > 32<<20 {
			return nil, errors.New("xlsx: sheet too large")
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		return io.ReadAll(io.LimitReader(rc, 32<<20))
	}

	var shared []string
	if b, err := read("xl/sharedStrings.xml"); err == nil {
		var sst struct {
			SI []struct {
				T string `xml:"t"`
				R []struct {
					T string `xml:"t"`
				} `xml:"r"`
			} `xml:"si"`
		}
		if err := xml.Unmarshal(b, &sst); err != nil {
			return nil, fmt.Errorf("xlsx shared strings: %w", err)
		}
		for _, si := range sst.SI {
			s := si.T
			for _, r := range si.R {
				s += r.T
			}
			shared = append(shared, s)
		}
	}

	sheet, err := firstSheetPath(read)
	if err != nil {
		return nil, err
	}
	b, err := read(sheet)
	if err != nil {
		return nil, err
	}
	var ws struct {
		Rows []struct {
			R     int `xml:"r,attr"`
			Cells []struct {
				Ref string `xml:"r,attr"`
				T   string `xml:"t,attr"`
				V   string `xml:"v"`
				IS  struct {
					T string `xml:"t"`
				} `xml:"is"`
			} `xml:"c"`
		} `xml:"sheetData>row"`
	}
	if err := xml.Unmarshal(b, &ws); err != nil {
		return nil, fmt.Errorf("xlsx sheet: %w", err)
	}
	var out [][]string
	for _, row := range ws.Rows {
		if row.R > MaxImportRows+50 {
			return nil, fmt.Errorf("too many rows: import at most %d servers at a time", MaxImportRows)
		}
		for len(out) < row.R-1 { // keep line numbers aligned with Excel
			out = append(out, nil)
		}
		var rec []string
		for i, c := range row.Cells {
			col := i
			if c.Ref != "" {
				col = columnIndex(c.Ref)
			}
			if col > 64 {
				continue
			}
			for len(rec) <= col {
				rec = append(rec, "")
			}
			switch c.T {
			case "s":
				if n, err := strconv.Atoi(c.V); err == nil && n >= 0 && n < len(shared) {
					rec[col] = shared[n]
				}
			case "inlineStr":
				rec[col] = c.IS.T
			default:
				rec[col] = c.V
			}
		}
		out = append(out, rec)
	}
	return out, nil
}

// firstSheetPath finds the first worksheet in workbook order.
func firstSheetPath(read func(string) ([]byte, error)) (string, error) {
	wb, err := read("xl/workbook.xml")
	if err != nil {
		return "", err
	}
	var w struct {
		Sheets []struct {
			RID string `xml:"http://schemas.openxmlformats.org/officeDocument/2006/relationships id,attr"`
		} `xml:"sheets>sheet"`
	}
	if err := xml.Unmarshal(wb, &w); err != nil || len(w.Sheets) == 0 {
		return "xl/worksheets/sheet1.xml", nil
	}
	rels, err := read("xl/_rels/workbook.xml.rels")
	if err != nil {
		return "xl/worksheets/sheet1.xml", nil
	}
	var r struct {
		Rel []struct {
			ID     string `xml:"Id,attr"`
			Target string `xml:"Target,attr"`
		} `xml:"Relationship"`
	}
	if err := xml.Unmarshal(rels, &r); err != nil {
		return "xl/worksheets/sheet1.xml", nil
	}
	for _, rel := range r.Rel {
		if rel.ID == w.Sheets[0].RID {
			t := strings.TrimPrefix(rel.Target, "/")
			if !strings.HasPrefix(t, "xl/") {
				t = path.Join("xl", t)
			}
			return t, nil
		}
	}
	return "xl/worksheets/sheet1.xml", nil
}

// columnIndex converts "C7" to 2.
func columnIndex(ref string) int {
	n := 0
	for _, ch := range ref {
		if ch < 'A' || ch > 'Z' {
			break
		}
		n = n*26 + int(ch-'A'+1)
	}
	return n - 1
}
