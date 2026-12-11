// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package versions

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/buildinfo"
)

// Formats lists the supported output formats.
var Formats = []string{"json", "csv", "cyclonedx", "spdx"}

// Write renders inv in format to w.
func Write(w io.Writer, inv *Inventory, format string) error {
	switch format {
	case "json":
		return writeJSON(w, inv)
	case "csv":
		return writeCSV(w, inv)
	case "cyclonedx":
		return writeJSON(w, CycloneDX(inv))
	case "spdx":
		return writeJSON(w, SPDX(inv))
	}
	return fmt.Errorf("unknown format %q (want %s)", format, strings.Join(Formats, ", "))
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writeCSV(w io.Writer, inv *Inventory) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"kind", "name", "version", "arch", "manager", "ecosystem", "source", "purl", "update", "vulns"})
	for _, it := range inv.Items {
		_ = cw.Write([]string{it.Kind, it.Name, it.Version, it.Arch, it.Manager, it.Ecosystem, it.Source, it.PURL, it.Update, strings.Join(it.Vulns, " ")})
	}
	cw.Flush()
	return cw.Error()
}

func uuid4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// CycloneDX builds a CycloneDX 1.6 JSON BOM.
func CycloneDX(inv *Inventory) map[string]any {
	comps := make([]map[string]any, 0, len(inv.Items))
	var vulns []map[string]any
	for i, it := range inv.Items {
		typ := "library"
		switch it.Kind {
		case KindImage:
			typ = "container"
		case KindOS, KindImagePkg:
			typ = "library"
		}
		ref := fmt.Sprintf("%s-%d", it.Kind, i)
		c := map[string]any{
			"type":    typ,
			"bom-ref": ref,
			"name":    it.Name,
			"version": it.Version,
			"purl":    it.PURL,
		}
		var props []map[string]string
		if it.Source != "" {
			props = append(props, map[string]string{"name": "vetctl:source", "value": it.Source})
		}
		if it.Update != "" {
			props = append(props, map[string]string{"name": "vetctl:update", "value": it.Update})
		}
		props = append(props, map[string]string{"name": "vetctl:kind", "value": it.Kind})
		c["properties"] = props
		comps = append(comps, c)
		for _, v := range it.Vulns {
			vulns = append(vulns, map[string]any{
				"id":      v,
				"source":  map[string]string{"name": "OSV", "url": "https://osv.dev/vulnerability/" + v},
				"affects": []map[string]string{{"ref": ref}},
			})
		}
	}
	bom := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + uuid4(),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": inv.Generated.Format("2006-01-02T15:04:05Z"),
			"tools": map[string]any{"components": []map[string]string{{
				"type": "application", "name": "vetctl", "version": buildinfo.Version,
			}}},
			"component": map[string]any{
				"type":    "operating-system",
				"name":    inv.Host.Hostname,
				"version": strings.TrimSpace(inv.Host.OS.ID + " " + inv.Host.OS.VersionID),
			},
		},
		"components": comps,
	}
	if len(vulns) > 0 {
		bom["vulnerabilities"] = vulns
	}
	return bom
}

// SPDX builds an SPDX 2.3 JSON document.
func SPDX(inv *Inventory) map[string]any {
	ns := sha256.Sum256([]byte(inv.Host.Hostname + inv.Generated.String()))
	pkgs := []map[string]any{{
		"SPDXID":                "SPDXRef-host",
		"name":                  inv.Host.Hostname,
		"versionInfo":           strings.TrimSpace(inv.Host.OS.ID + " " + inv.Host.OS.VersionID),
		"downloadLocation":      "NOASSERTION",
		"filesAnalyzed":         false,
		"primaryPackagePurpose": "OPERATING-SYSTEM",
	}}
	rels := []map[string]string{{
		"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-host",
	}}
	for i, it := range inv.Items {
		id := fmt.Sprintf("SPDXRef-%s-%d", it.Kind, i)
		p := map[string]any{
			"SPDXID":           id,
			"name":             it.Name,
			"versionInfo":      it.Version,
			"downloadLocation": "NOASSERTION",
			"filesAnalyzed":    false,
			"externalRefs": []map[string]string{{
				"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": it.PURL,
			}},
		}
		if it.Kind == KindImage {
			p["primaryPackagePurpose"] = "CONTAINER"
		}
		if it.Source != "" {
			p["sourceInfo"] = "found in " + it.Source
		}
		pkgs = append(pkgs, p)
		rels = append(rels, map[string]string{"spdxElementId": "SPDXRef-host", "relationshipType": "CONTAINS", "relatedSpdxElement": id})
	}
	return map[string]any{
		"spdxVersion":       "SPDX-2.3",
		"dataLicense":       "CC0-1.0",
		"SPDXID":            "SPDXRef-DOCUMENT",
		"name":              "vetctl-versions-" + inv.Host.Hostname,
		"documentNamespace": "https://github.com/TRC-Loop/vetctl/spdx/" + inv.Host.Hostname + "-" + hex.EncodeToString(ns[:8]),
		"creationInfo": map[string]any{
			"created":  inv.Generated.Format("2006-01-02T15:04:05Z"),
			"creators": []string{"Tool: vetctl-" + buildinfo.Version},
		},
		"packages":      pkgs,
		"relationships": rels,
	}
}
