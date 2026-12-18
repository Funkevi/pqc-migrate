package report

import (
	"encoding/json"
	"io"
	"sort"

	"pqcmigrate/internal/scan"
)

// SARIF 2.1.0, enough for GitHub code scanning to show findings inline.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	ShortDescription sarifText      `json:"shortDescription"`
	Help             sarifText      `json:"help"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysical `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogical `json:"logicalLocations,omitempty"`
}

type sarifPhysical struct {
	ArtifactLocation struct {
		URI string `json:"uri"`
	} `json:"artifactLocation"`
	Region *struct {
		StartLine   int `json:"startLine"`
		StartColumn int `json:"startColumn,omitempty"`
	} `json:"region,omitempty"`
}

type sarifLogical struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

func sarifLevel(s scan.Severity) string {
	switch s {
	case scan.Critical, scan.High:
		return "error"
	case scan.Medium:
		return "warning"
	}
	return "note"
}

// WriteSARIF writes findings as SARIF 2.1.0.
func (r *Report) WriteSARIF(w io.Writer) error {
	rules := map[string]sarifRule{}
	var results []sarifResult
	for _, f := range r.Findings {
		if _, ok := rules[f.RuleID]; !ok {
			rules[f.RuleID] = sarifRule{ID: f.RuleID, ShortDescription: sarifText{f.Message},
				Help:       sarifText{f.Remediation},
				Properties: map[string]any{"tags": []string{"security", "cryptography", "post-quantum"}}}
		}
		res := sarifResult{RuleID: f.RuleID, Level: sarifLevel(f.Severity), Message: sarifText{f.Message},
			Properties: map[string]any{"algorithm": f.Algorithm, "quantum": f.Quantum, "severity": f.Severity.String(),
				"usage": f.Usage, "wave": f.Wave()}}
		switch f.Source {
		case scan.SourceTLS:
			res.Locations = []sarifLocation{{LogicalLocations: []sarifLogical{{Name: "tls://" + f.Target, Kind: "resource"}}}}
		case scan.SourceSSH:
			if f.Line == 0 && f.Language == "" {
				res.Locations = []sarifLocation{{LogicalLocations: []sarifLogical{{Name: "ssh://" + f.Target, Kind: "resource"}}}}
				break
			}
			fallthrough
		default:
			ph := &sarifPhysical{}
			ph.ArtifactLocation.URI = f.Target
			if f.Line > 0 {
				ph.Region = &struct {
					StartLine   int `json:"startLine"`
					StartColumn int `json:"startColumn,omitempty"`
				}{f.Line, f.Column}
			}
			res.Locations = []sarifLocation{{PhysicalLocation: ph}}
		}
		results = append(results, res)
	}
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var rl []sarifRule
	for _, id := range ids {
		rl = append(rl, rules[id])
	}
	if results == nil {
		results = []sarifResult{}
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{Tool: sarifTool{Driver: sarifDriver{Name: ToolName, Version: ToolVersion,
			InformationURI: ToolURI, Rules: rl}}, Results: results}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
