// SPDX-License-Identifier: GPL-3.0-or-later

package mihomo

import (
	"bufio"
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

// parseRuleDocYAML parses the Mihomo YAML subset used by Nexora (rules, sub-rules,
// rule-providers) directly without building a DOM/AST, eliminating gopkg.in/yaml.v3.
func parseRuleDocYAML(raw []byte) (yamlRuleDoc, error) {
	var doc yamlRuleDoc
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})

	type section int
	const (
		secNone section = iota
		secIgnore
		secRules
		secSubRules
		secProviders
	)

	sec := secNone
	subIndent := -1
	curSub := ""
	provIndent := -1
	curProv := ""

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimRight(sc.Text(), " \t\r")
		if line == "" {
			continue
		}
		indent := countIndent(line)
		trimmed := line[indent:]
		if trimmed == "" || trimmed[0] == '#' || trimmed == "---" || trimmed == "..." {
			continue
		}
		clean := stripYAMLComment(trimmed)
		if clean == "" {
			continue
		}

		// Top-level key (indent == 0).
		if indent == 0 {
			key, val, ok := splitYAMLKeyVal(clean)
			if !ok {
				return doc, fmt.Errorf("yaml line %d: expected top-level key: %q", lineNo, clean)
			}
			subIndent, curSub = -1, ""
			provIndent, curProv = -1, ""
			switch key {
			case "rules":
				sec = secRules
				if val != "" {
					items, err := parseYAMLFlowSeq(val)
					if err != nil {
						return doc, fmt.Errorf("yaml line %d rules: %w", lineNo, err)
					}
					doc.Rules = append(doc.Rules, items...)
				}
			case "sub-rules":
				sec = secSubRules
				if doc.SubRules == nil {
					doc.SubRules = make(map[string][]string)
				}
			case "rule-providers":
				sec = secProviders
				if doc.RuleProviders == nil {
					doc.RuleProviders = make(map[string]RuleProviderSpec)
				}
			default:
				sec = secIgnore
			}
			continue
		}

		switch sec {
		case secIgnore, secNone:
			continue

		case secRules:
			item, ok := parseYAMLSeqItem(clean)
			if !ok {
				return doc, fmt.Errorf("yaml line %d: expected list item under rules: %q", lineNo, clean)
			}
			doc.Rules = append(doc.Rules, item)

		case secSubRules:
			if item, ok := parseYAMLSeqItem(clean); ok {
				if curSub == "" {
					return doc, fmt.Errorf("yaml line %d: list item before sub-rule name", lineNo)
				}
				doc.SubRules[curSub] = append(doc.SubRules[curSub], item)
				continue
			}
			if subIndent < 0 {
				subIndent = indent
			}
			if indent == subIndent {
				k, v, ok := splitYAMLKeyVal(clean)
				if !ok {
					return doc, fmt.Errorf("yaml line %d: invalid sub-rule entry %q", lineNo, clean)
				}
				curSub = unquoteYAMLScalar(k)
				if _, exists := doc.SubRules[curSub]; !exists {
					doc.SubRules[curSub] = nil
				}
				if v != "" {
					items, err := parseYAMLFlowSeq(v)
					if err != nil {
						return doc, fmt.Errorf("yaml line %d sub-rules.%s: %w", lineNo, curSub, err)
					}
					doc.SubRules[curSub] = append(doc.SubRules[curSub], items...)
				}
				continue
			}
			return doc, fmt.Errorf("yaml line %d: unexpected line under sub-rules: %q", lineNo, clean)

		case secProviders:
			if provIndent < 0 {
				provIndent = indent
			}
			if indent == provIndent {
				k, v, ok := splitYAMLKeyVal(clean)
				if !ok {
					return doc, fmt.Errorf("yaml line %d: invalid rule-provider entry %q", lineNo, clean)
				}
				curProv = unquoteYAMLScalar(k)
				spec := doc.RuleProviders[curProv]
				if v != "" {
					if err := parseYAMLFlowMapIntoSpec(v, &spec); err != nil {
						return doc, fmt.Errorf("yaml line %d rule-providers.%s: %w", lineNo, curProv, err)
					}
				}
				doc.RuleProviders[curProv] = spec
				continue
			}
			if curProv == "" {
				return doc, fmt.Errorf("yaml line %d: field before rule-provider name", lineNo)
			}
			fk, fv, ok := splitYAMLKeyVal(clean)
			if !ok {
				return doc, fmt.Errorf("yaml line %d: invalid rule-provider field %q", lineNo, clean)
			}
			spec := doc.RuleProviders[curProv]
			if err := applyProviderField(&spec, fk, unquoteYAMLScalar(fv)); err != nil {
				return doc, fmt.Errorf("yaml line %d rule-providers.%s.%s: %w", lineNo, curProv, fk, err)
			}
			doc.RuleProviders[curProv] = spec
		}
	}
	if err := sc.Err(); err != nil {
		return doc, err
	}
	return doc, nil
}

// parseProviderPayloadYAML streams a Mihomo rule-provider YAML (`payload: [...]` or
// `- item` list) directly into []string without allocating a YAML AST.
func parseProviderPayloadYAML(raw []byte) []string {
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	var payloadItems []string
	var topSeqItems []string
	inPayload := false
	foundPayload := false

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \t\r")
		if line == "" {
			continue
		}
		indent := countIndent(line)
		trimmed := line[indent:]
		if trimmed == "" || trimmed[0] == '#' || trimmed == "---" || trimmed == "..." {
			continue
		}
		clean := stripYAMLComment(trimmed)
		if clean == "" {
			continue
		}

		if indent == 0 {
			if strings.HasPrefix(clean, "[") && strings.HasSuffix(clean, "]") {
				if items, err := parseYAMLFlowSeq(clean); err == nil && len(items) > 0 {
					return items
				}
			}
			if item, ok := parseYAMLSeqItem(clean); ok {
				inPayload = false
				topSeqItems = append(topSeqItems, item)
				continue
			}
			if k, v, ok := splitYAMLKeyVal(clean); ok {
				if k == "payload" {
					inPayload = true
					foundPayload = true
					if v != "" {
						if items, err := parseYAMLFlowSeq(v); err == nil {
							payloadItems = append(payloadItems, items...)
						}
					}
					continue
				}
				inPayload = false
				continue
			}
		}

		if inPayload {
			if item, ok := parseYAMLSeqItem(clean); ok {
				payloadItems = append(payloadItems, item)
			}
		}
	}
	if foundPayload && len(payloadItems) > 0 {
		return payloadItems
	}
	if len(topSeqItems) > 0 {
		return topSeqItems
	}
	return nil
}

func countIndent(s string) int {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

// stripYAMLComment removes trailing `# ...` comments outside single/double quotes.
func stripYAMLComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimRight(s[:i], " \t")
		}
	}
	return strings.TrimRight(s, " \t")
}

func splitYAMLKeyVal(s string) (key, val string, ok bool) {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ':' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
			return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
		}
	}
	return "", "", false
}

func parseYAMLSeqItem(s string) (string, bool) {
	if len(s) == 0 || s[0] != '-' {
		return "", false
	}
	if len(s) > 1 && s[1] != ' ' && s[1] != '\t' {
		return "", false
	}
	return unquoteYAMLScalar(strings.TrimSpace(s[1:])), true
}

func unquoteYAMLScalar(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if s[0] == '\'' && s[len(s)-1] == '\'' {
			return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
		}
		if s[0] == '"' && s[len(s)-1] == '"' {
			if u, err := strconv.Unquote(s); err == nil {
				return u
			}
			return s[1 : len(s)-1]
		}
	}
	return s
}

func parseYAMLFlowSeq(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("expected [...] sequence, got %q", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, nil
	}
	parts := splitFlowCSV(inner)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := unquoteYAMLScalar(p); v != "" {
			out = append(out, v)
		}
	}
	return out, nil
}

func parseYAMLFlowMapIntoSpec(s string, spec *RuleProviderSpec) error {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return fmt.Errorf("expected {...} mapping, got %q", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil
	}
	for _, part := range splitFlowCSV(inner) {
		k, v, ok := splitYAMLKeyVal(part)
		if !ok {
			return fmt.Errorf("invalid flow map entry %q", part)
		}
		if err := applyProviderField(spec, k, unquoteYAMLScalar(v)); err != nil {
			return err
		}
	}
	return nil
}

func splitFlowCSV(s string) []string {
	var out []string
	var quote byte
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ',' {
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	if tail := strings.TrimSpace(s[start:]); tail != "" {
		out = append(out, tail)
	}
	return out
}

func applyProviderField(spec *RuleProviderSpec, key, val string) error {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "type":
		spec.Type = val
	case "behavior":
		spec.Behavior = val
	case "format":
		spec.Format = val
	case "path":
		spec.Path = val
	case "url":
		spec.URL = val
	case "interval":
		if val == "" {
			spec.IntervalSec = 0
			return nil
		}
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid interval %q: %w", val, err)
		}
		spec.IntervalSec = n
	}
	return nil
}
