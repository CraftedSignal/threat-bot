// Package feedsegment separates a physical encrypted segment from its logical month.
package feedsegment

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Path struct {
	Key, Month string
	Year       string
	Part       int
}

var grammar = regexp.MustCompile(`^briefs/([0-9]{4})(?:-([0-9]{2})(?:\.part-([0-9]{6}))?)?\.json$`)

// Parse accepts only canonical yearly, monthly and positive six digit part paths.
func Parse(name string) (Path, error) {
	m := grammar.FindStringSubmatch(name)
	if m == nil || m[1] == "0000" {
		return Path{}, fmt.Errorf("invalid segment path %q", name)
	}
	p := Path{Key: strings.TrimSuffix(strings.TrimPrefix(name, "briefs/"), ".json"), Year: m[1]}
	if m[2] == "" {
		return p, nil
	}
	p.Month = m[1] + "-" + m[2]
	if _, err := time.Parse("2006-01", p.Month); err != nil {
		return Path{}, fmt.Errorf("invalid segment month %q", name)
	}
	if m[3] != "" {
		p.Part, _ = strconv.Atoi(m[3])
		if p.Part == 0 {
			return Path{}, fmt.Errorf("invalid segment part %q", name)
		}
	}
	return p, nil
}
