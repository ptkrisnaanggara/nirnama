package nirnama

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

type expected struct {
	Entity     Entity
	Value      string
	Normalized string
	Score      float64
	Reason     string
}

type spec struct {
	HashKey string `json:"hash_key"`
	Today   string
	NIKs    []struct {
		Value  string
		Parsed *struct {
			RegionCode  string      `json:"region_code"`
			RegionMatch RegionMatch `json:"region_match"`
			BirthDate   string      `json:"birth_date"`
			Sex         string
			Serial      string
		}
	}
	Cases []struct {
		Text                 string
		MinScore             float64 `json:"min_score"`
		Entities             []Entity
		Findings             []expected
		Label, Partial, Hash string
	}
}

func load(t *testing.T) spec {
	t.Helper()
	data, err := os.ReadFile("../spec/cases.json")
	if err != nil {
		t.Skip("shared cases are only available in the repository")
	}
	var s spec
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSharedCases(t *testing.T) {
	s := load(t)
	for _, c := range s.Cases {
		options := []Option{WithMinScore(c.MinScore)}
		if c.Entities != nil {
			options = append(options, WithEntities(c.Entities...))
		}
		actual := []expected{}
		for _, f := range Detect(c.Text, options...) {
			if c.Text[f.Start:f.End] != f.Value {
				t.Errorf("wrong offsets in %q", c.Text)
			}
			actual = append(actual, expected{f.Entity, f.Value, f.Normalized(), f.Score, f.Reason})
		}
		if fmt.Sprint(actual) != fmt.Sprint(c.Findings) {
			t.Errorf("%q:\n got %v\nwant %v", c.Text, actual, c.Findings)
		}
		hash, err := MaskHash(c.Text, []byte(s.HashKey), options...)
		if err != nil {
			t.Fatal(err)
		}
		got := [3]string{Mask(c.Text, options...), MaskPartial(c.Text, options...), hash}
		if want := [3]string{c.Label, c.Partial, c.Hash}; got != want {
			t.Errorf("%q:\n got %q\nwant %q", c.Text, got, want)
		}
	}
}

func TestParseNIK(t *testing.T) {
	s := load(t)
	today, err := time.Parse(time.DateOnly, s.Today)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range s.NIKs {
		info, ok := parseNIKAt(c.Value, today)
		if ok != (c.Parsed != nil) {
			t.Errorf("%s: ok = %v", c.Value, ok)
		}
		if !ok || c.Parsed == nil {
			continue
		}
		sex := "male"
		if info.Female {
			sex = "female"
		}
		got := fmt.Sprint(info.RegionCode, info.RegionMatch, info.BirthDate.Format(time.DateOnly), sex, info.Serial)
		p := c.Parsed
		if want := fmt.Sprint(p.RegionCode, p.RegionMatch, p.BirthDate, p.Sex, p.Serial); got != want {
			t.Errorf("%s: got %s, want %s", c.Value, got, want)
		}
	}
}

func TestPrintingHidesTheValue(t *testing.T) {
	findings := Detect("NIK 3171011708450001")
	encoded, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	if out := fmt.Sprintf("%v %+v %#v %s", findings, findings, findings[0], encoded); strings.Contains(out, "3171") {
		t.Error(out)
	}
}

func TestOptionsAndInvalidUTF8(t *testing.T) {
	if got := Mask("\xff NIK 3171011708450001 \xc3"); got != "\xff NIK [NIK] \xc3" {
		t.Errorf("%q", got)
	}
	if got := Detect("NIK 3171011708450001", WithEntities(Phone)); len(got) != 0 {
		t.Error(got)
	}
	if _, err := MaskHash("x", []byte("pendek")); !errors.Is(err, ErrWeakKey) {
		t.Error(err)
	}
}

func TestHostileInputStaysFast(t *testing.T) {
	for _, unit := range []string{"8 1", "0812 ", "3171 ", "1", "+62", "01.312.", "NIK ", "a.", "a@", "a@b.", "1-"} {
		started := time.Now()
		Detect(strings.Repeat(unit, 60_000/len(unit)))
		if elapsed := time.Since(started); elapsed > 5*time.Second {
			t.Errorf("%q took %s", unit, elapsed)
		}
	}
}
