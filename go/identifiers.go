package nirnama

import (
	"regexp"
	"strings"
	"sync"
	"time"
)

// RegionMatch tells how much of a NIK's region code is known.
type RegionMatch string

// The levels of RegionMatch. An unknown code is not proof of an invalid NIK:
// old NIKs keep the code that was in force when they were issued.
const (
	RegionSubdistrict RegionMatch = "subdistrict"
	RegionDistrict    RegionMatch = "district"
	RegionProvince    RegionMatch = "province"
	RegionUnknown     RegionMatch = "unknown"
)

// NIKInfo holds the parts encoded in a NIK.
type NIKInfo struct {
	RegionCode  string
	RegionMatch RegionMatch
	// BirthDate has a guessed century: a NIK stores only two year digits.
	BirthDate time.Time
	Female    bool
	Serial    string
}

var regions = sync.OnceValue(func() map[string]struct{} {
	known := make(map[string]struct{}, 8000)
	for _, packed := range strings.Fields(packedRegions) {
		district := packed[:4]
		known[district[:2]] = struct{}{}
		known[district] = struct{}{}
		for i := 4; i < len(packed); i += 2 {
			known[district+packed[i:i+2]] = struct{}{}
		}
	}
	return known
})

var mobile = regexp.MustCompile(`^8[1-35-9][0-9]{7,10}$`)

func digits(value string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, value)
}

func twoDigits(s string) int { return int(s[0]-'0')*10 + int(s[1]-'0') }

// ParseNIK returns the parts of a NIK, or false if its structure is impossible.
// It cannot tell whether the number was really issued.
func ParseNIK(value string) (NIKInfo, bool) { return parseNIKAt(value, time.Now()) }

func parseNIKAt(value string, today time.Time) (NIKInfo, bool) {
	number := digits(value)
	if len(number) != 16 || number[12:] == "0000" {
		return NIKInfo{}, false
	}
	day, month, year := twoDigits(number[6:]), twoDigits(number[8:]), twoDigits(number[10:])
	info := NIKInfo{RegionCode: number[:6], RegionMatch: RegionUnknown, Serial: number[12:]}
	if day > 40 {
		day -= 40
		info.Female = true
	}
	y, m, d := today.Date()
	limit := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	for _, century := range []int{2000, 1900} {
		born := time.Date(century+year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
		// time.Date turns 30 February into 1 or 2 March, so check for a round trip.
		if born.Day() == day && int(born.Month()) == month && !born.After(limit) {
			info.BirthDate = born
			break
		}
	}
	if info.BirthDate.IsZero() {
		return NIKInfo{}, false
	}
	known := regions()
	if _, ok := known[number[:6]]; ok {
		info.RegionMatch = RegionSubdistrict
	} else if _, ok := known[number[:4]]; ok {
		info.RegionMatch = RegionDistrict
	} else if _, ok := known[number[:2]]; ok {
		info.RegionMatch = RegionProvince
	}
	return info, true
}

func luhnValid(number string) bool {
	total := 0
	for i := 0; i < len(number); i++ {
		digit := int(number[len(number)-1-i] - '0')
		if i%2 == 1 {
			if digit *= 2; digit > 9 {
				digit -= 9
			}
		}
		total += digit
	}
	return total%10 == 0
}

// NPWPChecksumValid checks digit 9 of a 15-digit NPWP, or of its 16-digit form
// with a leading 0. The rule is a community finding, not a published DJP
// specification, so treat a failure as weak evidence.
func NPWPChecksumValid(value string) bool {
	number := digits(value)
	if len(number) == 16 && number[0] == '0' {
		number = number[1:]
	}
	return len(number) == 15 && number[:9] != "000000000" && luhnValid(number[:9])
}

// NormalizeNPWP returns the 16-digit form of an NPWP (PMK 112/2022).
func NormalizeNPWP(value string) (string, bool) {
	switch number := digits(value); len(number) {
	case 15:
		return "0" + number, true
	case 16:
		return number, true
	}
	return "", false
}

// NormalizeMobile returns an Indonesian mobile number in E.164 form.
func NormalizeMobile(value string) (string, bool) {
	number := strings.TrimPrefix(strings.TrimPrefix(digits(value), "62"), "0")
	if !mobile.MatchString(number) {
		return "", false
	}
	return "+62" + number, true
}
