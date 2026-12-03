package native

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Cookie date tokens use decimal prefixes followed by a non-digit or the end of the token.
var (
	cookieDateTime   = regexp.MustCompile(`^([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})(?:[^0-9]|$)`)
	cookieDateNumber = regexp.MustCompile(`^([0-9]{1,4})(?:[^0-9]|$)`)
)

// cookieDateDelimiter implements the RFC 6265 date-token delimiter ranges.
func cookieDateDelimiter(c rune) bool {
	return c == '\t' || c >= 0x20 && c <= 0x2f || c >= 0x3b && c <= 0x40 ||
		c >= 0x5b && c <= 0x60 || c >= 0x7b && c <= 0x7e
}

// parseGatewayDate returns a strict HTTP-date in UTC, or zero if the field is invalid.
func parseGatewayDate(value string) time.Time {
	value = strings.Trim(value, httpOWS)
	date, err := http.ParseTime(value)
	if err != nil {
		return time.Time{}
	}
	date = date.UTC()
	// Round-trip to reject non-HTTP spellings and wrong weekdays. Asctime permits either day padding.
	if value == date.Format(http.TimeFormat) || value == date.Format("Monday, 02-Jan-06 15:04:05 GMT") ||
		value == date.Format(time.ANSIC) || value == date.Format("Mon Jan 02 15:04:05 2006") {
		return date
	}
	return time.Time{}
}

// parseCookieDate finds the first time, day, month, and year tokens in RFC 6265 order.
// It ignores weekday and zone text, interprets the result as UTC, and rejects invalid dates.
func parseCookieDate(value string) (time.Time, bool) {
	var hour, minute, second, day, year int
	var month time.Month
	var haveTime, haveDay, haveYear bool
	for token := range strings.FieldsFuncSeq(value, cookieDateDelimiter) {
		if !haveTime {
			if m := cookieDateTime.FindStringSubmatch(token); m != nil {
				hour, _ = strconv.Atoi(m[1])
				minute, _ = strconv.Atoi(m[2])
				second, _ = strconv.Atoi(m[3])
				haveTime = true
				continue
			}
		}
		number := cookieDateNumber.FindStringSubmatch(token)
		if !haveDay && number != nil && len(number[1]) <= 2 {
			day, _ = strconv.Atoi(number[1])
			haveDay = true
			continue
		}
		if month == 0 && len(token) >= 3 {
			const months = "jan feb mar apr may jun jul aug sep oct nov dec"
			i := strings.Index(months, strings.ToLower(token[:3]))
			if i >= 0 && i%4 == 0 {
				month = time.Month(i/4 + 1)
				continue
			}
		}
		if !haveYear && number != nil && len(number[1]) >= 2 {
			year, _ = strconv.Atoi(number[1])
			haveYear = true
		}
	}
	switch {
	case year >= 70 && year <= 99:
		year += 1900
	case year <= 69:
		year += 2000
	}
	if !haveTime || !haveDay || month == 0 || !haveYear || year < 1601 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59 {
		return time.Time{}, false
	}
	date := time.Date(year, month, day, hour, minute, second, 0, time.UTC)
	return date, date.Day() == day
}
