package api

import (
	"math"
	"testing"
)

func fixedAt(days float64, n float64) survPoint { return survPoint{Days: days, Fixed: n} }
func openAt(days float64, n float64) survPoint  { return survPoint{Days: days, Open: n} }

func TestSurvival(t *testing.T) {
	nan := math.NaN() // stands for "not reached"
	for _, c := range []struct {
		name                       string
		points                     []survPoint
		weight                     float64
		p25, median, p75, p90, avg float64
	}{
		// With nothing open the curve is the plain distribution of fix times.
		{"all fixed", []survPoint{fixedAt(1, 1), fixedAt(2, 1), fixedAt(3, 1), fixedAt(4, 1)}, 1, 1, 2, 3, 4, 2.5},
		// Half fixed, half open at ten days: the median is reached, later
		// percentiles are not, and the mean counts the open ones to their age.
		{"half open", []survPoint{fixedAt(1, 1), fixedAt(2, 1), openAt(10, 2)}, 1, 1, 2, nan, nan, 5.75},
		// A package that has only been open for a day says nothing about day
		// ten, so it must not pull the median below what the fixes show.
		{"young open is neutral", []survPoint{fixedAt(10, 1), fixedAt(20, 1), fixedAt(30, 1), openAt(1, 1)}, 1, 10, 20, 30, 30, 20},
		// Packages open for longer than every fix took push the median up.
		{"old open counts against", []survPoint{fixedAt(10, 1), fixedAt(20, 1), fixedAt(30, 1), openAt(100, 3)}, 1, 20, 30, nan, nan, 60},
		// One of two fixes has a date: it stands for both.
		{"undated fixes follow the dated", []survPoint{fixedAt(5, 1), openAt(50, 2)}, 2, 5, 5, nan, nan, 27.5},
		// Fixes that shipped before publication sit at zero days.
		{"fixed before publication", []survPoint{fixedAt(0, 6), fixedAt(3, 2), openAt(40, 2)}, 1, 0, 0, 3, nan, 8.6},
		// Nothing fixed: no percentile, and the mean runs to the oldest age,
		// because the younger package says nothing about the days after it.
		{"nothing fixed", []survPoint{openAt(7, 1), openAt(21, 1)}, 1, nan, nan, nan, nan, 21},
		// Points may arrive unsorted and split across rows.
		{"unsorted", []survPoint{fixedAt(3, 1), openAt(10, 1), fixedAt(1, 1), fixedAt(3, 1), openAt(10, 1)}, 1, 3, 3, nan, nan, 5.4},
	} {
		st := survival(c.points, c.weight)
		for _, q := range []struct {
			name string
			got  *float64
			want float64
		}{{"p25", st.P25, c.p25}, {"median", st.Median, c.median}, {"p75", st.P75, c.p75}, {"p90", st.P90, c.p90}, {"mean", st.Mean, c.avg}} {
			switch {
			case math.IsNaN(q.want):
				if q.got != nil {
					t.Errorf("%s: %s = %v, want not reached", c.name, q.name, *q.got)
				}
			case q.got == nil:
				t.Errorf("%s: %s not reached, want %v", c.name, q.name, q.want)
			case math.Abs(*q.got-q.want) > 1e-9:
				t.Errorf("%s: %s = %v, want %v", c.name, q.name, *q.got, q.want)
			}
		}
	}
	if st := survival(nil, 1); st.Median != nil || st.Mean != nil || st.Horizon != 0 {
		t.Errorf("empty input: %+v", st)
	}
	if st := survival([]survPoint{fixedAt(2, 1), openAt(30, 1)}, 1); st.Horizon != 30 {
		t.Errorf("horizon = %v, want 30", st.Horizon)
	}
}

// An open package can never improve a figure: adding one leaves every
// percentile where it was or moves it later.
func TestSurvivalOpenNeverHelps(t *testing.T) {
	base := []survPoint{fixedAt(0, 3), fixedAt(2, 4), fixedAt(9, 5), fixedAt(40, 2), fixedAt(200, 1), openAt(15, 2), openAt(300, 1)}
	before := survival(base, 1)
	later := func(a, b *float64) bool { // b is not earlier than a; nil is "never"
		if b == nil {
			return true
		}
		return a != nil && *b >= *a
	}
	for _, age := range []float64{0, 0.5, 1, 5, 9, 12, 39, 41, 150, 250, 400} {
		for _, n := range []float64{1, 5, 40} {
			after := survival(append(append([]survPoint(nil), base...), openAt(age, n)), 1)
			if !later(before.P25, after.P25) || !later(before.Median, after.Median) || !later(before.P75, after.P75) || !later(before.P90, after.P90) {
				t.Errorf("adding %v open at %v days improved a percentile: before %v, after %v", n, age, show(before), show(after))
			}
		}
	}
}

func show(st survStats) []float64 {
	out := []float64{}
	for _, p := range []*float64{st.P25, st.Median, st.P75, st.P90} {
		if p == nil {
			out = append(out, math.Inf(1))
		} else {
			out = append(out, *p)
		}
	}
	return out
}
