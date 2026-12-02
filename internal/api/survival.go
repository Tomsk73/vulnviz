package api

import "sort"

// Time to fix has to count what is not fixed yet. Averaging only the fixes
// that shipped rewards a distribution for leaving CVEs open, and adding an
// open CVE's age to the average is no better: one published last week would
// pull the figure down. So the statistics are read off a survival curve
// (Kaplan-Meier): for each number of days after publication, the share of
// affected packages still unfixed, where a package that is open today counts
// as unfixed for every day of its age and says nothing about later days. An
// open package can then only hold the curve up, never bring a figure down.
//
// "Half were fixed within N days" is the median. When more than half are
// still open at every age the data reaches, there is no median yet.

// survPoint is what happened at one number of days after publication: Fixed
// packages got their fix then, Open packages are that old and still unfixed.
type survPoint struct {
	Days  float64
	Fixed float64
	Open  float64
}

// survStats are the figures read off the curve. A quantile is nil when the
// curve never gets that far, which is to say that share has not been fixed
// at any age the data covers.
type survStats struct {
	Median, P25, P75, P90 *float64
	// Mean is the area under the curve up to Horizon: the average number of
	// days a package went unfixed, counting an open one up to its age today.
	Mean *float64
	// Horizon is the longest time any package was followed, in days.
	Horizon float64
}

// survival estimates the curve from points and reads the statistics off it.
// weight scales every fix: when only some fixes carry a date, each dated one
// stands for 1/share of them, so the fixes without a date are assumed to
// have taken as long as the ones with. Points need not be sorted or unique.
func survival(points []survPoint, weight float64) survStats {
	var st survStats
	if len(points) == 0 {
		return st
	}
	pts := append([]survPoint(nil), points...)
	sort.Slice(pts, func(i, j int) bool { return pts[i].Days < pts[j].Days })
	atRisk := 0.0
	for _, p := range pts {
		atRisk += p.Fixed*weight + p.Open
	}
	if atRisk <= 0 {
		return st
	}
	quantiles := []struct {
		share float64
		dst   **float64
	}{{0.25, &st.P25}, {0.5, &st.Median}, {0.75, &st.P75}, {0.9, &st.P90}}
	const eps = 1e-9
	unfixed, prevDays, area := 1.0, 0.0, 0.0
	for i := 0; i < len(pts); {
		// Everything at the same number of days is one step. A package open
		// at this age is still at risk here, so fixes are taken first.
		d, fixed, open := pts[i].Days, 0.0, 0.0
		for ; i < len(pts) && pts[i].Days == d; i++ {
			fixed += pts[i].Fixed * weight
			open += pts[i].Open
		}
		area += unfixed * (d - prevDays)
		prevDays = d
		if fixed > 0 {
			unfixed *= 1 - fixed/atRisk
			if unfixed < eps {
				unfixed = 0
			}
			for _, q := range quantiles {
				if *q.dst == nil && 1-unfixed >= q.share-eps {
					v := d
					*q.dst = &v
				}
			}
		}
		atRisk -= fixed + open
		if atRisk < eps {
			atRisk = 0
		}
	}
	st.Horizon = prevDays
	st.Mean = &area
	return st
}
