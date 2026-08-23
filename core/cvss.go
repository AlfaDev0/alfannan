package core

import (
	"math"
	"strings"
)

type CVSSMetric string

const (
	AVNetwork  CVSSMetric = "AV:N"
	AVAdjacent CVSSMetric = "AV:A"
	AVLocal    CVSSMetric = "AV:L"
	AVPhysical CVSSMetric = "AV:P"

	ACLow  CVSSMetric = "AC:L"
	ACHigh CVSSMetric = "AC:H"

	PRNone CVSSMetric = "PR:N"
	PRLow  CVSSMetric = "PR:L"
	PRHigh CVSSMetric = "PR:H"

	UINone     CVSSMetric = "UI:N"
	UIRequired CVSSMetric = "UI:R"

	SUnchanged CVSSMetric = "S:U"
	SChanged   CVSSMetric = "S:C"

	CNone CVSSMetric = "C:N"
	CLow  CVSSMetric = "C:L"
	CHigh CVSSMetric = "C:H"

	INone CVSSMetric = "I:N"
	ILow  CVSSMetric = "I:L"
	IHigh CVSSMetric = "I:H"

	ANone CVSSMetric = "A:N"
	ALow  CVSSMetric = "A:L"
	AHigh CVSSMetric = "A:H"

	ENotDefined CVSSMetric = "E:ND"
	EUnproven   CVSSMetric = "E:U"
	EPOC        CVSSMetric = "E:P"
	EFunctional CVSSMetric = "E:F"
	EHigh       CVSSMetric = "E:H"

	RLNotDefined  CVSSMetric = "RL:ND"
	RLOfficial    CVSSMetric = "RL:O"
	RLTemporary   CVSSMetric = "RL:T"
	RLWorkaround  CVSSMetric = "RL:W"
	RLUnavailable CVSSMetric = "RL:U"

	RCNotDefined CVSSMetric = "RC:ND"
	RCUnknown    CVSSMetric = "RC:U"
	RCReasonable CVSSMetric = "RC:R"
	RCConfirmed  CVSSMetric = "RC:C"

	CRNotDefined CVSSMetric = "CR:ND"
	CRLow        CVSSMetric = "CR:L"
	CRMedium     CVSSMetric = "CR:M"
	CRHigh       CVSSMetric = "CR:H"

	IRNotDefined CVSSMetric = "IR:ND"
	IRLow        CVSSMetric = "IR:L"
	IRMedium     CVSSMetric = "IR:M"
	IRHigh       CVSSMetric = "IR:H"

	ARNotDefined CVSSMetric = "AR:ND"
	ARLow        CVSSMetric = "AR:L"
	ARMedium     CVSSMetric = "AR:M"
	ARHigh       CVSSMetric = "AR:H"

	MAVNotDefined CVSSMetric = "MAV:ND"
	MAVNetwork    CVSSMetric = "MAV:N"
	MAVAdjacent   CVSSMetric = "MAV:A"
	MAVLocal      CVSSMetric = "MAV:L"
	MAVPhysical   CVSSMetric = "MAV:P"

	MACNotDefined CVSSMetric = "MAC:ND"
	MACLow        CVSSMetric = "MAC:L"
	MACHigh       CVSSMetric = "MAC:H"

	MPRNotDefined CVSSMetric = "MPR:ND"
	MPRNone       CVSSMetric = "MPR:N"
	MPRLow        CVSSMetric = "MPR:L"
	MPRHigh       CVSSMetric = "MPR:H"

	MUINotDefined CVSSMetric = "MUI:ND"
	MUINone       CVSSMetric = "MUI:N"
	MUIRequired   CVSSMetric = "MUI:R"

	MSNotDefined CVSSMetric = "MS:ND"
	MSUnchanged  CVSSMetric = "MS:U"
	MSChanged    CVSSMetric = "MS:C"

	MCNone CVSSMetric = "MC:N"
	MCLow  CVSSMetric = "MC:L"
	MCHigh CVSSMetric = "MC:H"

	MINone CVSSMetric = "MI:N"
	MILow  CVSSMetric = "MI:L"
	MIHigh CVSSMetric = "MI:H"

	MANone CVSSMetric = "MA:N"
	MALow  CVSSMetric = "MA:L"
	MAHigh CVSSMetric = "MA:H"
)

type CVSSVector struct {
	AV CVSSMetric
	AC CVSSMetric
	PR CVSSMetric
	UI CVSSMetric
	S  CVSSMetric
	C  CVSSMetric
	I  CVSSMetric
	A  CVSSMetric

	E  CVSSMetric
	RL CVSSMetric
	RC CVSSMetric

	CR CVSSMetric
	IR CVSSMetric
	AR CVSSMetric

	MAV CVSSMetric
	MAC CVSSMetric
	MPR CVSSMetric
	MUI CVSSMetric
	MS  CVSSMetric
	MC  CVSSMetric
	MI  CVSSMetric
	MA  CVSSMetric
}

type CVSSScore struct {
	BaseScore             float64 `json:"base_score"`
	BaseSeverity          string  `json:"base_severity"`
	TemporalScore         float64 `json:"temporal_score"`
	TemporalSeverity      string  `json:"temporal_severity"`
	EnvironmentalScore    float64 `json:"environmental_score"`
	EnvironmentalSeverity string  `json:"environmental_severity"`
	Vector                string  `json:"vector"`
}

func NewCVSSVector(av, ac, pr, ui, s, c, i, a CVSSMetric) CVSSVector {
	return CVSSVector{
		AV: av, AC: ac, PR: pr, UI: ui, S: s, C: c, I: i, A: a,
		E: ENotDefined, RL: RLNotDefined, RC: RCNotDefined,
		CR: CRNotDefined, IR: IRNotDefined, AR: ARNotDefined,
		MAV: MAVNotDefined, MAC: MACNotDefined, MPR: MPRNotDefined,
		MUI: MUINotDefined, MS: MSNotDefined,
		MC: MCNone, MI: MINone, MA: MANone,
	}
}

func (v *CVSSVector) WithTemporal(e, rl, rc CVSSMetric) *CVSSVector {
	v.E, v.RL, v.RC = e, rl, rc
	return v
}

func (v *CVSSVector) WithEnvironmental(cr, ir, ar CVSSMetric, mav, mac, mpr, mui, ms CVSSMetric, mc, mi, ma CVSSMetric) *CVSSVector {
	v.CR, v.IR, v.AR = cr, ir, ar
	v.MAV, v.MAC, v.MPR, v.MUI, v.MS = mav, mac, mpr, mui, ms
	v.MC, v.MI, v.MA = mc, mi, ma
	return v
}

func (v *CVSSVector) Calculate() CVSSScore {
	base := v.calculateBase()
	temporal := v.calculateTemporal(base)
	env := v.calculateEnvironmental()

	return CVSSScore{
		BaseScore:             roundTo1(base),
		BaseSeverity:          severityFromScore(base),
		TemporalScore:         roundTo1(temporal),
		TemporalSeverity:      severityFromScore(temporal),
		EnvironmentalScore:    roundTo1(env),
		EnvironmentalSeverity: severityFromScore(env),
		Vector:                v.VectorString(),
	}
}

func (v *CVSSVector) calculateBase() float64 {
	av := metricValue(v.AV, map[CVSSMetric]float64{
		AVNetwork: 0.85, AVAdjacent: 0.62, AVLocal: 0.55, AVPhysical: 0.20,
	})
	ac := metricValue(v.AC, map[CVSSMetric]float64{
		ACLow: 0.77, ACHigh: 0.44,
	})
	pr := metricValueWithScope(v.PR, v.S, map[CVSSMetric]float64{
		PRNone: 0.85, PRLow: 0.62, PRHigh: 0.27,
	}, map[CVSSMetric]float64{
		PRNone: 0.85, PRLow: 0.68, PRHigh: 0.50,
	})
	ui := metricValue(v.UI, map[CVSSMetric]float64{
		UINone: 0.85, UIRequired: 0.62,
	})

	exploitability := 8.22 * av * ac * pr * ui

	c := metricValue(v.C, map[CVSSMetric]float64{CHigh: 0.56, CLow: 0.22, CNone: 0.0})
	i := metricValue(v.I, map[CVSSMetric]float64{IHigh: 0.56, ILow: 0.22, INone: 0.0})
	a := metricValue(v.A, map[CVSSMetric]float64{AHigh: 0.56, ALow: 0.22, ANone: 0.0})

	var impact float64
	if v.S == SUnchanged {
		impact = 6.42 * (c + i + a)
	} else {
		impact = 7.52*(c+i+a) - 7.52*0.029 - 3.25*math.Pow(c+i+a, 3)
		if impact < 0 {
			impact = 0
		}
	}

	if impact <= 0 {
		return 0
	}

	if v.S == SUnchanged {
		return math.Min(exploitability+impact, 10.0)
	}
	return math.Min(1.08*(exploitability+impact), 10.0)
}

func (v *CVSSVector) calculateTemporal(base float64) float64 {
	e := metricValue(v.E, map[CVSSMetric]float64{
		EHigh: 1.0, EFunctional: 0.97, EPOC: 0.94, EUnproven: 0.91, ENotDefined: 1.0,
	})
	rl := metricValue(v.RL, map[CVSSMetric]float64{
		RLUnavailable: 1.0, RLWorkaround: 0.97, RLTemporary: 0.96, RLOfficial: 0.95, RLNotDefined: 1.0,
	})
	rc := metricValue(v.RC, map[CVSSMetric]float64{
		RCConfirmed: 1.0, RCReasonable: 0.96, RCUnknown: 0.92, RCNotDefined: 1.0,
	})
	return base * e * rl * rc
}

func (v *CVSSVector) calculateEnvironmental() float64 {
	if v.MAV == MAVNotDefined && v.MAC == MACNotDefined && v.MPR == MPRNotDefined &&
		v.MUI == MUINotDefined && v.MS == MSNotDefined &&
		v.MC == MCNone && v.MI == MINone && v.MA == MANone {
		return 0
	}

	mav := v.MAV
	if mav == MAVNotDefined {
		mav = mapCVSSToModified(v.AV, "AV")
	}
	mac := v.MAC
	if mac == MACNotDefined {
		mac = mapCVSSToModified(v.AC, "AC")
	}
	mpr := v.MPR
	if mpr == MPRNotDefined {
		mpr = mapCVSSToModified(v.PR, "PR")
	}
	mui := v.MUI
	if mui == MUINotDefined {
		mui = mapCVSSToModified(v.UI, "UI")
	}
	ms := v.MS
	if ms == MSNotDefined {
		ms = mapCVSSToModified(v.S, "S")
	}

	mc := v.MC
	if mc == MCNone && v.C != CNone {
		mc = modifiedFromC(v.C)
	}
	mi := v.MI
	if mi == MINone && v.I != INone {
		mi = modifiedFromI(v.I)
	}
	ma := v.MA
	if ma == MANone && v.A != ANone {
		ma = modifiedFromA(v.A)
	}

	mavVal := metricValue(mav, map[CVSSMetric]float64{
		MAVNetwork: 0.85, MAVAdjacent: 0.62, MAVLocal: 0.55, MAVPhysical: 0.20,
		MAVNotDefined: 1.0,
	})
	macVal := metricValue(mac, map[CVSSMetric]float64{
		MACLow: 0.77, MACHigh: 0.44, MACNotDefined: 1.0,
	})
	mprVal := metricValueWithScope(mpr, ms, map[CVSSMetric]float64{
		MPRNone: 0.85, MPRLow: 0.62, MPRHigh: 0.27,
	}, map[CVSSMetric]float64{
		MPRNone: 0.85, MPRLow: 0.68, MPRHigh: 0.50,
	})
	muiVal := metricValue(mui, map[CVSSMetric]float64{
		MUINone: 0.85, MUIRequired: 0.62, MUINotDefined: 1.0,
	})

	mExploitability := 8.22 * mavVal * macVal * mprVal * muiVal

	cr := metricValue(v.CR, map[CVSSMetric]float64{CRHigh: 1.5, CRMedium: 1.0, CRLow: 0.5, CRNotDefined: 1.0})
	ir := metricValue(v.IR, map[CVSSMetric]float64{IRHigh: 1.5, IRMedium: 1.0, IRLow: 0.5, IRNotDefined: 1.0})
	ar := metricValue(v.AR, map[CVSSMetric]float64{ARHigh: 1.5, ARMedium: 1.0, ARLow: 0.5, ARNotDefined: 1.0})

	mcVal := metricValue(mc, map[CVSSMetric]float64{MCHigh: 0.56, MCLow: 0.22, MCNone: 0.0})
	miVal := metricValue(mi, map[CVSSMetric]float64{MIHigh: 0.56, MILow: 0.22, MINone: 0.0})
	maVal := metricValue(ma, map[CVSSMetric]float64{MAHigh: 0.56, MALow: 0.22, MANone: 0.0})

	adjustedImpact := math.Min(10, 6.42*(mcVal*cr+miVal*ir+maVal*ar))

	var impact float64
	if ms == MSUnchanged {
		impact = adjustedImpact
	} else {
		impact = 7.52*(mcVal*cr+miVal*ir+maVal*ar) - 7.52*0.029 - 3.25*math.Pow(mcVal*cr+miVal*ir+maVal*ar, 3)
		if impact < 0 {
			impact = 0
		}
	}

	if impact <= 0 {
		return 0
	}

	var envScore float64
	if ms == MSUnchanged {
		envScore = math.Min(mExploitability+impact, 10.0)
	} else {
		envScore = math.Min(1.08*(mExploitability+impact), 10.0)
	}

	e := metricValue(v.E, map[CVSSMetric]float64{
		EHigh: 1.0, EFunctional: 0.97, EPOC: 0.94, EUnproven: 0.91, ENotDefined: 1.0,
	})
	rl := metricValue(v.RL, map[CVSSMetric]float64{
		RLUnavailable: 1.0, RLWorkaround: 0.97, RLTemporary: 0.96, RLOfficial: 0.95, RLNotDefined: 1.0,
	})
	rc := metricValue(v.RC, map[CVSSMetric]float64{
		RCConfirmed: 1.0, RCReasonable: 0.96, RCUnknown: 0.92, RCNotDefined: 1.0,
	})

	return envScore * e * rl * rc
}

func (v *CVSSVector) VectorString() string {
	parts := []string{
		"CVSS:3.1",
		string(v.AV), string(v.AC), string(v.PR),
		string(v.UI), string(v.S), string(v.C),
		string(v.I), string(v.A),
	}

	if v.E != ENotDefined {
		parts = append(parts, string(v.E))
	}
	if v.RL != RLNotDefined {
		parts = append(parts, string(v.RL))
	}
	if v.RC != RCNotDefined {
		parts = append(parts, string(v.RC))
	}

	return strings.Join(parts, "/")
}

func metricValue(m CVSSMetric, values map[CVSSMetric]float64) float64 {
	if v, ok := values[m]; ok {
		return v
	}
	return 1.0
}

func metricValueWithScope(m CVSSMetric, s CVSSMetric, unchanged, changed map[CVSSMetric]float64) float64 {
	if s == SChanged {
		if v, ok := changed[m]; ok {
			return v
		}
	}
	if v, ok := unchanged[m]; ok {
		return v
	}
	return 1.0
}

func mapCVSSToModified(m CVSSMetric, prefix string) CVSSMetric {
	switch m {
	case AVNetwork:
		return MAVNetwork
	case AVAdjacent:
		return MAVAdjacent
	case AVLocal:
		return MAVLocal
	case AVPhysical:
		return MAVPhysical
	case ACLow:
		return MACLow
	case ACHigh:
		return MACHigh
	case PRNone:
		return MPRNone
	case PRLow:
		return MPRLow
	case PRHigh:
		return MPRHigh
	case UINone:
		return MUINone
	case UIRequired:
		return MUIRequired
	case SUnchanged:
		return MSUnchanged
	case SChanged:
		return MSChanged
	case CHigh:
		return MCHigh
	case CLow:
		return MCLow
	case IHigh:
		return MIHigh
	case ILow:
		return MILow
	case AHigh:
		return MAHigh
	case ALow:
		return MALow
	}
	return MAVNotDefined
}

func modifiedFromC(c CVSSMetric) CVSSMetric {
	if c == CHigh {
		return MCHigh
	}
	if c == CLow {
		return MCLow
	}
	return MCNone
}

func modifiedFromI(i CVSSMetric) CVSSMetric {
	if i == IHigh {
		return MIHigh
	}
	if i == ILow {
		return MILow
	}
	return MINone
}

func modifiedFromA(a CVSSMetric) CVSSMetric {
	if a == AHigh {
		return MAHigh
	}
	if a == ALow {
		return MALow
	}
	return MANone
}

func roundTo1(v float64) float64 {
	return math.Round(v*10) / 10
}

func severityFromScore(score float64) string {
	if score >= 9.0 {
		return "critical"
	}
	if score >= 7.0 {
		return "high"
	}
	if score >= 4.0 {
		return "medium"
	}
	if score >= 0.1 {
		return "low"
	}
	return "none"
}

func SeverityFromScore(score float64) string {
	return severityFromScore(score)
}

type CVSSResult struct {
	Score        float64 `json:"score"`
	Severity     string  `json:"severity"`
	VectorString string  `json:"vector_string"`
	BaseScore    float64 `json:"base_score"`
	BaseSeverity string  `json:"base_severity"`
}

func CalculateCVSSFromScan(riskScore int, riskLevel string, vulnCounts map[string]int) *CVSSResult {
	critical := vulnCounts["critical"]
	high := vulnCounts["high"]
	medium := vulnCounts["medium"]
	low := vulnCounts["low"]

	av := AVNetwork
	if riskScore >= 80 {
		av = AVNetwork
	} else if riskScore >= 60 {
		av = AVAdjacent
	} else {
		av = AVLocal
	}

	ac := ACLow
	if riskScore >= 80 {
		ac = ACLow
	} else if high > 3 || critical > 1 {
		ac = ACLow
	} else {
		ac = ACHigh
	}

	pr := PRNone
	if riskScore >= 80 || critical > 0 {
		pr = PRNone
	} else if high > 2 || medium > 5 {
		pr = PRLow
	} else {
		pr = PRHigh
	}

	ui := UINone
	ci := CNone
	ii := INone
	ai := ANone

	if critical > 0 || high > 2 {
		ci = CHigh
		ii = IHigh
		ai = AHigh
	} else if medium > 3 {
		ci = CHigh
		ii = ILow
		ai = ALow
	} else if low > 5 {
		ci = CLow
		ii = ILow
		ai = ANone
	}

	s := SUnchanged
	if critical > 0 || high > 3 {
		s = SChanged
	}
	if s == SChanged && pr == PRNone {
		pr = PRLow
	}

	scores := []float64{}
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		count := vulnCounts[sev]
		for k := 0; k < count; k++ {
			v := NewCVSSVector(av, ac, pr, ui, s, ci, ii, ai)
			switch sev {
			case "critical":
				v.WithTemporal(EHigh, RLNotDefined, RCConfirmed)
			case "high":
				v.WithTemporal(EFunctional, RLWorkaround, RCReasonable)
			case "medium":
				v.WithTemporal(EPOC, RLTemporary, RCUnknown)
			case "low":
				v.WithTemporal(EUnproven, RLOfficial, RCNotDefined)
			}
			score := v.Calculate()
			scores = append(scores, score.BaseScore)
		}
	}

	if len(scores) == 0 {
		return nil
	}

	maxScore := 0.0
	for _, s := range scores {
		if s > maxScore {
			maxScore = s
		}
	}

	vec := NewCVSSVector(av, ac, pr, ui, s, ci, ii, ai)
	finalScore := vec.Calculate()

	return &CVSSResult{
		Score:        maxScore,
		Severity:     severityFromScore(maxScore),
		VectorString: finalScore.Vector,
		BaseScore:    finalScore.BaseScore,
		BaseSeverity: finalScore.BaseSeverity,
	}
}
