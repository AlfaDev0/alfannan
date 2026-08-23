package cmd

import (
	"fmt"
	"strings"

	"alfannan/database"
)

func showHistory(db *database.DB, target string) error {
	history, err := db.GetHistory(target, 10)
	if err != nil {
		return err
	}
	if len(history) == 0 {
		fmt.Printf("  No history found for %s\n", target)
		return nil
	}

	fmt.Printf("\n  Scan History: \033[96m%s\033[0m\n", target)
	fmt.Println(strings.Repeat("─", 70))
	fmt.Printf("  %-25s %-10s %-10s %s\n", "Date", "Score", "Level", "Duration")
	fmt.Println(strings.Repeat("─", 70))

	for _, h := range history {
		fmt.Printf("  %-25s \033[%sm%-8d\033[0m %-10s %ds\n",
			h.ScanDate.Format("2006-01-02 15:04:05"),
			riskColor(h.RiskScore), h.RiskScore, h.RiskLevel, h.Duration)
	}
	return nil
}

func showComparison(db *database.DB, target string) error {
	comp, err := db.Compare(target)
	if err != nil {
		return err
	}

	fmt.Printf("\n  Comparison: \033[96m%s\033[0m\n", target)
	fmt.Println(strings.Repeat("─", 50))
	fmt.Printf("  Previous Risk: \033[%sm%d/%d\033[0m (%s)\n",
		riskColor(comp.OldScore), comp.OldScore, 100, comp.OldLevel)
	fmt.Printf("  Current Risk:  \033[%sm%d/%d\033[0m (%s)\n",
		riskColor(comp.NewScore), comp.NewScore, 100, comp.NewLevel)

	for k, v := range comp.Changes {
		sign := "+"
		if v.Diff < 0 {
			sign = ""
		}
		color := "32"
		if v.Diff > 0 {
			color = "31"
		}
		fmt.Printf("  %s: %d -> %d (\033[%sm%s%d\033[0m)\n", k, v.Old, v.New, color, sign, v.Diff)
	}

	return nil
}

func riskColor(score int) string {
	switch {
	case score >= 80:
		return "31"
	case score >= 60:
		return "33"
	case score >= 40:
		return "93"
	default:
		return "32"
	}
}
