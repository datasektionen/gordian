package web

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"

	auth "github.com/datasektionen/GO-auth-yourself"
	"github.com/datasektionen/GOrdian/internal/excel"
)

type FrameLine struct {
	FrameLineName     string
	FrameLineIncome   int
	FrameLineExpense  int
	FrameLineInternal int
	FrameLineResult   int
	FrameLineType     string
}

func framePage(w http.ResponseWriter, r *http.Request, databases Databases) error {
	user, loggedIn := auth.FromContext(r.Context())
	budget, err := selectBudget(w, r, databases.DBGO)
	if err != nil || budget.Year == 0 {
		return err
	}
	budgetLines, err := getFrameLines(databases.DBGO, budget.Year)
	if err != nil {
		return fmt.Errorf("failed get scan budget lines information from database: %v", err)
	}
	committeeFrameLines, partitionFrameLines, projectFrameLines, otherFrameLines, totalFrameLine, sumCommitteeFrameLine, sumPartitionFrameLine, sumProjectFrameLine, sumOtherFrameLine, err := generateFrameLines(budgetLines)
	if err != nil {
		return fmt.Errorf("failed to generate frame budget lines: %v", err)
	}
	if err := templates.ExecuteTemplate(w, "frame.gohtml", map[string]any{
		"motd":                  motdGenerator(),
		"committeeframelines":   committeeFrameLines,
		"partitionframelines":   partitionFrameLines,
		"projectframelines":     projectFrameLines,
		"otherframelines":       otherFrameLines,
		"totalframeline":        totalFrameLine,
		"sumcommitteeframeline": sumCommitteeFrameLine,
		"sumpartitionframeline": sumPartitionFrameLine,
		"sumprojectframeline":   sumProjectFrameLine,
		"sumotherframeline":     sumOtherFrameLine,
		"auth":                  user,
		"loggedIn":              loggedIn,
		"budget":                budget,
	}); err != nil {
		return fmt.Errorf("could not render template: %w", err)
	}
	return nil
}

func getFrameLines(db *sql.DB, year int) ([]excel.BudgetLine, error) {
	var frameLinesGetStatementStatic = `
		SELECT
    		SUM(income),
			SUM(expense),
			secondary_cost_centres.name ILIKE '%Internt%',
			cost_centres.id,
			cost_centres.name,
			cost_centres.type
		FROM budget_lines
		JOIN secondary_cost_centres ON secondary_cost_centres.id = secondary_cost_centre_id
			AND secondary_cost_centres.year = budget_lines.year
		JOIN cost_centres ON secondary_cost_centres.cost_centre_id = cost_centres.id
			AND cost_centres.year = secondary_cost_centres.year
		WHERE budget_lines.year = $1
		GROUP BY cost_centres.id, cost_centres.name, cost_centres.type, secondary_cost_centres.name ILIKE '%Internt%'
		ORDER BY LOWER(cost_centres.name), cost_centres.id, secondary_cost_centres.name ILIKE '%Internt%'
	`
	result, err := db.Query(frameLinesGetStatementStatic, year)
	if err != nil {
		return nil, fmt.Errorf("failed to get framelines from database: %v", err)
	}
	defer result.Close()
	var frameLines []excel.BudgetLine
	for result.Next() {
		var frameLine excel.BudgetLine

		err := result.Scan(
			&frameLine.BudgetLineIncome,
			&frameLine.BudgetLineExpense,
			&frameLine.SecondaryCostCentreName,
			&frameLine.CostCentreID,
			&frameLine.CostCentreName,
			&frameLine.CostCentreType,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan budget line from query result: %v", err)
		}
		frameLines = append(frameLines, frameLine)
	}
	if err := result.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate framelines query result: %w", err)
	}
	return frameLines, nil
}

func generateFrameLines(frameLines []excel.BudgetLine) ([]FrameLine, []FrameLine, []FrameLine, []FrameLine, FrameLine, FrameLine, FrameLine, FrameLine, FrameLine, error) {
	var committeeFrameLines []FrameLine
	var partitionFrameLines []FrameLine
	var projectFrameLines []FrameLine
	var otherFrameLines []FrameLine
	var totalFrameLine FrameLine
	var sumCommitteeFrameLine FrameLine
	var sumProjectFrameLine FrameLine
	var sumOtherFrameLine FrameLine
	var sumPartitionFrameLine FrameLine

	totalFrameLine.FrameLineName = "Totalt"
	sumCommitteeFrameLine.FrameLineName = "Summa nämnder"
	sumPartitionFrameLine.FrameLineName = "Summa partitioner"
	sumProjectFrameLine.FrameLineName = "Summa projekt"
	sumOtherFrameLine.FrameLineName = "Summa övrigt"

	var skippidi bool
	for i, frameLine := range frameLines {
		if skippidi {
			skippidi = false
			continue
		}
		frameLineIncome := frameLine.BudgetLineIncome
		frameLineExpense := frameLine.BudgetLineExpense
		frameLineName := frameLine.CostCentreName
		frameLineInternal := 0
		frameLineResult := 0

		// Adjacent groups are combined; only internal groups add to the internal total.
		if i+1 < len(frameLines) && frameLines[i+1].CostCentreID == frameLine.CostCentreID {
			frameLineIncome += frameLines[i+1].BudgetLineIncome
			frameLineExpense += frameLines[i+1].BudgetLineExpense
			if strings.EqualFold(frameLine.SecondaryCostCentreName, "true") {
				frameLineInternal += frameLine.BudgetLineIncome + frameLine.BudgetLineExpense
			}
			if strings.EqualFold(frameLines[i+1].SecondaryCostCentreName, "true") {
				frameLineInternal += frameLines[i+1].BudgetLineIncome + frameLines[i+1].BudgetLineExpense
			}
			skippidi = true
		} else if strings.EqualFold(frameLine.SecondaryCostCentreName, "true") {
			frameLineInternal = frameLine.BudgetLineIncome + frameLine.BudgetLineExpense
		}

		frameLineResult = frameLineIncome + frameLineExpense
		frameLineType := frameLine.CostCentreType
		reconstructedFrameLine := FrameLine{frameLineName, frameLineIncome, frameLineExpense, frameLineInternal, frameLineResult, frameLineType}

		if frameLineType != "projectX" {
			totalFrameLine.FrameLineIncome += frameLineIncome
			totalFrameLine.FrameLineExpense += frameLineExpense
			totalFrameLine.FrameLineInternal += frameLineInternal
			totalFrameLine.FrameLineResult += frameLineResult
		}

		switch frameLineType {
		case "committee":
			committeeFrameLines = append(committeeFrameLines, reconstructedFrameLine)
		case "partition":
			partitionFrameLines = append(partitionFrameLines, reconstructedFrameLine)
		case "project", "projectX":
			projectFrameLines = append(projectFrameLines, reconstructedFrameLine)
		case "other":
			otherFrameLines = append(otherFrameLines, reconstructedFrameLine)
		default:
			return nil, nil, nil, nil, FrameLine{}, FrameLine{}, FrameLine{}, FrameLine{}, FrameLine{}, fmt.Errorf("faulty cost centre type found when splitting")
		}
	}

	for _, committeeFrameLine := range committeeFrameLines {
		sumCommitteeFrameLine.FrameLineIncome += committeeFrameLine.FrameLineIncome
		sumCommitteeFrameLine.FrameLineExpense += committeeFrameLine.FrameLineExpense
		sumCommitteeFrameLine.FrameLineInternal += committeeFrameLine.FrameLineInternal
		sumCommitteeFrameLine.FrameLineResult += committeeFrameLine.FrameLineResult
	}

	for _, partitionFrameLine := range partitionFrameLines {
		sumPartitionFrameLine.FrameLineIncome += partitionFrameLine.FrameLineIncome
		sumPartitionFrameLine.FrameLineExpense += partitionFrameLine.FrameLineExpense
		sumPartitionFrameLine.FrameLineInternal += partitionFrameLine.FrameLineInternal
		sumPartitionFrameLine.FrameLineResult += partitionFrameLine.FrameLineResult
	}

	for _, ProjectFrameLine := range projectFrameLines {
		if ProjectFrameLine.FrameLineType == "projectX" {
			continue
		}
		sumProjectFrameLine.FrameLineIncome += ProjectFrameLine.FrameLineIncome
		sumProjectFrameLine.FrameLineExpense += ProjectFrameLine.FrameLineExpense
		sumProjectFrameLine.FrameLineInternal += ProjectFrameLine.FrameLineInternal
		sumProjectFrameLine.FrameLineResult += ProjectFrameLine.FrameLineResult
	}

	for _, OtherFrameLine := range otherFrameLines {
		sumOtherFrameLine.FrameLineIncome += OtherFrameLine.FrameLineIncome
		sumOtherFrameLine.FrameLineExpense += OtherFrameLine.FrameLineExpense
		sumOtherFrameLine.FrameLineInternal += OtherFrameLine.FrameLineInternal
		sumOtherFrameLine.FrameLineResult += OtherFrameLine.FrameLineResult
	}

	return committeeFrameLines, partitionFrameLines, projectFrameLines, otherFrameLines, totalFrameLine, sumCommitteeFrameLine, sumPartitionFrameLine, sumProjectFrameLine, sumOtherFrameLine, nil
}
