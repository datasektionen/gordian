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
}

func (sum *FrameLine) add(line FrameLine) {
	sum.FrameLineIncome += line.FrameLineIncome
	sum.FrameLineExpense += line.FrameLineExpense
	sum.FrameLineInternal += line.FrameLineInternal
	sum.FrameLineResult += line.FrameLineResult
}

type frameBudget struct {
	committees, partitions, projects, projectsX, other []FrameLine
	sumCommittees, sumPartitions, sumProjects          FrameLine
	sumProjectsX, sumOther, total                      FrameLine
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
	frame, err := generateFrameLines(budgetLines)
	if err != nil {
		return fmt.Errorf("failed to generate frame budget lines: %v", err)
	}
	if err := templates.ExecuteTemplate(w, "frame.gohtml", map[string]any{
		"motd":                  motdGenerator(),
		"committeeframelines":   frame.committees,
		"partitionframelines":   frame.partitions,
		"projectframelines":     frame.projects,
		"projectxframelines":    frame.projectsX,
		"otherframelines":       frame.other,
		"totalframeline":        frame.total,
		"sumcommitteeframeline": frame.sumCommittees,
		"sumpartitionframeline": frame.sumPartitions,
		"sumprojectframeline":   frame.sumProjects,
		"sumprojectxframeline":  frame.sumProjectsX,
		"sumotherframeline":     frame.sumOther,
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

func generateFrameLines(frameLines []excel.BudgetLine) (frameBudget, error) {
	frame := frameBudget{
		total:         FrameLine{FrameLineName: "Totalt"},
		sumCommittees: FrameLine{FrameLineName: "Nämnder"},
		sumPartitions: FrameLine{FrameLineName: "Partitioner"},
		sumProjects:   FrameLine{FrameLineName: "Projekt"},
		sumProjectsX:  FrameLine{FrameLineName: "Projekt utanför året"},
		sumOther:      FrameLine{FrameLineName: "Övrigt"},
	}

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

		frameLineResult := frameLineIncome + frameLineExpense
		frameLineType := frameLine.CostCentreType
		line := FrameLine{frameLineName, frameLineIncome, frameLineExpense, frameLineInternal, frameLineResult}

		if frameLineType != "projectX" {
			frame.total.add(line)
		}

		switch frameLineType {
		case "committee":
			frame.committees = append(frame.committees, line)
			frame.sumCommittees.add(line)
		case "partition":
			frame.partitions = append(frame.partitions, line)
			frame.sumPartitions.add(line)
		case "project":
			frame.projects = append(frame.projects, line)
			frame.sumProjects.add(line)
		case "projectX":
			frame.projectsX = append(frame.projectsX, line)
			frame.sumProjectsX.add(line)
		case "other":
			frame.other = append(frame.other, line)
			frame.sumOther.add(line)
		default:
			return frameBudget{}, fmt.Errorf("faulty cost centre type found when splitting")
		}
	}

	return frame, nil
}
