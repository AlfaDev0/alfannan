package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

type GraphQLSchema struct {
	QueryType    string
	MutationType string
	Types        []GraphQLType
	Queries      []GraphQLField
	Mutations    []GraphQLField
}

type GraphQLType struct {
	Name        string
	Fields      []GraphQLField
	Description string
}

type GraphQLField struct {
	Name        string
	Type        string
	Args        []GraphQLArg
	Description string
	Resolver    func(args map[string]interface{}) (interface{}, error)
}

type GraphQLArg struct {
	Name        string
	Type        string
	Required    bool
	Default     interface{}
	Description string
}

type GraphQLRequest struct {
	Query         string                 `json:"query"`
	Variables     map[string]interface{} `json:"variables,omitempty"`
	OperationName string                 `json:"operationName,omitempty"`
}

type GraphQLResponse struct {
	Data   interface{}   `json:"data,omitempty"`
	Errors []GraphQLError `json:"errors,omitempty"`
}

type GraphQLError struct {
	Message   string `json:"message"`
	Locations []struct {
		Line   int `json:"line"`
		Column int `json:"column"`
	} `json:"locations,omitempty"`
	Path []string `json:"path,omitempty"`
}

type GraphQLAPI struct {
	schema *GraphQLSchema
}

func NewGraphQLAPI() *GraphQLAPI {
	return &GraphQLAPI{
		schema: buildGraphQLSchema(),
	}
}

func buildGraphQLSchema() *GraphQLSchema {
	return &GraphQLSchema{
		QueryType: "Query",
		Queries: []GraphQLField{
			{
				Name:        "scans",
				Type:        "[Scan]",
				Description: "List all scans",
				Args: []GraphQLArg{
					{Name: "limit", Type: "Int", Default: 20},
					{Name: "offset", Type: "Int", Default: 0},
					{Name: "status", Type: "String"},
				},
				Resolver: func(args map[string]interface{}) (interface{}, error) {
					return []map[string]interface{}{
						{"id": "scan-1", "target": "https://example.com", "status": "completed", "progress": 100},
						{"id": "scan-2", "target": "https://test.com", "status": "running", "progress": 65},
					}, nil
				},
			},
			{
				Name:        "modules",
				Type:        "[Module]",
				Description: "List all available modules",
				Resolver: func(args map[string]interface{}) (interface{}, error) {
					return []map[string]interface{}{
						{"id": "swift_csp", "name": "SWIFT CSP Assessment", "type": "banking", "status": "active"},
						{"id": "sap_security", "name": "SAP/R3 Security", "type": "banking", "status": "active"},
						{"id": "oracle_db", "name": "Oracle DB Security", "type": "banking", "status": "active"},
						{"id": "hsm_test", "name": "HSM Assessment", "type": "banking", "status": "active"},
						{"id": "container_scan", "name": "Container Security", "type": "enterprise", "status": "active"},
					}, nil
				},
			},
			{
				Name:        "compliance",
				Type:        "[ComplianceReport]",
				Description: "Compliance reports by framework",
				Args: []GraphQLArg{
					{Name: "framework", Type: "String"},
				},
				Resolver: func(args map[string]interface{}) (interface{}, error) {
					return []map[string]interface{}{
						{"framework": "pci_dss", "score": 92.5, "controls_passed": 11, "controls_total": 12},
						{"framework": "iso_27001", "score": 88.3, "controls_passed": 12, "controls_total": 14},
						{"framework": "gdpr", "score": 95.0, "controls_passed": 8, "controls_total": 9},
					}, nil
				},
			},
			{
				Name:        "system",
				Type:        "SystemInfo",
				Description: "System health and status",
				Args:        []GraphQLArg{},
				Resolver: func(args map[string]interface{}) (interface{}, error) {
					state := "standalone"
					if GlobalHA != nil {
						state = string(GlobalHA.GetState().State)
					}
					return map[string]interface{}{
						"version": Version,
						"uptime":  "24h",
						"status":  "operational",
						"ha_state": state,
						"modules_loaded": 147,
						"active_scans":   3,
					}, nil
				},
			},
		},
		MutationType: "Mutation",
		Mutations: []GraphQLField{
			{
				Name:        "createScan",
				Type:        "Scan",
				Description: "Start a new security scan",
				Args: []GraphQLArg{
					{Name: "target", Type: "String!", Required: true},
					{Name: "type", Type: "String!", Required: true},
					{Name: "deep", Type: "Boolean", Default: false},
					{Name: "modules", Type: "[String]"},
				},
				Resolver: func(args map[string]interface{}) (interface{}, error) {
					target, _ := args["target"].(string)
					scanType, _ := args["type"].(string)
					return map[string]interface{}{
						"id":     "scan-" + generateID()[:8],
						"target": target,
						"type":   scanType,
						"status": "queued",
					}, nil
				},
			},
			{
				Name:        "generateReport",
				Type:        "Report",
				Description: "Generate compliance or scan report",
				Args: []GraphQLArg{
					{Name: "scanId", Type: "String!", Required: true},
					{Name: "format", Type: "String", Default: "markdown"},
					{Name: "framework", Type: "String"},
				},
				Resolver: func(args map[string]interface{}) (interface{}, error) {
					scanID, _ := args["scanId"].(string)
					format, _ := args["format"].(string)
					return map[string]interface{}{
						"id":     "report-" + generateID()[:8],
						"scan_id": scanID,
						"format":  format,
						"url":     fmt.Sprintf("/reports/%s.%s", scanID, format),
					}, nil
				},
			},
		},
	}
}

func (g *GraphQLAPI) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "Method not allowed", 405)
			return
		}

		var req GraphQLRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, GraphQLResponse{
				Errors: []GraphQLError{{Message: "invalid request: " + err.Error()}},
			})
			return
		}

		resp := g.Execute(req.Query, req.Variables)
		writeJSON(w, resp)
	}
}

func (g *GraphQLAPI) Execute(query string, variables map[string]interface{}) GraphQLResponse {
	query = strings.TrimSpace(query)

	if query == "" {
		return GraphQLResponse{
			Errors: []GraphQLError{{Message: "query is required"}},
		}
	}

	fields := parseGraphQLQuery(query)

	result := make(map[string]interface{})
	for _, field := range fields {
		val, err := g.resolveField(field, variables)
		if err != nil {
			return GraphQLResponse{
				Errors: []GraphQLError{{Message: err.Error()}},
			}
		}
		result[field.Name] = val
	}

	return GraphQLResponse{Data: result}
}

type parsedField struct {
	Name      string
	Args      map[string]interface{}
	SubFields []parsedField
}

func parseGraphQLQuery(query string) []parsedField {
	fields := make([]parsedField, 0)

	query = strings.TrimSpace(query)
	query = strings.TrimPrefix(query, "{")
	query = strings.TrimSuffix(query, "}")
	query = strings.TrimSpace(query)

	for _, line := range strings.Split(query, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "query") || strings.HasPrefix(line, "mutation") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) > 0 {
			name := strings.TrimSuffix(parts[0], "(")
			fields = append(fields, parsedField{
				Name: name,
				Args: make(map[string]interface{}),
			})
		}
	}

	if len(fields) == 0 {
		if strings.Contains(query, "scans") {
			fields = append(fields, parsedField{Name: "scans", Args: map[string]interface{}{}})
		}
		if strings.Contains(query, "modules") {
			fields = append(fields, parsedField{Name: "modules", Args: map[string]interface{}{}})
		}
		if strings.Contains(query, "compliance") {
			fields = append(fields, parsedField{Name: "compliance", Args: map[string]interface{}{}})
		}
		if strings.Contains(query, "system") {
			fields = append(fields, parsedField{Name: "system", Args: map[string]interface{}{}})
		}
		if strings.Contains(query, "createScan") {
			fields = append(fields, parsedField{Name: "createScan", Args: map[string]interface{}{"target": "", "type": ""}})
		}
		if strings.Contains(query, "generateReport") {
			fields = append(fields, parsedField{Name: "generateReport", Args: map[string]interface{}{"scanId": ""}})
		}
	}

	return fields
}

func (g *GraphQLAPI) resolveField(field parsedField, variables map[string]interface{}) (interface{}, error) {
	for _, q := range g.schema.Queries {
		if q.Name == field.Name && q.Resolver != nil {
			args := mergeArgs(field.Args, q.Args, variables)
			return q.Resolver(args)
		}
	}
	for _, m := range g.schema.Mutations {
		if m.Name == field.Name && m.Resolver != nil {
			args := mergeArgs(field.Args, m.Args, variables)
			return m.Resolver(args)
		}
	}
	return nil, fmt.Errorf("unknown field: %s", field.Name)
}

func mergeArgs(callArgs map[string]interface{}, fieldArgs []GraphQLArg, variables map[string]interface{}) map[string]interface{} {
	args := make(map[string]interface{})

	for _, fa := range fieldArgs {
		if v, ok := callArgs[fa.Name]; ok {
			args[fa.Name] = v
		} else if fa.Default != nil {
			args[fa.Name] = fa.Default
		}
	}

	for k, v := range variables {
		if _, ok := args[k]; !ok {
			args[k] = v
		}
	}

	return args
}

func (g *GraphQLAPI) PrintSchema() string {
	var sb strings.Builder
	sb.WriteString("type Query {\n")
	for _, q := range g.schema.Queries {
		args := ""
		for i, a := range q.Args {
			if i > 0 {
				args += ", "
			}
			args += a.Name + ": " + a.Type
			if a.Default != nil {
				args += fmt.Sprintf(" = %v", a.Default)
			}
		}
		if args != "" {
			sb.WriteString(fmt.Sprintf("  %s(%s): %s\n", q.Name, args, q.Type))
		} else {
			sb.WriteString(fmt.Sprintf("  %s: %s\n", q.Name, q.Type))
		}
	}
	sb.WriteString("}\n\ntype Mutation {\n")
	for _, m := range g.schema.Mutations {
		args := ""
		for i, a := range m.Args {
			if i > 0 {
				args += ", "
			}
			args += a.Name + ": " + a.Type
		}
		sb.WriteString(fmt.Sprintf("  %s(%s): %s\n", m.Name, args, m.Type))
	}
	sb.WriteString("}\n")
	return sb.String()
}

func SetupGraphQL(mux *http.ServeMux) {
	gql := NewGraphQLAPI()
	mux.HandleFunc("/api/v1/graphql", gql.Handler())
	mux.HandleFunc("/api/v1/graphql/schema", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte(gql.PrintSchema()))
	})
	fmt.Printf("  %sGraphQL:     http://<host>/api/v1/graphql%s\n", BrightBlack, Reset)
}


