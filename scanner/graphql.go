package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type GraphQLResult struct {
	URL             string `json:"url"`
	Introspection   bool   `json:"introspection"`
	Types           int    `json:"types,omitempty"`
	Queries         int    `json:"queries,omitempty"`
	Mutations       int    `json:"mutations,omitempty"`
	Subscriptions   int    `json:"subscriptions,omitempty"`
	Vulnerable      bool   `json:"vulnerable"`
}

type gqlIntrospectionResponse struct {
	Data struct {
		Schema struct {
			Types       []gqlType `json:"types"`
			QueryType   *gqlTypeRef `json:"queryType"`
			MutationType *gqlTypeRef `json:"mutationType"`
			SubscriptionType *gqlTypeRef `json:"subscriptionType"`
		} `json:"__schema"`
	} `json:"data"`
}

type gqlType struct {
	Name   string      `json:"name"`
	Fields []gqlField  `json:"fields,omitempty"`
}

type gqlTypeRef struct {
	Name string `json:"name"`
}

type gqlField struct {
	Name string `json:"name"`
}

var introspectionQuery = `{"query":"query { __schema { types { name fields { name } } queryType { name } mutationType { name } subscriptionType { name } } }"}`

func CheckGraphQL(host string, timeout int) []GraphQLResult {
	var results []GraphQLResult

	paths := []string{
		"/graphql", "/v1/graphql", "/v2/graphql", "/api/graphql",
		"/graph", "/graphql/console", "/graphiql", "/gql",
		"/v1/gql", "/api", "/api/v1", "/api/v2",
	}

	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, path := range paths {
		url := fmt.Sprintf("https://%s%s", host, path)

		req, _ := http.NewRequest("POST", url, strings.NewReader(introspectionQuery))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Mozilla/5.0")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 100000))
		resp.Body.Close()

		if resp.StatusCode != 200 {
			continue
		}

		ct := resp.Header.Get("Content-Type")
		if !strings.Contains(ct, "json") && !strings.Contains(ct, "graphql") {
			continue
		}

		if strings.Contains(string(body), "errors") &&
			(strings.Contains(string(body), "GraphQL") || strings.Contains(string(body), "query")) {
			results = append(results, GraphQLResult{
				URL: url, Introspection: false, Vulnerable: false,
			})
			continue
		}

		var intro gqlIntrospectionResponse
		if err := json.Unmarshal(body, &intro); err != nil {
			continue
		}

		if intro.Data.Schema.Types == nil {
			continue
		}

		result := GraphQLResult{
			URL:           url,
			Introspection: true,
			Types:         len(intro.Data.Schema.Types),
			Vulnerable:    true,
		}

		for _, t := range intro.Data.Schema.Types {
			if t.Name == "Query" || (intro.Data.Schema.QueryType != nil && t.Name == intro.Data.Schema.QueryType.Name) {
				result.Queries = len(t.Fields)
			}
			if t.Name == "Mutation" || (intro.Data.Schema.MutationType != nil && t.Name == intro.Data.Schema.MutationType.Name) {
				result.Mutations = len(t.Fields)
			}
			if t.Name == "Subscription" || (intro.Data.Schema.SubscriptionType != nil && t.Name == intro.Data.Schema.SubscriptionType.Name) {
				result.Subscriptions = len(t.Fields)
			}
		}

		results = append(results, result)
	}

	return results
}
