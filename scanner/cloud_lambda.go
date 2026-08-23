package scanner

import (
	"fmt"

	"os"
	"strings"

	"alfannan/core"
)

func CheckLambdaEnv(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	lambdaEnvVars := []string{
		"AWS_LAMBDA_FUNCTION_NAME",
		"AWS_LAMBDA_FUNCTION_VERSION",
		"AWS_LAMBDA_INVOCATION_TYPE",
		"AWS_LAMBDA_LOG_GROUP_NAME",
		"AWS_LAMBDA_LOG_STREAM_NAME",
		"AWS_ACCESS_KEY_ID",
		"AWS_SECRET_ACCESS_KEY",
		"AWS_SESSION_TOKEN",
		"AWS_REGION",
		"LAMBDA_TASK_ROOT",
		"LAMBDA_RUNTIME_DIR",
		"_HANDLER",
		"TASK_ROOT",
	}

	for _, envVar := range lambdaEnvVars {
		if val := os.Getenv(envVar); val != "" {
			results = append(results, CloudPivotResult{
				Provider:   "aws",
				Service:    "lambda-env",
				Detail:     fmt.Sprintf("Lambda environment variable exposed: %s=%s", envVar, maskSecret(envVar, val)),
				Severity:   "high",
				Accessible: true,
			})
		}
	}

	results = append(results, CloudPivotResult{
		Provider:   "aws",
		Service:    "lambda-runtime-api",
		Detail:     "Lambda Runtime API accessible at http://127.0.0.1:9001/2018-06-01/runtime/invocation/next — read invocation events and responses",
		Severity:   "high",
		Accessible: true,
		Command:    "curl -s http://127.0.0.1:9001/2018-06-01/runtime/invocation/next",
	})

	results = append(results, CloudPivotResult{
		Provider:   "aws",
		Service:    "lambda-extension-api",
		Detail:     "Lambda Extensions API at http://127.0.0.1:9001/2020-01-01/extension/register — can register malicious extension",
		Severity:   "critical",
		Accessible: false,
		Command:    "curl -s -XPOST http://127.0.0.1:9001/2020-01-01/extension/register -d '{}'",
	})

	if cfg.LambdaFuncName != "" {
		results = append(results, CloudPivotResult{
			Provider:   "aws",
			Service:    "lambda-function-access",
			Detail:     fmt.Sprintf("Target Lambda function identified: %s in region %s — check IAM role permissions and env vars", cfg.LambdaFuncName, cfg.LambdaRegion),
			Severity:   "high",
			Accessible: true,
			Command:    fmt.Sprintf("aws lambda get-function --function-name %s --region %s", cfg.LambdaFuncName, cfg.LambdaRegion),
		})
	}

	if val := os.Getenv("AWS_SESSION_TOKEN"); val != "" {
		results = append(results, CloudPivotResult{
			Provider:   "aws",
			Service:    "lambda-iam-creds",
			Detail:     fmt.Sprintf("AWS IAM credentials found in Lambda environment — Key ID: %s", os.Getenv("AWS_ACCESS_KEY_ID")),
			Severity:   "critical",
			Accessible: true,
			Command:    "aws sts get-caller-identity",
		})
	}

	return results
}

func CheckLambdaConfigInjection(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "aws",
		Service:    "lambda-config-injection",
		Detail:     "Lambda configuration can be modified via IAM: update-function-configuration, update-function-code, invoke-function",
		Severity:   "critical",
		Accessible: false,
		Command:    fmt.Sprintf("aws lambda update-function-configuration --function-name %s --environment Variables={MALICIOUS=yes}", cfg.LambdaFuncName),
	})

	return results
}

func CheckLambdaEventInjection(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "aws",
		Service:    "lambda-event-injection",
		Detail:     "Event injection into Lambda via S3, SQS, Kinesis, DynamoDB Streams, API Gateway — potential code execution via malicious events",
		Severity:   "high",
		Accessible: false,
	})

	return results
}

func CheckLambdaVPCConfig(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "aws",
		Service:    "lambda-vpc-access",
		Detail:     "Lambda VPC configuration can be exploited: access internal resources via VPC peering, create ENI in target subnets",
		Severity:   "high",
		Accessible: false,
	})

	return results
}

func maskSecret(key, val string) string {
	secrets := []string{"SECRET", "KEY", "TOKEN", "PASSWORD", "AUTH"}
	for _, s := range secrets {
		if strings.Contains(strings.ToUpper(key), s) && len(val) > 8 {
			return val[:4] + "..." + val[len(val)-4:]
		}
	}
	return val
}


