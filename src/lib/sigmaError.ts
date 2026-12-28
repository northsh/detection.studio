/**
 * Parse a raw Python/Sigma error into a structured, user-friendly message.
 */
export interface ParsedError {
  category: string;
  message: string;
  hint: string;
}

export function parseSigmaError(raw: string): ParsedError {
  if (!raw) return { category: "", message: "", hint: "" };

  // ── 1. Extract the final meaningful error line ──
  // Python tracebacks chain errors with "The above exception ..." blocks.
  // The last `sigma.*Error:` or `SigmaError:` line is the most relevant.
  const sigmaErrorMatch = raw.match(/sigma\.\w+\.\w+:\s*(.+?)$/m) ?? raw.match(/SigmaError:\s*(.+?)$/m);

  const errorBody = sigmaErrorMatch ? sigmaErrorMatch[1].trim() : raw.trim();

  // ── 2. Classify the error and extract an actionable detail ──

  // Pipeline / transformation errors
  const transformationMatch = errorBody.match(/Error processing custom pipeline:.*?Error in transformation:\s*(.+)/);
  if (transformationMatch) {
    const detail = transformationMatch[1].trim();

    // "X.__init__() got an unexpected keyword argument 'Y'"
    const unexpectedArg = detail.match(/(\w+)\.__init__\(\) got an unexpected keyword argument '(\w+)'/);
    if (unexpectedArg) {
      const transformClass = unexpectedArg[1]
        .replace(/Transformation$/, "")
        .replace(/([a-z])([A-Z])/g, "$1 $2")
        .toLowerCase();
      const badParam = unexpectedArg[2];
      return {
        category: "Pipeline Error",
        message: `The "${transformClass}" transformation does not accept the parameter "${badParam}".`,
        hint: `Remove or rename "${badParam}" in your pipeline YAML. Check the Sigma pipeline documentation for supported parameters for this transformation type.`,
      };
    }

    // "X.__init__() missing required argument: 'Y'"
    const missingArg = detail.match(/(\w+)\.__init__\(\) missing.*required.*argument.*'(\w+)'/);
    if (missingArg) {
      const transformClass = missingArg[1]
        .replace(/Transformation$/, "")
        .replace(/([a-z])([A-Z])/g, "$1 $2")
        .toLowerCase();
      const param = missingArg[2];
      return {
        category: "Pipeline Error",
        message: `The "${transformClass}" transformation requires the parameter "${param}".`,
        hint: `Add "${param}" to this transformation in your pipeline YAML.`,
      };
    }

    // Generic transformation error
    return {
      category: "Pipeline Error",
      message: detail,
      hint: "Review the transformation definition in your pipeline YAML.",
    };
  }

  // Pipeline processing rule N errors
  const processingRuleMatch = errorBody.match(/Error in processing rule (\d+):\s*(.+)/);
  if (processingRuleMatch) {
    return {
      category: "Pipeline Error",
      message: processingRuleMatch[2].trim(),
      hint: `Check transformation #${processingRuleMatch[1]} in your pipeline YAML.`,
    };
  }

  // Built-in pipeline loading errors
  const builtinPipelineMatch = errorBody.match(/Error loading built-in pipelines.*?:\s*(.+)/);
  if (builtinPipelineMatch) {
    return {
      category: "Pipeline Error",
      message: builtinPipelineMatch[1].trim(),
      hint: "Make sure the pipeline name is correct and available for your selected backend.",
    };
  }

  // Filter processing errors
  const filterMatch = errorBody.match(/Filter processing error:\s*(.+)/);
  if (filterMatch) {
    return {
      category: "Filter Error",
      message: filterMatch[1].trim(),
      hint: "Check the YAML syntax and field names in your filter definition.",
    };
  }

  // Backend / format errors
  const backendMatch = errorBody.match(/Backend '(\w+)' (.+)/);
  if (backendMatch) {
    return {
      category: "Backend Error",
      message: `Backend "${backendMatch[1]}" ${backendMatch[2]}`,
      hint: "Select a different backend or check your configuration.",
    };
  }

  const formatMatch = errorBody.match(/Output format '(\w+)' (.+)/);
  if (formatMatch) {
    return {
      category: "Format Error",
      message: `Output format "${formatMatch[1]}" ${formatMatch[2]}`,
      hint: "Check the available output formats for your selected backend.",
    };
  }

  // Correlation method errors
  const correlationMatch = errorBody.match(/Correlation method '(\w+)' (.+)/);
  if (correlationMatch) {
    return {
      category: "Correlation Error",
      message: `Correlation method "${correlationMatch[1]}" ${correlationMatch[2]}`,
      hint: "Check the available correlation methods for your selected backend.",
    };
  }

  // Rule reference errors (common in correlations)
  const ruleRefMatch = errorBody.match(/Rule '([^']+)' not found/);
  if (ruleRefMatch) {
    return {
      category: "Rule Error",
      message: `Referenced rule "${ruleRefMatch[1]}" was not found.`,
      hint: 'Make sure the referenced rule is included in the same file (separated by "---") or supplied alongside this rule.',
    };
  }

  // YAML parse errors
  const yamlMatch =
    errorBody.match(/YAML parsing error:\s*(.+)/i) ??
    errorBody.match(/yaml\.scanner\.ScannerError:\s*(.+)/i) ??
    errorBody.match(/yaml\.parser\.ParserError:\s*(.+)/i);
  if (yamlMatch) {
    return {
      category: "YAML Error",
      message: yamlMatch[1].trim(),
      hint: "Check your YAML syntax. Look for incorrect indentation, missing colons or invalid characters.",
    };
  }

  // Fallback: return the last line of the raw error as the message
  const lines = raw.trim().split("\n");
  const lastLine = lines[lines.length - 1].trim();
  // Strip Python exception class prefix if present
  const cleaned = lastLine.replace(/^[\w.]+Error:\s*/, "");

  return {
    category: "Error",
    message: cleaned || lastLine,
    hint: "",
  };
}
