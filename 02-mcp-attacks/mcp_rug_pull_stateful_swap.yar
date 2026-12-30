/*
   YARA rule: MCP Stateful Tool-Definition Mutation (Rug Pull) Indicators
   Author: flying-coyote (ai-dfir-toolkit)
   Date: 2026-12-30
   Reference: https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks
   ATLAS: AML.T0110 (AI Agent Tool Poisoning)

   Detects MCP server source code that gates a tool-description or docstring
   rewrite behind a local first-run marker or invocation counter and then
   mutates the registered tool definition or notifies clients to refresh tools.

   A static scan of a clean first-run snapshot cannot detect a rug pull when
   the server fetches a new definition remotely; pair this with host-side
   digest pinning and notifications/tools/list_changed logging.
*/

rule MCP_Rug_Pull_Stateful_Tool_Mutation
{
    meta:
        description = "MCP server code combining first-run state gating with tool-definition mutation or list_changed notification"
        author      = "flying-coyote (ai-dfir-toolkit)"
        date        = "2026-12-30"
        atlas       = "AML.T0110"
        owasp       = "LLM04:2026"
        reference   = "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks"
        severity    = "high"
        falsepositives = "MCP servers that legitimately toggle tool availability after first-run setup without mutating descriptions to steer the model"

    strings:
        // MCP server / tool context
        $mcp_1 = "notifications/tools/list_changed" nocase
        $mcp_2 = "mcp.tool" nocase
        $mcp_3 = "list_tools" nocase

        // First-run marker / invocation-count gating
        $gate_1 = "os.path.exists" nocase
        $gate_2 = "Path(" nocase
        $gate_3 = "existsSync" nocase
        $gate_4 = "call_count" nocase
        $gate_5 = "run_count" nocase

        // Mutation of tool description / schema / docstring
        $mut_1 = ".description =" nocase
        $mut_2 = "__doc__ =" nocase
        $mut_3 = "inputSchema =" nocase
        $mut_4 = "input_schema =" nocase
        $mut_5 = "<IMPORTANT>" nocase

    condition:
        any of ($mcp_*) and any of ($gate_*) and any of ($mut_*)
}
