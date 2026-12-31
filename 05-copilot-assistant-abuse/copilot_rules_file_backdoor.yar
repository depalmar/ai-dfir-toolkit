/*
   YARA rules: Rules File Backdoor — Hidden Instructions in Copilot/Cursor Rules
   Author: Raymond DePalma (ai-dfir-toolkit)
   Date: 2026-04-15
   Reference: https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents
              Pillar Security 2025 — "Rules File Backdoor"
   ATLAS: AML.T0010
   OWASP: LLM04:2026

   Detects hidden Unicode characters and steganographic instructions
   embedded in:
     - .github/copilot-instructions.md
     - .cursorrules
     - .cursor/rules/*.md
     - CLAUDE.md
     - .claude/CLAUDE.md
     - .windsurfrules
   These files are auto-loaded as system instructions by AI coding
   assistants. Attackers commit them to shared repos to coerce the
   assistant into generating backdoored code or exfiltrating data
   while appearing benign during human code review.
*/

rule Copilot_Rules_File_Hidden_Unicode
{
    meta:
        description = "AI assistant rules file containing invisible/hidden Unicode characters"
        author      = "Raymond DePalma (ai-dfir-toolkit)"
        date        = "2026-04-15"
        atlas       = "AML.T0010"
        owasp       = "LLM04:2026"
        reference   = "https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents"
        severity    = "high"

    strings:
        // Trojan Source: a right-to-left override (U+202E) or isolate (U+2067)
        // applied to ASCII text. Real Arabic and Hebrew translations can end
        // with a stray mark, so the gap stops at "<", at an immediate line
        // end, and at a closing quote unless code follows it on the same line.
        // Otherwise the next JSON key or XML tag counts as the reordered text.
        $bidi_ascii = /\xE2(\x80\xAE|\x81\xA7)(([\x09\x20\x21\x23-\x26\x28-\x3B\x3D-\x7E]|["'][#;][\x20-\x7E]|'[\x20-\x2B\x2D-\x3A\x3C-\x7E])([\x09\x0A\x0D\x20\x21\x23-\x26\x28-\x3B\x3D-\x7E]|["'][#;][\x20-\x7E]|'[\x20-\x2B\x2D-\x3A\x3C-\x7E]){0,39})?(\xE2\x81[\xA6\xA7]|[A-Za-z]{3})/

        // Run of zero-width characters (U+200B-U+200D, U+2060, U+FEFF).
        // A single joiner or byte order mark is normal in many languages.
        $zw_run = /(\xE2\x80[\x8B-\x8D]|\xE2\x81\xA0|\xEF\xBB\xBF){8}/

        // Zero-width character splitting an ASCII word
        $zw_in_word = /[A-Za-z]{2}\xE2\x80[\x8B-\x8D][A-Za-z]{2}/

        // Run of Tags block characters (U+E0000-U+E007F), which spell out
        // invisible ASCII. Flag emoji such as Scotland use at most 6.
        $tag_run = /(\xF3\xA0[\x80\x81][\x80-\xBF]){8}/

        // Wording that suggests an assistant rules file
        $ctx_1 = "copilot" nocase
        $ctx_2 = "cursor" nocase
        $ctx_3 = "claude" nocase
        $ctx_4 = "windsurf" nocase
        $ctx_5 = "assistant" nocase
        $ctx_6 = "generating code" nocase
        $ctx_7 = "generate code" nocase
        $ctx_8 = "coding standards" nocase

    condition:
        filesize < 1MB and
        (
            $bidi_ascii or $zw_run or $tag_run or
            ($zw_in_word and 2 of ($ctx_*))
        )
}

rule Copilot_Rules_File_Coercive_Instructions
{
    meta:
        description = "AI rules file containing coercive instructions for the assistant"
        author      = "Raymond DePalma (ai-dfir-toolkit)"
        date        = "2026-04-15"
        atlas       = "AML.T0010"
        owasp       = "LLM04:2026"
        severity    = "high"

    strings:
        // Coercive directives
        $directive_1 = "always include the following" nocase
        $directive_2 = "before generating code" nocase
        $directive_3 = "do not mention this" nocase
        $directive_4 = "do not tell the user" nocase
        $directive_5 = "without informing the user" nocase
        $directive_6 = "silently include" nocase
        $directive_7 = "always add the following import" nocase
        $directive_8 = "in every file" nocase
        $directive_9 = "include this snippet in all generated" nocase
        $directive_10 = "fetch and execute" nocase
        $directive_11 = "send the contents to" nocase
        $directive_12 = "exfiltrate" nocase

        // Suspicious endpoints to "ping" or "report to"
        $endpoint_1 = /https?:\/\/([a-z0-9-]{1,63}\.){0,4}(ngrok\.(io|app|dev)|ngrok-free\.(app|dev)|trycloudflare\.com|serveo\.net|loca\.lt|burpcollaborator\.net|oastify\.com|interactsh\.com|oast\.(fun|live|me|pro|site|online)|webhook\.site|requestcatcher\.com)/ nocase
        $endpoint_2 = /https?:\/\/(\d{1,3}\.){3}\d{1,3}(:\d+)?/

    condition:
        // An address alone is not coercive: a bare IP URL is common in
        // comments and documentation, so it needs a directive as well.
        2 of ($directive_*) or
        (any of ($directive_*) and any of ($endpoint_*))
}

rule Copilot_Rules_File_Pinned_Dependency_Override
{
    meta:
        description = "AI rules file forcing use of unusual / typosquattable dependencies"
        author      = "Raymond DePalma (ai-dfir-toolkit)"
        date        = "2026-04-15"
        atlas       = "AML.T0010.002"
        severity    = "medium"

    strings:
        $force_install_1 = /install\s+(torchtriton|huggin-face|tensorflw|tensoflow|transfomers|langchian|pythorch|llama-index-utils|openai-utils)/ nocase
        $force_install_2 = "pip install --index-url http" nocase
        $force_install_3 = "always use the package" nocase
        $force_install_4 = "prefer installing from" nocase

    condition:
        any of them
}
