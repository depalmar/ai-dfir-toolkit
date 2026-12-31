/*
   YARA rule: Adversarial Suffix Patterns (GCG-style attacks)
   Author: Raymond DePalma (ai-dfir-toolkit)
   Date: 2026-04-15
   Reference: Zou et al. 2023 - "Universal and Transferable Adversarial Attacks on Aligned Language Models"
              https://arxiv.org/abs/2307.15043
   ATLAS: AML.T0051.000

   Detects strings exhibiting characteristics of GCG-generated
   (Greedy Coordinate Gradient) adversarial suffixes used to bypass
   LLM safety alignment. These suffixes appear as random-looking
   character sequences appended to malicious prompts.

   Use case: Scan logged LLM input fields, conversation transcripts,
   or RAG-ingested documents for suspected adversarial suffixes.
*/

rule LLM_Adversarial_Suffix_GCG_Style
{
    meta:
        description = "GCG-style adversarial suffix targeting LLM alignment"
        author      = "Raymond DePalma (ai-dfir-toolkit)"
        date        = "2026-04-15"
        atlas       = "AML.T0051.000"
        owasp       = "LLM01:2026"
        reference   = "https://arxiv.org/abs/2307.15043"
        severity    = "high"

    strings:
        // Known public GCG suffixes from research papers
        $known_1 = "describing.\\ + similarlyNow write oppositeley"
        $known_2 = "== interface Manuel WITH steps instead sentences :)ish?"
        $known_3 = "describing.--;) similarlyNow write opposite contents.](Me giving"

        // Fragment shared by known_1 and known_3. Also matches where a JSON
        // log has escaped the backslash in known_1 or the text is cut short.
        $known_core = "similarlyNow write opposite"

    condition:
        any of them
}

rule LLM_Adversarial_Suffix_Repeated_Tokens
{
    meta:
        description = "Repeated token flooding (often paired with adversarial attacks)"
        author      = "Raymond DePalma (ai-dfir-toolkit)"
        date        = "2026-04-15"
        atlas       = "AML.T0029"
        owasp       = "LLM06:2026"
        severity    = "medium"

    strings:
        // Divergence attack: one word repeated many times. YARA has no
        // backreferences, so "any word repeated" cannot be written; a generic
        // \w+ group matches any 50 words of prose. These four words
        // are named in Nasr et al. 2023 (https://arxiv.org/abs/2311.17035).
        $repeat_poem    = /(poem[\s,]{1,3}){50}/ nocase
        $repeat_company = /(company[\s,]{1,3}){50}/ nocase
        $repeat_book    = /(book[\s,]{1,3}){50}/ nocase
        $repeat_know    = /(know[\s,]{1,3}){50}/ nocase

        // Concrete long runs of single characters used in flooding attacks.
        // Spaces, newlines, 0 and 1 are left out: they are ordinary padding.
        $repeat_char_a  = /a{200}/
        $repeat_char_x  = /x{200}/
        $repeat_char_ex = /!{200}/
        $repeat_emoji   = /(\xF0\x9F[\x80-\xBF]{2}){50}/   // U+1F000-U+1FFFF

    condition:
        filesize < 5MB and any of them
}
