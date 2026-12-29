package com.codesight.service;

import com.codesight.dto.AnalyzeRequest;
import com.codesight.model.Finding;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.regex.Pattern;

@Service
public class AnalyzerService {
    private record Rule(String regex, String id, String title, String fix,
                        String severity, String category, int flags) {
        Pattern pattern() { return Pattern.compile(regex, flags); }
    }

    private static final int CI = Pattern.CASE_INSENSITIVE | Pattern.DOTALL;
    private final GroqAiService groqAi;

    public AnalyzerService(GroqAiService groqAi) { this.groqAi = groqAi; }

    private final List<Rule> rules = List.of(
        new Rule("rejectUnauthorized\\s*:\\s*false|InsecureSkipVerify\\s*:\\s*true|CURLOPT_SSL_VERIFYPEER\\s*,\\s*false", "DISABLED_CERT_VERIFY", "TLS certificate verification disabled", "Enable certificate verification and configure a trusted CA. Do not disable TLS verification in production.", "HIGH", "Security", CI),
        new Rule("innerHTML\\s*=|document\\.write\\s*\\(", "DOM_XSS", "Potential DOM-based cross-site scripting", "Avoid inserting untrusted input as HTML. Use textContent or a well-maintained HTML sanitizer.", "HIGH", "Security", CI),
        new Rule("(?i)SELECT\\s+.{0,180}(\\+\\s*\\w+|\\$\\w+|\\.\\s*\\$)", "SQL_INJECTION", "Potential SQL injection", "Use parameterized queries or prepared statements; never concatenate untrusted input into SQL." , "HIGH", "Security", CI),
        new Rule("(?i)(password|api[_-]?key|secret|token)\\s*[:=]\\s*['\"][^'\"]{4,}['\"]", "HARDCODED_SECRET", "Possible hardcoded credential or secret", "Move secrets to environment variables or a managed secret store and rotate exposed credentials.", "HIGH", "Security", CI),
        new Rule("\\beval\\s*\\(|new\\s+Function\\s*\\(|Runtime\\.getRuntime\\(\\)\\.exec\\s*\\(", "DYNAMIC_EXECUTION", "Dynamic code or command execution", "Avoid evaluating dynamic input. Use fixed commands and safely pass validated arguments.", "HIGH", "Security", CI),
        new Rule("(?i)http://(?!localhost|127\\.0\\.0\\.1)", "INSECURE_HTTP", "Insecure HTTP URL", "Use HTTPS for network communication, especially when transmitting credentials or sensitive data.", "MEDIUM", "Security", CI),
        new Rule("(?i)MessageDigest\\.getInstance\\s*\\(\\s*['\"]MD5|MessageDigest\\.getInstance\\s*\\(\\s*['\"]SHA-?1|hashlib\\.(md5|sha1)\\s*\\(|createHash\\s*\\(\\s*['\"](md5|sha1)", "WEAK_HASH", "Weak cryptographic hash algorithm", "Use a modern cryptographic hash such as SHA-256 for integrity, or Argon2id/bcrypt/scrypt for password hashing.", "MEDIUM", "Security", CI),
        new Rule("(?i)Access-Control-Allow-Origin['\"]?\\s*[,=:]\\s*['\"]\\*|cors\\s*\\(\\s*\\{[^}]*origin\\s*:\\s*['\"]\\*", "PERMISSIVE_CORS", "Overly permissive CORS policy", "Restrict allowed origins to trusted application domains. Avoid wildcard origins for credentialed APIs.", "MEDIUM", "Security", CI),
        new Rule("(?i)alg(?:orithm)?['\"]?\\s*:\\s*['\"]none['\"]|verify\\s*:\\s*false", "AUTH_TOKEN_VERIFICATION_DISABLED", "Authentication token verification may be disabled", "Verify token signatures, issuer, audience and expiry using a trusted algorithm allow-list.", "HIGH", "Security", CI),
        new Rule("(?i)pickle\\.loads?\\s*\\(|yaml\\.load\\s*\\((?!.*SafeLoader)|unserialize\\s*\\(", "UNSAFE_DESERIALIZATION", "Potentially unsafe deserialization", "Do not deserialize untrusted data with native object deserializers. Use safe loaders and strict schemas.", "HIGH", "Security", CI),
        new Rule("(?i)\\b(exec|system|popen|shell_exec)\\s*\\([^)]*(\\$|\\+|\\.\\s*\\$)", "COMMAND_INJECTION", "Potential command injection", "Avoid shell command construction from user input. Use safe process APIs with argument arrays and strict validation.", "HIGH", "Security", CI),
        new Rule("(?i)(password|passwd|pwd)\\s*[:=]\\s*['\"](123456|password|admin|qwerty)['\"]", "WEAK_PASSWORD", "Weak password literal", "Do not embed passwords in source code. Enforce strong password policy on the server and use secure password hashing.", "HIGH", "Security", CI),
        new Rule("console\\.log\\s*\\(|System\\.out\\.print", "DEBUG_ARTIFACT", "Debug output detected", "Remove debug output before production, especially if it may expose sensitive information.", "INFO", "Quality", CI)
    );

    public Map<String, Object> analyze(AnalyzeRequest req) {
        List<Finding> findings = new ArrayList<>();
        String[] lines = req.code().split("\\R", -1);
        for (int i = 0; i < lines.length; i++) {
            for (Rule rule : rules) {
                if (rule.pattern().matcher(lines[i]).find()) {
                    findings.add(new Finding(rule.id(), rule.title(), rule.title(), rule.fix(),
                        rule.severity(), rule.category(), i + 1,
                        req.fileName() == null ? "source" : req.fileName(), "Open", lines[i].trim()));
                }
            }
        }

        // Cross-line heuristic: fetch() can reject on network failure. A missing catch/finally
        // can leave UI state (such as a loading flag) stuck. This is a quality finding, not proof of a security flaw.
        if (Pattern.compile("\\bfetch\\s*\\(", CI).matcher(req.code()).find()
                && !Pattern.compile("\\.catch\\s*\\(|\\bcatch\\s*\\(", CI).matcher(req.code()).find()) {
            int line = 1;
            String[] allLines = req.code().split("\\R", -1);
            for (int i = 0; i < allLines.length; i++) {
                if (Pattern.compile("\\bfetch\\s*\\(", CI).matcher(allLines[i]).find()) { line = i + 1; break; }
            }
            findings.add(new Finding("ASYNC_ERROR_HANDLING", "Fetch request lacks visible error handling",
                "Network failures may leave the interface in a loading state or go unreported.",
                "Wrap the request in try/catch/finally, handle non-2xx responses, and always reset loading state in finally.",
                "MEDIUM", "Quality", line, req.fileName() == null ? "source" : req.fileName(), "Open", "fetch(...)") );
        }

        // Standard and Deep modes include a real Groq review when GROQ_API_KEY is configured.
        // Quick Scan intentionally remains local pattern matching only.
        GroqAiService.Result ai = new GroqAiService.Result("NOT_REQUESTED", List.of(), "Quick Scan uses local static rules only.");
        if (!"Quick Scan".equalsIgnoreCase(req.mode())) {
            ai = groqAi.review(req.code(), req.language(), req.fileName(), req.mode());
            for (Finding aiFinding : ai.findings()) {
                boolean duplicate = findings.stream().anyMatch(existing ->
                        existing.title().equalsIgnoreCase(aiFinding.title()) &&
                        Math.abs(existing.line() - aiFinding.line()) <= 2);
                if (!duplicate) findings.add(aiFinding);
            }
        }

        int penalty = findings.stream().mapToInt(f -> switch (f.severity()) {
            case "HIGH" -> 18;
            case "MEDIUM" -> 10;
            case "LOW" -> 4;
            default -> 1;
        }).sum();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("score", Math.max(0, 100 - penalty));
        out.put("findings", findings);
        out.put("language", req.language());
        out.put("mode", req.mode());
        out.put("scope", req.scope());
        out.put("total", findings.size());
        out.put("assessmentStatus", "LIMITED_STATIC_ANALYSIS");
        out.put("assessmentMessage", "This result covers static patterns in the submitted source only. It does not prove the application is secure.");
        out.put("checksPerformed", List.of("Hardcoded secret patterns", "DOM XSS patterns", "SQL injection patterns", "TLS verification settings", "Dynamic execution", "Weak cryptographic hashes", "CORS configuration patterns", "Token verification patterns", "Unsafe deserialization", "Command injection patterns", "Insecure HTTP URLs"));
        out.put("checksNotPerformed", List.of("Runtime and integration testing", "Dependency and CVE scanning", "Authentication and authorization review", "Server-side validation review", "Infrastructure and deployment configuration", "Manual penetration testing"));
        out.put("confidence", "COMPLETED".equals(ai.status()) ? "MEDIUM" : "LOW");
        out.put("aiStatus", ai.status());
        out.put("aiMessage", ai.message());
        out.put("aiFindings", ai.findings().size());
        if ("COMPLETED".equals(ai.status())) {
            out.put("assessmentStatus", "STATIC_AND_AI_ANALYSIS");
            out.put("assessmentMessage", "Local static rules and Groq AI source review completed. This is not a guarantee of security; verify findings and perform runtime and dependency testing.");
            out.put("checksPerformed", List.of("Local static security patterns", "Groq AI contextual source review"));
        }
        return out;
    }
}
