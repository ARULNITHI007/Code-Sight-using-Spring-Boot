package com.codesight.service;

import com.codesight.dto.AnalyzeRequest;
import com.codesight.model.Finding;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AnalyzerServiceTest {
    @Test void detectsDisabledTlsVerification() {
        GroqAiService groq = mock(GroqAiService.class);
        var result = new AnalyzerService(groq).analyze(new AnalyzeRequest("const agent = { rejectUnauthorized: false };", "JavaScript", "Quick Scan", "Selected file", "server.js"));
        assertEquals(1, result.get("total"));
        assertEquals(82, result.get("score"));
        assertEquals("LIMITED_STATIC_ANALYSIS", result.get("assessmentStatus"));
        verifyNoInteractions(groq);
    }

    @Test void reportsFetchWithoutVisibleErrorHandling() {
        GroqAiService groq = mock(GroqAiService.class);
        when(groq.review(anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new GroqAiService.Result("COMPLETED", List.of(), "Test AI review completed."));
        var result = new AnalyzerService(groq).analyze(new AnalyzeRequest("const res = await fetch('/api/auth/signup');", "JavaScript", "Standard", "Selected file", "page.tsx"));
        var findings = (java.util.List<?>) result.get("findings");
        assertTrue(findings.stream().anyMatch(f -> ((Finding) f).id().equals("ASYNC_ERROR_HANDLING")));
        assertEquals("COMPLETED", result.get("aiStatus"));
        verify(groq, times(1)).review(anyString(), anyString(), anyString(), anyString());
    }
}
