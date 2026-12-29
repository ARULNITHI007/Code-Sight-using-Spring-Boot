# Code Sight — AI Code Security Scanner

React/Vite frontend with a Spring Boot 3.5 backend. Code Sight combines local static-pattern checks with an optional live Groq AI source review.

## Included
- Code editor, upload and public GitHub import
- JavaScript, Java, TypeScript, Python, C/C++, Go, Rust and PHP language selections
- Quick Scan (local rules), Standard and Deep Analysis (local rules + Groq AI)
- Findings with severity, line, evidence and remediation; CSV and print/PDF export
- Groq status is shown in the scan report so an unconfigured or failed AI request is not presented as a successful AI scan

## Requirements
- Java 21 and Maven 3.9+
- Node.js 20+
- MySQL is optional for the scanner API; set DB variables if using the database

## Configure Groq securely
Create or rotate an API key in your Groq account, then set it as a backend environment variable. Never paste the key into frontend code, source control, application.properties, or this chat.

PowerShell (run in the backend terminal):
```powershell
$env:GROQ_API_KEY='YOUR_NEW_GROQ_KEY'
$env:GROQ_MODEL='llama-3.3-70b-versatile'
```

The backend reads the key from `GROQ_API_KEY`. The key is sent only from the Spring Boot server to Groq. Do not commit it. If you previously exposed a key, revoke it and create a replacement.

## Run backend
```powershell
cd backend
mvn spring-boot:run
```
Health check: http://localhost:8080/api/health

## Run frontend
Open another terminal:
```powershell
cd frontend
npm install
npm run dev
```
Open http://localhost:5173.

## How AI review works
- Quick Scan uses local static rules only.
- Standard and Deep Analysis call Groq when `GROQ_API_KEY` is set. The backend combines AI findings with local findings and reports `aiStatus` as `COMPLETED`, `NOT_CONFIGURED`, or `ERROR` (and other skip states where relevant).
- AI review is limited to source text, capped at 50,000 characters, and can produce false positives or miss issues. It does not execute code, inspect dependencies, test deployed services, or replace professional security testing.
- If the Groq key is missing or the request fails, local static findings are still returned, and the report clearly indicates that Groq did not complete.

## GitHub import and limitations
Public repositories and raw file URLs are supported. Private repositories need a future authenticated integration. This is an MVP heuristic scanner, not a certified SAST product. Authentication remains a frontend demo session and must be replaced before public deployment.
