# Security Warnings & Disclaimer

## ⚠️ CRITICAL WARNING

This software is **INTENTIONALLY INSECURE**. It contains multiple critical security vulnerabilities including but not limited to:

1.  **Remote Code Execution (RCE)**: Allows arbitrary command execution on the host system.
2.  **SQL Injection**: Allows unauthorized database access and manipulation.
3.  **Cross-Site Scripting (XSS)**: Allows execution of malicious scripts in users' browsers.
4.  **Vulnerable Dependencies**: Uses libraries with known security flaws.

## Usage Guidelines

1.  **Isolation**: Only run this application in an isolated environment (e.g., a virtual machine or a container) that is NOT connected to sensitive networks.
2.  **No Production Use**: NEVER deploy this application or any part of its code to a production environment.
3.  **Local Only**: Do not expose this application to the internet.

## Legal Disclaimer

This software is provided for **educational and testing purposes only**. The goal is to help developers and security professionals learn about web application security.

By using this software, you agree that:
1.  You will not use this software for any illegal or malicious purposes.
2.  You will not use this software to attack targets without prior mutual consent.
3.  The authors are not liable for any damage caused by the use or misuse of this software.

## Remediation

The vulnerabilities in this application are examples of what NOT to do. For secure coding practices in ASP.NET Core, refer to:
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [Microsoft Secure Coding Guidelines](https://learn.microsoft.com/en-us/dotnet/standard/security/secure-coding-guidelines)
