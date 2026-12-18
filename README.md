# dsh-crlf-shield

Zero-token CRLF header, SMTP mail, Host header & log forging auditor for JS/TS and Python: flags HTTP response splitting, unvalidated SMTP header fields, password-reset Host header poisoning, unescaped newline log forging, and raw CRLF header concatenation, plus a strict guard generator.

Built for **DeepSeek Harness (`dsh`)**: zero npm dependencies, zero LLM tokens, owner-only API routes.

## Agent tools

- `crlf_shield_scan`: Scan JS/TS and Python servers for HTTP header CRLF injection, SMTP header injection, Host header link poisoning, log forging newlines, and raw CRLF concatenation.
- `crlf_shield_generate_guards`: Generate zero-dep assertHeaderSafeValue, sanitizeMailHeader, sanitizeLogLine, and buildPinnedPublicUrl from 'publicOrigin=https://app.example.com maxHeaderLen=512'.

## Develop

```bash
npm run check
```

## License

MIT
