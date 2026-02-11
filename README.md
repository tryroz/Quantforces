# Quantforces (Codeforces-style Prototype)

A Flask prototype that supports:
- Problem authoring (statement, sample tests, hidden tests)
- Multi-language submissions
- Automatic judging against hidden tests
- Secure-by-default hardening for common web attack vectors

## Supported languages (configured)
- Python
- JavaScript (Node)
- C++17
- Java 17 (`Main` class)
- Go
- Rust

> Note: Language toolchains must exist on the host. If a compiler/interpreter is missing, submissions in that language fail safely.

## Security measures included
- CSRF protection on all POST forms
- Input validation and bounded payload sizes
- Basic IP rate limiting for authoring/submissions
- Strict response headers (`CSP`, `X-Frame-Options`, `nosniff`, `Referrer-Policy`)
- Restricted language whitelist and controlled command templates

## Quickstart
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open `http://localhost:5000`.

## Important production note
This is still a prototype. For production-grade safety, run judge workers in isolated containers/VMs with seccomp/AppArmor, no network, strict cgroups, and a separated queue service.
