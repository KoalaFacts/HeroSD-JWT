# Security Policy

## Supported Versions

We actively support the following versions of HeroSD-JWT with security updates:

| Version | Supported          | .NET Targets                                          |
| ------- | ------------------ | ----------------------------------------------------- |
| 3.0.x   | :white_check_mark: | `netstandard2.0`/`2.1` (core), .NET 8.0–11.0 (both)   |
| 2.0.x   | Security fixes     | `netstandard2.0`/`2.1` (core), .NET 8.0–11.0          |
| < 2.0   | :x:                | Not supported                                         |

**Note:** HeroSD-JWT delegates cryptographic primitives to `HeroCrypt` (Apache-2.0) and uses official Microsoft BCL polyfills on `.NET 8.0` and `.NET Standard 2.0/2.1` (`net9.0`–`net11.0` add no other dependencies beyond `HeroCrypt`). Security updates cover both library fixes and pinned dependency updates.

---

## Reporting a Vulnerability

We take security vulnerabilities seriously. If you discover a security issue in HeroSD-JWT, please report it responsibly.

### 🔒 How to Report

**GitHub Issues:**
1. **For sensitive vulnerabilities:** Create a GitHub issue with `[SECURITY]` prefix in the title
2. **Mark as private** if possible, or contact maintainers first before creating public issue
3. Go to: https://github.com/KoalaFacts/HeroSD-JWT/issues/new
4. Include the information listed below

**Note:** For critical vulnerabilities that should not be publicly disclosed, please reach out to repository maintainers via GitHub discussion or issue to coordinate private reporting.

### 📝 What to Include

Please include the following information in your report:

1. **Description** - Clear description of the vulnerability
2. **Impact** - What could an attacker accomplish?
3. **Reproduction** - Step-by-step instructions to reproduce the issue
4. **Proof of Concept** - Code, screenshots, or examples demonstrating the vulnerability
5. **Suggested Fix** - If you have recommendations (optional)
6. **CVE ID** - If you have obtained a CVE identifier (optional)

### ⏱️ Response Timeline

- **Initial Response:** Within 48 hours of report receipt
- **Triage & Assessment:** Within 5 business days
- **Status Updates:** Every 7 days until resolution
- **Public Disclosure:** 90 days after fix is released (coordinated disclosure)

---

## Security Update Process

### 1. Vulnerability Assessment

Once a vulnerability is reported, we will:

1. Acknowledge receipt within 48 hours
2. Assign a severity level (Critical, High, Medium, Low)
3. Determine affected versions
4. Develop a remediation plan

### 2. Fix Development

- **Critical/High Severity:** Fix developed immediately, release within 7-14 days
- **Medium Severity:** Fix developed within 30 days
- **Low Severity:** Fix included in next scheduled release

### 3. Release & Disclosure

1. **Patched Version Released** - Security fix deployed to NuGet
2. **Security Advisory Published** - GitHub Security Advisory created
3. **CVE Assignment** - CVE identifier assigned (if applicable)
4. **Public Announcement** - Security update announced via:
   - GitHub Releases
   - NuGet package release notes
   - GitHub Security Advisory
   - Repository README (if critical)

### 4. Coordinated Disclosure

We follow a **90-day coordinated disclosure policy:**

- **Day 0:** Vulnerability reported and acknowledged
- **Day 0-90:** Private development of fix, coordination with reporter
- **Day 90:** Public disclosure, even if fix is not complete (with mitigation guidance)
- **Preferred:** Public disclosure occurs when fix is released (before Day 90)

Reporters are credited in the security advisory unless anonymity is requested.

---

## Security Best Practices

When using HeroSD-JWT in production, please follow these security best practices documented in our [Security Guide](docs/users/security.md):

### ⚡ Critical Security Considerations

1. **Key Management**
   - Use hardware security modules (HSMs) or cloud key vaults for production keys
   - Never hardcode signing keys in source code
   - Rotate signing keys regularly (recommended: every 90 days)
   - Use unique `kid` (key ID) for each key

2. **Algorithm Selection**
   - **Recommended:** ES256 (ECDSA with P-256), RS256 (RSA-PSS), EdDSA (Ed25519)
   - **Avoid:** HS256 in distributed systems (shared secret vulnerability)
   - **Never:** "none" algorithm (automatically rejected by HeroSD-JWT)

3. **Temporal Claim Validation**
   - Always validate `exp` (expiration time)
   - Use `nbf` (not before) for future-dated credentials
   - Configure appropriate clock skew (default: 5 minutes)

4. **Key Binding**
   - Require key binding (`RequireKeyBinding = true`) for high-security scenarios
   - Validate holder's proof-of-possession before accepting disclosures

5. **Disclosure Limits**
   - Be aware of DoS protection limits:
     - Maximum JWT size: 64 KB
     - Maximum disclosures: 100
     - Maximum nesting depth: 10 levels
   - These limits prevent resource exhaustion attacks

6. **Critical Claims Protection**
   - The following claims are **never** selectively disclosable:
     - `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `cnf`, `_sd`, `_sd_alg`, `...`
   - This prevents algorithm confusion and cryptographic attacks

### 🔐 Cryptographic Guarantees

HeroSD-JWT implements the following security measures:

- ✅ **Constant-time comparison** for digest validation (prevents timing attacks)
- ✅ **Cryptographically secure RNG** for salt generation (128-bit minimum)
- ✅ **Algorithm confusion prevention** (rejects "none" algorithm)
- ✅ **DoS protection** (size and count limits)
- ✅ **Reserved claim protection** (prevents selective disclosure of security-critical claims)

For detailed security guidance, see [docs/users/security.md](docs/users/security.md).

---

## Known Security Limitations

### Out of Scope

The following are **explicitly out of scope** for HeroSD-JWT security:

1. **Key Storage** - HeroSD-JWT does not provide key storage mechanisms. Implementers must use:
   - Azure Key Vault
   - AWS KMS
   - HashiCorp Vault
   - Hardware Security Modules (HSMs)

2. **Network Security** - TLS/HTTPS transport encryption is the application's responsibility

3. **Authentication** - SD-JWT is for **authorization** and **credential presentation**, not authentication

4. **Revocation** - Token revocation requires external infrastructure (status lists, certificate revocation)

5. **Zero-Knowledge Proofs** - HeroSD-JWT implements selective disclosure, not zero-knowledge cryptography

### Dependency Security

**Minimal, Audited Dependencies:**
HeroSD-JWT keeps its dependency graph minimal and centrally pinned (`Directory.Packages.props` + locked restore):
- All 6 core TFMs use **`HeroCrypt`** (Apache-2.0) for cryptographic primitives.
- `net9.0`, `net10.0`, and `net11.0` have **no other package dependencies**.
- `net8.0` adds `Microsoft.Bcl.Memory`.
- `netstandard2.0` / `netstandard2.1` add `Microsoft.Bcl.Memory`, `Microsoft.Bcl.TimeProvider`, `System.Formats.Asn1` (transitively pinned via CPM), and `System.Text.Json`.

The library is covered by:
- .NET Runtime and dependency security patches
- Microsoft Security Response Center (MSRC) advisories
- CodeQL security scanning (CI/CD)
- Dependency review (CI/CD)
- NuGet vulnerability audit across `netstandard2.0`, `netstandard2.1`, and `.NET 8.0–11.0` (CI/CD)
- BinSkim and CredScan via Microsoft Security DevOps on both shipped packages

---

## Security Audits

### Internal Security Measures

- ✅ **Static Analysis:** TreatWarningsAsErrors enforced in all projects
- ✅ **Code Scanning:** CodeQL integrated in CI/CD
- ✅ **Dependency Scanning:** GitHub Dependency Review and NuGet audit
- ✅ **Secret Scanning:** GitHub secret scanning enabled
- ✅ **Test Coverage:** 95%+ test coverage including security-specific tests
- ✅ **Security Test Suite:** Dedicated `tests/Security/` directory with:
  - Algorithm confusion tests
  - Timing attack resistance tests
  - Salt security tests
  - Key ID security tests

### External Security Audits

**Status:** No external security audits have been conducted yet.

We welcome security researchers to audit the library and report findings responsibly.

---

## Security-Related Configuration

### Recommended Production Configuration

```csharp
var options = new SdJwtVerificationOptions
{
    // Pin the expected key family explicitly (Symmetric or Asymmetric)
    ExpectedKeyType = VerificationKeyType.Asymmetric,

    // Require expiration and key binding for high-security scenarios
    RequireExpiration = true,
    RequireKeyBinding = true,

    // Validate issuer (prevent token misuse)
    ExpectedIssuer = "https://trusted-issuer.example.com",

    // Validate audience (issuer JWT) and decoupled KB-JWT audience separately
    ExpectedAudience = "https://your-api.example.com",
    ExpectedKeyBindingAudience = "https://your-api.example.com",
    ExpectedNonce = "per-request-nonce",

    // Configure clock skew (0 to 5 minutes)
    ClockSkew = TimeSpan.FromMinutes(2)
};
```

### ASP.NET Core Configuration

```csharp
builder.Services.AddSdJwtServices();
builder.Services.AddAuthentication()
    .AddSdJwt(options =>
    {
        options.VerificationOptions = new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Asymmetric,
            RequireExpiration = true,
            RequireKeyBinding = true,
            ExpectedIssuer = "https://trusted-issuer.example.com",
            ExpectedAudience = "https://api.example.com",
            ExpectedKeyBindingAudience = "https://api.example.com",
            ExpectedNonce = "per-request-nonce"
        };

        options.KeyResolver = keyId => keyCache.TryGetValue(keyId, out var key) ? key : null;
    });
```

---

## Security Changelog

Security-related changes are documented in [CHANGELOG.md](CHANGELOG.md).

### Security Fixes by Version

| Version | Date       | CVE ID | Severity | Description |
|---------|------------|--------|----------|-------------|
| 3.0.x   | 2027-01    | N/A    | N/A      | Security-first v3 hardening (`Either` removed, strict RFC 7800 JWK, decoupled KB-JWT `aud`, buffer zeroization) |
| 2.0.x   | 2026-10    | N/A    | N/A      | Defaulted `ExpectedKeyType` to `Asymmetric`, atomic replay/revocation contracts |

---

## Recognition

We gratefully acknowledge security researchers who have responsibly disclosed vulnerabilities:

_(No security researchers listed yet)_

---

## Additional Resources

- **Security Best Practices:** [docs/users/security.md](docs/users/security.md)
- **IETF Specification:** [RFC 9901: Selective Disclosure for JSON Web Tokens (SD-JWT)](https://www.rfc-editor.org/rfc/rfc9901.html)
- **.NET Cryptography:** [Microsoft Cryptography Documentation](https://learn.microsoft.com/en-us/dotnet/standard/security/cryptography-model)
- **OWASP JWT Security:** [OWASP JWT Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)

---

## Questions?

For security-related questions (non-vulnerabilities):
- **GitHub Discussions:** https://github.com/KoalaFacts/HeroSD-JWT/discussions
- **GitHub Issues:** https://github.com/KoalaFacts/HeroSD-JWT/issues (for non-security bugs)

**For security vulnerabilities:** Create a GitHub issue with `[SECURITY]` prefix at https://github.com/KoalaFacts/HeroSD-JWT/issues/new

---

**Last Updated:** 2027-01-01
**Version:** 3.0
