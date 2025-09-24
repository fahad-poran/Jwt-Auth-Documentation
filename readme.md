# 🔐 JWT Authentication in ASP.NET Core (.NET API)

> A complete, step-by-step guide for implementing **JWT authentication** in a .NET API. Focus areas: password hashing (and alternatives), salt & pepper, `out` parameters for hash routines, bearer tokens, encryption/decryption, and including the logged-in user id inside the token for logging.

---

## 📑 Table of Contents

1. [Overview](#overview)
2. [Prerequisites](#prerequisites)
3. [JWT Basics](#jwt-basics)
4. [Configuration (appsettings)](#configuration-appsettings)
5. [High-level Authentication Flow](#high-level-authentication-flow)
6. [Password Hashing: detailed](#password-hashing-detailed)
   - PBKDF2 (Rfc2898DeriveBytes)
   - BCrypt
   - Argon2
   - Why NOT plain SHA-family
   - Salt, Pepper & Iterations
   - Example with `out` parameters
7. [Token Generation (Bearer JWT)](#token-generation-bearer-jwt)
   - Symmetric (HS256) vs Asymmetric (RS256/ES256)
   - Token creation sample (`TokenService`)
8. [Configure ASP.NET Core to validate JWT](#configure-aspnet-core-to-validate-jwt)

---

## 🌐 Overview

This guide explains how to implement **secure JWT-based authentication** in an ASP.NET Core Web API, including:

- Hashing passwords securely 🔑
- Creating and validating JWTs 🪙
- Using salts, peppers, and iterations 🧂
- Encrypting tokens when required 🔒
- Adding user id claim for logging 📝

Examples are written in **C# (.NET 6/7/8)** but the concepts apply across versions.

---

## 🛠️ Prerequisites

- .NET 6+ SDK
- NuGet package: `Microsoft.AspNetCore.Authentication.JwtBearer`
- Optional: `BCrypt.Net-Next` or `Konscious.Security.Cryptography` (for Argon2)
- Optional: `Microsoft.AspNetCore.DataProtection`

---

## 📜 JWT Basics

A JSON Web Token (JWT) has 3 parts:

- **Header**: algorithm (HS256, RS256, …) and type
- **Payload (claims)**: data like `sub`, `exp`, `iat`, user id, roles
- **Signature**: ensures the token wasn’t tampered with

👉 JWTs are usually **signed**, not encrypted. Signing ensures authenticity and integrity. If you must hide sensitive data, either:

- Avoid placing it in the JWT
- Use JWE (encrypted JWT)
- Or protect with ASP.NET Core Data Protection

🔗 Learn more: [jwt.io Introduction](https://jwt.io/introduction/)

---

## ⚙️ Configuration (appsettings.json)

```json
{
  "JwtSettings": {
    "Key": "<VERY_LONG_RANDOM_SECRET_OR_ENV_VAR>",
    "Issuer": "MyApi",
    "Audience": "MyApiClients",
    "ExpiresInMinutes": 15,
    "RefreshTokenExpiresDays": 14
  }
}
```

> ⚠️ **Important**: Store the key in a secrets manager (Azure Key Vault, AWS Secrets Manager, etc.) — never hard-code secrets in production.

---

## 🔄 High-level Authentication Flow

1. Client calls `/api/auth/login` with credentials
2. Server verifies credentials (check hashed password in DB)
3. On success → generate access token (JWT) + refresh token
4. Return `Bearer <access_token>` to client
5. Client includes `Authorization: Bearer <token>` header in protected requests
6. Server validates signature & claims per request

---

## 🔑 Password Hashing: detailed

### Why special password hashing?

Passwords must be **slow-to-compute** & **salted** to defend against brute-force and rainbow-table attacks. ❌ Avoid plain `SHA256` or `SHA512` for passwords.

### ✅ Recommended algorithms

1. **Argon2id** → modern, memory-hard, best practice
2. **BCrypt** → widely adopted, strong & safe
3. **PBKDF2** (Rfc2898DeriveBytes) → safe if iteration count is high enough

### PBKDF2 example (with SHA-256)

```csharp
public static class PasswordHasher
{
    public static void CreatePasswordHash(string password, out byte[] passwordHash, out byte[] passwordSalt)
    {
        const int saltSize = 16;
        const int iterations = 100_000;
        const int hashSize = 32; // 256-bit

        using var rng = RandomNumberGenerator.Create();
        passwordSalt = new byte[saltSize];
        rng.GetBytes(passwordSalt);

        using var pbkdf2 = new Rfc2898DeriveBytes(password, passwordSalt, iterations, HashAlgorithmName.SHA256);
        passwordHash = pbkdf2.GetBytes(hashSize);
    }

    public static bool VerifyPasswordHash(string password, byte[] storedHash, byte[] storedSalt)
    {
        const int iterations = 100_000;
        const int hashSize = 32;

        using var pbkdf2 = new Rfc2898DeriveBytes(password, storedSalt, iterations, HashAlgorithmName.SHA256);
        var computed = pbkdf2.GetBytes(hashSize);
        return CryptographicOperations.FixedTimeEquals(computed, storedHash);
    }
}
```

👉 Uses `out` parameters to return both hash & salt.

### BCrypt example

```csharp
var hashed = BCrypt.Net.BCrypt.HashPassword(password);
bool ok = BCrypt.Net.BCrypt.Verify(password, hashed);
```

### Argon2 example

```csharp
var argon2 = new Argon2id(Encoding.UTF8.GetBytes(password))
{
    Salt = salt,
    DegreeOfParallelism = 2,
    MemorySize = 64 * 1024,
    Iterations = 3
};
return argon2.GetBytes(32);
```

🔗 Learn more: [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

### Salt, Pepper & Iterations

- **Salt**: unique per-user, stored alongside hash
- **Pepper**: global secret (kept outside DB, e.g., in Key Vault)
- **Iterations**: cost factor, increase as hardware improves

---

## 🪙 Token generation (Bearer JWT)

### Algorithms

- **HS256** → symmetric key, simpler, good for single-server
- **RS256** → asymmetric, better for distributed systems
- **ES256** → elliptic curve, smaller keys

### Example TokenService

```csharp
public class TokenService
{
    private readonly IConfiguration _config;
    public TokenService(IConfiguration config) => _config = config;

    public string CreateToken(ApplicationUser user)
    {
        var jwtSettings = _config.GetSection("JwtSettings");
        var key = Encoding.UTF8.GetBytes(jwtSettings["Key"]);

        var claims = new List<Claim>
        {
            new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new Claim(JwtRegisteredClaimNames.UniqueName, user.UserName ?? string.Empty),
            new Claim("roles", string.Join(',', user.Roles ?? Array.Empty<string>()))
        };

        var creds = new SigningCredentials(new SymmetricSecurityKey(key), SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: jwtSettings["Issuer"],
            audience: jwtSettings["Audience"],
            claims: claims,
            expires: DateTime.UtcNow.AddMinutes(double.Parse(jwtSettings["ExpiresInMinutes"])),
            signingCredentials: creds
        );

        return new JwtSecurityTokenHandler().WriteToken(token);
    }
}
```

👉 Always include `sub` claim for **user id**.

---

## ⚙️ Configure ASP.NET Core to validate JWT

```csharp
var key = Encoding.UTF8.GetBytes(Configuration["JwtSettings:Key"]);

builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
})
.AddJwtBearer(options =>
{
    options.RequireHttpsMetadata = true; // ✅ set true in production
    options.SaveToken = true;
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateLifetime = true,
        ValidateIssuerSigningKey = true,
        ValidIssuer = Configuration["JwtSettings:Issuer"],
        ValidAudience = Configuration["JwtSettings:Audience"],
        IssuerSigningKey = new SymmetricSecurityKey(key),
        ClockSkew = TimeSpan.FromSeconds(30)
    };
});

app.UseAuthentication();
app.UseAuthorization();
```

---

## 🔑 Login endpoint / returning the Bearer token

```csharp
[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase
{
    private readonly IUserRepository _users;
    private readonly TokenService _tokenService;

    public AuthController(IUserRepository users, TokenService tokenService)
    {
        _users = users;
        _tokenService = tokenService;
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginDto dto)
    {
        var user = await _users.GetByUsernameAsync(dto.Username);
        if (user == null || !PasswordHasher.VerifyPasswordHash(dto.Password, user.PasswordHash, user.PasswordSalt))
            return Unauthorized("Invalid credentials");

        var token = _tokenService.CreateToken(user);

        return Ok(new { access_token = token, token_type = "Bearer", expires_in = 900 });
    }
}
```

✨ Now clients can send requests with:

```
Authorization: Bearer <token>
```

---

## 🔒 Encrypting / Decrypting tokens (when needed)

JWTs are usually **signed** ✍️, not encrypted. Encryption is only needed if you put sensitive data in the payload (better: don’t).

### Using Data Protection API

```csharp
private readonly IDataProtector _protector;

public SomeService(IDataProtectionProvider provider)
{
    _protector = provider.CreateProtector("JwtTokenProtector");
}

var protectedToken = _protector.Protect(jwt);
var unprotected = _protector.Unprotect(protectedToken);
```

👉 Use encryption only if tokens are stored in unsafe places.

---

## 🆔 Passing user id on the token & logging it

### Add claim during token creation

```csharp
new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString())
```

### Retrieve inside controllers

```csharp
var userId = User.FindFirstValue(ClaimTypes.NameIdentifier)
             ?? User.FindFirstValue(JwtRegisteredClaimNames.Sub);
```

### Middleware to enrich logs 📜

```csharp
public class LoggingUserScopeMiddleware
{
    private readonly RequestDelegate _next;
    public LoggingUserScopeMiddleware(RequestDelegate next) => _next = next;

    public async Task Invoke(HttpContext ctx, ILogger<LoggingUserScopeMiddleware> logger)
    {
        var userId = ctx.User?.FindFirst(JwtRegisteredClaimNames.Sub)?.Value
                     ?? ctx.User?.FindFirst(ClaimTypes.NameIdentifier)?.Value;

        if (!string.IsNullOrEmpty(userId))
        {
            using (logger.BeginScope(new Dictionary<string, object> { ["UserId"] = userId }))
            {
                await _next(ctx);
            }
        }
        else
        {
            await _next(ctx);
        }
    }
}

// Register middleware after authentication
app.UseAuthentication();
app.UseMiddleware<LoggingUserScopeMiddleware>();
app.UseAuthorization();
```

---

## 🔄 Refresh tokens & persistence

- Generate a **long random string** (base64)
- Store only a **SHA-256 hash** in DB ✅
- Rotate refresh tokens after each use ♻️

```csharp
public static string CreateRefreshToken()
{
    var bytes = new byte[64];
    using var rng = RandomNumberGenerator.Create();
    rng.GetBytes(bytes);
    return Convert.ToBase64String(bytes);
}
```

### Hash before saving

```csharp
using var sha = SHA256.Create();
var hash = sha.ComputeHash(Encoding.UTF8.GetBytes(refreshToken));
```

---

## 🚫 Token revocation, logout & rotation

- Short-lived **access tokens** (5–15 min)
- **Rotating refresh tokens** 🔄
- Maintain a **revocation list** or DB table
- Add `jti` (token ID) claim for tracking individual tokens

---

## 🛡️ Security Best Practices

✅ Always use **HTTPS** ✅ Keep JWT secrets in **secure vaults** (Azure, AWS, etc.) ✅ Use **RS256** for distributed apps ✅ Keep access tokens **short-lived** ✅ Don’t put **sensitive PII** in JWTs ✅ Protect refresh tokens (HttpOnly cookies / secure storage) ✅ Log **auth events** without storing raw tokens

---

## 📝 Example Program.cs (compact)

```csharp
var builder = WebApplication.CreateBuilder(args);
var configuration = builder.Configuration;

builder.Services.AddSingleton<TokenService>();

var key = Encoding.UTF8.GetBytes(configuration["JwtSettings:Key"]);

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = configuration["JwtSettings:Issuer"],
            ValidAudience = configuration["JwtSettings:Audience"],
            IssuerSigningKey = new SymmetricSecurityKey(key)
        };
    });

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();
```

---

## 📦 Useful NuGet packages

- `Microsoft.AspNetCore.Authentication.JwtBearer`
- `BCrypt.Net-Next`
- `Konscious.Security.Cryptography` (Argon2)
- `Microsoft.AspNetCore.DataProtection`
- `Serilog.AspNetCore`

---

📚 **Useful References:**

- [JWT.io Debugger](https://jwt.io/)
- [Microsoft Docs: JWT Bearer Authentication](https://learn.microsoft.com/aspnet/core/security/authentication/jwt)
- [OWASP JWT Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)

---

✨ Next up → [Part 2](./readme_md_jwt_authentication_in_part2.md) covers login endpoint, encryption, logging, refresh tokens, and best practices.

