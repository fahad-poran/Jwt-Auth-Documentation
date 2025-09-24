```
# Quick run

1. dotnet restore
2. dotnet build
3. dotnet ef migrations add Initial -p . -s .
4. dotnet ef database update -p . -s .
5. dotnet run

API will run on the configured URL (see launchSettings.json), endpoints:
- POST /api/auth/register
- POST /api/auth/login
- POST /api/auth/refresh
- GET /api/auth/profile (authorized)

Use the returned access_token as: Authorization: Bearer <token>

In production: set JwtSettings:Key via environment or vault, and use real DB connection string.


## Final notes & commands

1. Create the folder and files exactly as above.
2. Run:

```bash
dotnet restore
dotnet build
dotnet tool install --global dotnet-ef # if not installed
dotnet ef migrations add Initial
dotnet ef database update
dotnet run
```

3. In production, set `JwtSettings:Key` via environment variable (do not keep secrets in appsettings).
4. Replace the simple refresh token search logic with a proper `IRefreshTokenRepository` for a production system.