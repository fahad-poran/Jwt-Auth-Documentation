using System.Security.Claims;
using System.IdentityModel.Tokens.Jwt;

namespace JwtAuthSample.Middlewares;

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