using JwtAuthSample.DTOs;
using JwtAuthSample.Entities;
using JwtAuthSample.Repositories.Interfaces;
using JwtAuthSample.Services.Interfaces;
using JwtAuthSample.Security;

namespace JwtAuthSample.Services;

public class AuthService : IAuthService
{
    private readonly IUserRepository _userRepo;
    private readonly ITokenService _tokenService;

    public AuthService(IUserRepository userRepo, ITokenService tokenService)
    {
        _userRepo = userRepo;
        _tokenService = tokenService;
    }

    public async Task<(bool Success, string? Error)> RegisterAsync(RegisterDto dto)
    {
        var exists = await _userRepo.GetByUserNameAsync(dto.UserName);
        if (exists != null) return (false, "User already exists");

        PasswordHasher.CreatePasswordHash(dto.Password, out var hash, out var salt);

        var user = new ApplicationUser
        {
            UserName = dto.UserName,
            PasswordHash = hash,
            PasswordSalt = salt,
            Roles = "User"
        };

        await _userRepo.CreateAsync(user);
        await _userRepo.SaveChangesAsync();

        return (true, null);
    }

    public async Task<(bool Success, string? AccessToken, string? RefreshToken, string? Error)> LoginAsync(LoginDto dto)
    {
        var user = await _userRepo.GetByUserNameAsync(dto.UserName);
        if (user == null) return (false, null, null, "Invalid credentials");

        var ok = PasswordHasher.VerifyPasswordHash(dto.Password, user.PasswordHash, user.PasswordSalt);
        if (!ok) return (false, null, null, "Invalid credentials");

        var access = _tokenService.CreateAccessToken(user);
        var (refreshToken, refreshHash) = _tokenService.CreateRefreshTokenPair();

        var rt = new RefreshToken
        {
            UserId = user.Id,
            TokenHash = refreshHash,
            ExpiresAt = DateTime.UtcNow.AddDays(14)
        };
        user.RefreshTokens.Add(rt);
        await _userRepo.SaveChangesAsync();

        return (true, access, refreshToken, null);
    }

    // > **Note**: In `AuthService.RefreshAsync` we used an internal access to DbContext through UserRepository to keep the example compact. In production create a dedicated `IRefreshTokenRepository` and avoid casting. You can replace this with a proper repository quickly.
    public async Task<(bool Success, string? AccessToken, string? RefreshToken, string? Error)> RefreshAsync(string refreshToken)
    {
        if (string.IsNullOrEmpty(refreshToken)) return (false, null, null, "No token provided");

        using var sha = System.Security.Cryptography.SHA256.Create();
        var hash = Convert.ToBase64String(sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(refreshToken)));

        // find refresh token
        // simplest approach: search in DB using RefreshTokens table
        // we'll query Users and RefreshTokens. In a large system, have a dedicated repo for tokens.
        // For simplicity, query from user repo via DB context (cast)

        // We'll use UserRepository.GetById not helpful; instead in production add method to repo. But for now: use EF directly via internal cast.

        var userRepo = _userRepo as UserRepository;
        if (userRepo == null) return (false, null, null, "Repo not available");

        var ctx = (userRepo as dynamic).GetContext();
        var refresh = await ctx.RefreshTokens.Include(rt => rt.User).FirstOrDefaultAsync(rt => rt.TokenHash == hash && !rt.Revoked && rt.ExpiresAt > DateTime.UtcNow);

        if (refresh == null) return (false, null, null, "Invalid refresh token");

        // rotate
        refresh.Revoked = true;
        var (newRefreshToken, newRefreshHash) = _tokenService.CreateRefreshTokenPair();
        var newRt = new RefreshToken
        {
            UserId = refresh.UserId,
            TokenHash = newRefreshHash,
            ExpiresAt = DateTime.UtcNow.AddDays(14)
        };

        refresh.User!.RefreshTokens.Add(newRt);
        await ctx.SaveChangesAsync();

        var newAccess = _tokenService.CreateAccessToken(refresh.User!);
        return (true, newAccess, newRefreshToken, null);
    }
}