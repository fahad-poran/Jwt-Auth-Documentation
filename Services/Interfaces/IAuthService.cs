using JwtAuthSample.DTOs;
using JwtAuthSample.Entities;

namespace JwtAuthSample.Services.Interfaces;

public interface IAuthService
{
    Task<(bool Success, string? Error)> RegisterAsync(RegisterDto dto);
    Task<(bool Success, string? AccessToken, string? RefreshToken, string? Error)> LoginAsync(LoginDto dto);
    Task<(bool Success, string? AccessToken, string? RefreshToken, string? Error)> RefreshAsync(string refreshToken);
}