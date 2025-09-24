using JwtAuthSample.Entities;

namespace JwtAuthSample.Services.Interfaces;

public interface ITokenService
{
    string CreateAccessToken(ApplicationUser user);
    (string refreshToken, string refreshTokenHash) CreateRefreshTokenPair();
}