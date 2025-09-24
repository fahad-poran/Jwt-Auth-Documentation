using System.Security.Cryptography;

namespace JwtAuthSample.Security;

public static class PasswordHasher
{
    public static void CreatePasswordHash(string password, out byte[] passwordHash, out byte[] passwordSalt)
    {
        const int saltSize = 16;
        const int iterations = 100_000;
        const int hashSize = 32;

        passwordSalt = new byte[saltSize];
        using var rng = RandomNumberGenerator.Create();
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