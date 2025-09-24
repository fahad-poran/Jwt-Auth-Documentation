using JwtAuthSample.Entities;

namespace JwtAuthSample.Repositories.Interfaces;

public interface IUserRepository
{
    Task<ApplicationUser?> GetByUserNameAsync(string userName);
    Task<ApplicationUser?> GetByIdAsync(Guid id);
    Task CreateAsync(ApplicationUser user);
    Task SaveChangesAsync();
}