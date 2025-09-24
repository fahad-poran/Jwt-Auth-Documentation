using JwtAuthSample.Data;
using JwtAuthSample.Entities;
using JwtAuthSample.Repositories.Interfaces;
using Microsoft.EntityFrameworkCore;

namespace JwtAuthSample.Repositories;

public class UserRepository : IUserRepository
{
    private readonly AppDbContext _ctx;
    public UserRepository(AppDbContext ctx) => _ctx = ctx;

    public async Task<ApplicationUser?> GetByUserNameAsync(string userName)
    {
        return await _ctx.Users.Include(u => u.RefreshTokens).FirstOrDefaultAsync(u => u.UserName == userName);
    }

    public async Task<ApplicationUser?> GetByIdAsync(Guid id)
    {
        return await _ctx.Users.Include(u => u.RefreshTokens).FirstOrDefaultAsync(u => u.Id == id);
    }

    public async Task CreateAsync(ApplicationUser user)
    {
        await _ctx.Users.AddAsync(user);
    }

    public async Task SaveChangesAsync() => await _ctx.SaveChangesAsync();
}