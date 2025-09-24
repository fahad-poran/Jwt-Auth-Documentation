using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;
using JwtAuthSample.DTOs;
using JwtAuthSample.Services.Interfaces;

namespace JwtAuthSample.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase
{
    private readonly IAuthService _auth;
    private readonly IUserRepository _userRepo;

    public AuthController(IAuthService auth, IUserRepository userRepo)
    {
        _auth = auth;
        _userRepo = userRepo;
    }

    [HttpPost("register")]
    public async Task<IActionResult> Register(RegisterDto dto)
    {
        var (success, error) = await _auth.RegisterAsync(dto);
        if (!success) return BadRequest(new { error });
        return Ok(new { message = "Registered" });
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginDto dto)
    {
        var (success, access, refresh, error) = await _auth.LoginAsync(dto);
        if (!success) return Unauthorized(new { error });
        return Ok(new { access_token = access, refresh_token = refresh, token_type = "Bearer" });
    }

    [HttpPost("refresh")]
    public async Task<IActionResult> Refresh([FromBody] string refreshToken)
    {
        var (success, access, refresh, error) = await _auth.RefreshAsync(refreshToken);
        if (!success) return Unauthorized(new { error });
        return Ok(new { access_token = access, refresh_token = refresh });
    }

    [Authorize]
    [HttpGet("profile")]
    public async Task<IActionResult> Profile()
    {
        var sub = User.FindFirst(System.IdentityModel.Tokens.Jwt.JwtRegisteredClaimNames.Sub)?.Value;
        if (sub == null) return Unauthorized();
        var user = await _userRepo.GetByIdAsync(Guid.Parse(sub));
        if (user == null) return NotFound();
        return Ok(new { user.Id, user.UserName, user.Roles });
    }
}