using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using VulnTracker.Api.Authorization;
using VulnTracker.Api.Services;

namespace VulnTracker.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthController(IUserDirectoryService userDirectoryService) : ControllerBase{
    [HttpGet("login")]
    public IActionResult Login([FromQuery] string? returnUrl = "/"){
        var safeRedirect = Url.IsLocalUrl(returnUrl) ? returnUrl : "/";

        return Challenge(
            new AuthenticationProperties { RedirectUri = safeRedirect },
            OpenIdConnectDefaults.AuthenticationScheme);
    }

    [HttpPost("logout")]
    public IActionResult Logout(){
        if (User.Identity?.IsAuthenticated != true){
            return Redirect("/");
        }

        return SignOut(
            new AuthenticationProperties { RedirectUri = "/" },
            CookieAuthenticationDefaults.AuthenticationScheme,
            OpenIdConnectDefaults.AuthenticationScheme);
    }

    [HttpGet("me")]
    public IActionResult Me(){
        if (User.Identity?.IsAuthenticated != true){
            return Ok(new { isAuthenticated = false });
        }

        return Ok(new{
            isAuthenticated = true,
            subject = User.FindFirst("sub")?.Value,
            username = User.FindFirst("preferred_username")?.Value,
            email = User.FindFirst("email")?.Value,
            roles = User.FindAll("roles").Select(c => c.Value).ToArray()
        });
    }

    [HttpGet("users")]
    [Authorize(Policy = AuthPolicies.CanAssignFindings)] // PM & Analyst only
    public async Task<IActionResult> GetAssignableUsers(CancellationToken cancellationToken)
    {
        var users = await userDirectoryService.GetActiveUsersAsync(cancellationToken);
        return Ok(users);
    }
}