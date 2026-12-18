using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using VulnTracker.Api.Authorization;
using VulnTracker.Api.DTOs;
using VulnTracker.Api.Services;

namespace VulnTracker.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class FindingsController(IFindingService findingService, IAuthorizationService authorizationService, IUserDirectoryService userDirectoryService) : ControllerBase{
    private AuditActor GetCurrentActor(){
        var sub = User.FindFirst("sub")?.Value ?? "unknown";
        var username = User.FindFirst("preferred_username")?.Value ?? "unknown";
        var roles = string.Join(",", User.FindAll("roles").Select(c => c.Value));
        return new AuditActor(sub, username, string.IsNullOrEmpty(roles) ? "None" : roles);
    }

    [HttpPost("public")]
    [AllowAnonymous]
    [EnableRateLimiting("public-intake")]
    public async Task<IActionResult> SubmitPublic([FromBody] PublicFindingSubmissionDto dto){
        var created = await findingService.CreatePublicAsync(dto);

        return Accepted(new
        {
            referenceId = created.Id,
            message = "Thank you. Your vulnerability report has been received for triage."
        });
    }

    [HttpGet]
    [Authorize(Policy = AuthPolicies.CanViewFindings)]
    public async Task<IActionResult> GetAll(){
        var findings = await findingService.GetAllAsync();
        return Ok(findings);
    }

    [HttpPost]
    [Authorize(Policy = AuthPolicies.CanCreateFindings)]
    public async Task<IActionResult> Create([FromBody] CreateFindingDto dto){
        var created = await findingService.CreateInternalAsync(dto, GetCurrentActor());
        return CreatedAtAction(nameof(GetAll), new { id = created.Id }, created);
    }

    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Update(Guid id, [FromBody] UpdateFindingDto dto){
        if (!Enum.IsDefined(dto.Status))
        {
            return BadRequest(new { error = "Status must be one of: New, Triaged, InProgress, Remediated, AcceptedRisk." });
        }

        var finding = await findingService.GetByIdAsync(id);
        if (finding is null) return NotFound();

        var authContext = new FindingUpdateContext(finding, dto.Status);
        var authResult = await authorizationService.AuthorizeAsync(
            User, authContext, AuthPolicies.CanUpdateFinding);

        if (!authResult.Succeeded)
        {
            return Forbid();
        }

        var updated = await findingService.UpdateAsync(id, dto, GetCurrentActor());
        return updated is null ? NotFound() : Ok(updated);
    }

    [HttpPatch("{id:guid}/assign")]
    [Authorize(Policy = AuthPolicies.CanAssignFindings)] 
    public async Task<IActionResult> Assign( Guid id, [FromBody] AssignFindingDto dto, CancellationToken cancellationToken){
        if (!Guid.TryParse(dto.AssignedToUserId, out var parsedUserId)){
            return BadRequest(new { error = "AssignedToUserId must be a valid Keycloak user UUID." });
        }

        var normalizedUserId = parsedUserId.ToString("D");
        if (!await userDirectoryService.UserExistsAsync(normalizedUserId, cancellationToken)){
            return BadRequest(new { error = "The specified user does not exist or is disabled in Keycloak." });
        }

        var updated = await findingService.AssignAsync(id, normalizedUserId, GetCurrentActor());
        return updated is null ? NotFound() : Ok(updated);
    }

    [HttpPatch("{id:guid}/sla")]
    [Authorize(Policy = AuthPolicies.CanSetSla)]
    public async Task<IActionResult> SetSla(Guid id, [FromBody] SetSlaDto dto){
        if (dto.SlaDueDate.Date < DateTime.UtcNow.Date)
        {
            return BadRequest(new { error = "SLA due date cannot be in the past." });
        }

        var updated = await findingService.SetSlaAsync(id, dto.SlaDueDate, GetCurrentActor());
        return updated is null ? NotFound() : Ok(updated);
    }
}