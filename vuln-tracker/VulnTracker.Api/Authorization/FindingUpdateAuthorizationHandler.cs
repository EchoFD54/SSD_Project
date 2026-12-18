using Microsoft.AspNetCore.Authorization;
using VulnTracker.Api.Models;

namespace VulnTracker.Api.Authorization;

public record FindingUpdateContext(Finding Finding, FindingStatus? RequestedStatus = null);

public class FindingUpdateRequirement : IAuthorizationRequirement;

public class FindingUpdateAuthorizationHandler : AuthorizationHandler<FindingUpdateRequirement, FindingUpdateContext>{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        FindingUpdateRequirement requirement,
        FindingUpdateContext resource){
        if (context.User.Identity?.IsAuthenticated != true){
            return Task.CompletedTask;
        }

        if (resource.RequestedStatus is FindingStatus requested && !Enum.IsDefined(requested)){
            return Task.CompletedTask;
        }

        if (context.User.IsInRole(AppRoles.Pm) || context.User.IsInRole(AppRoles.Analyst))
        {
            context.Succeed(requirement);
            return Task.CompletedTask;
        }

        if (context.User.IsInRole(AppRoles.Developer)){
            var currentUserId = context.User.FindFirst("sub")?.Value;

            var isAssignedToUser =
                !string.IsNullOrEmpty(currentUserId) &&
                string.Equals(resource.Finding.AssignedToUserId, currentUserId, StringComparison.Ordinal);

            var touchesRiskAcceptance =
                resource.RequestedStatus == FindingStatus.AcceptedRisk ||
                resource.Finding.Status == FindingStatus.AcceptedRisk;

            if (isAssignedToUser && !touchesRiskAcceptance){
                context.Succeed(requirement);
            }
        }

        return Task.CompletedTask;
    }
}