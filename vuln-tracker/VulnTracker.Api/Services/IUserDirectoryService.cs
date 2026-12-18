namespace VulnTracker.Api.Services;

public record DirectoryUserDto(string Id, string Username, string? Email);

public interface IUserDirectoryService{
    Task<bool> UserExistsAsync(string userId, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<DirectoryUserDto>> GetActiveUsersAsync(CancellationToken cancellationToken = default);
}