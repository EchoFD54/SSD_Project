using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Caching.Memory;

namespace VulnTracker.Api.Services;

public sealed class KeycloakUserDirectoryService : IUserDirectoryService{
    private const string TokenCacheKey = "VulnTracker.KeycloakDirectoryToken";
    private const string MetadataSuffix = "/.well-known/openid-configuration";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IMemoryCache _cache;
    private readonly string _tokenEndpoint;
    private readonly string _adminUsersBaseUrl;
    private readonly string _clientId;
    private readonly string _clientSecret;

    public KeycloakUserDirectoryService(IHttpClientFactory httpClientFactory, IMemoryCache cache, IConfiguration configuration){
        _httpClientFactory = httpClientFactory;
        _cache = cache;

        _clientId = configuration["Authentication:Oidc:ClientId"] ?? string.Empty;
        _clientSecret = configuration["Authentication:Oidc:ClientSecret"] ?? string.Empty;

        var metadataAddress = configuration["Authentication:Oidc:MetadataAddress"];
        var rawAuthority = !string.IsNullOrWhiteSpace(metadataAddress) &&
                           metadataAddress.EndsWith(MetadataSuffix, StringComparison.OrdinalIgnoreCase)
            ? metadataAddress[..^MetadataSuffix.Length]
            : configuration["Authentication:Oidc:Authority"] ?? string.Empty;

        rawAuthority = rawAuthority.TrimEnd('/');

        var realmsIdx = rawAuthority.IndexOf("/realms/", StringComparison.OrdinalIgnoreCase);
        if (realmsIdx <= 0){
            _tokenEndpoint = string.Empty;
            _adminUsersBaseUrl = string.Empty;
            return;
        }

        var serverBase = rawAuthority[..realmsIdx];
        var realm = rawAuthority[(realmsIdx + "/realms/".Length)..].Trim('/');

        _tokenEndpoint = $"{rawAuthority}/protocol/openid-connect/token";
        _adminUsersBaseUrl = $"{serverBase}/admin/realms/{Uri.EscapeDataString(realm)}/users";
    }

    public async Task<bool> UserExistsAsync(string userId, CancellationToken cancellationToken = default){
        if (!Guid.TryParse(userId, out var parsedGuid)){
            return false;
        }

        EnsureConfigured();

        var token = await GetAccessTokenAsync(cancellationToken);
        var client = _httpClientFactory.CreateClient("KeycloakDirectory");

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            $"{_adminUsersBaseUrl}/{parsedGuid:D}");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        using var response = await client.SendAsync(request, cancellationToken);

        if (response.StatusCode == HttpStatusCode.NotFound){
            return false;
        }

        response.EnsureSuccessStatusCode();
        
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        var user = await JsonSerializer.DeserializeAsync<KeycloakUserRepresentation>(
            stream, cancellationToken: cancellationToken);

        return user is not null
            && user.Enabled
            && !string.IsNullOrWhiteSpace(user.Username)
            && !user.Username.StartsWith("service-account-", StringComparison.OrdinalIgnoreCase);
    }

    public async Task<IReadOnlyList<DirectoryUserDto>> GetActiveUsersAsync(CancellationToken cancellationToken = default){
        EnsureConfigured();

        var token = await GetAccessTokenAsync(cancellationToken);
        var client = _httpClientFactory.CreateClient("KeycloakDirectory");

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            $"{_adminUsersBaseUrl}?enabled=true&max=100");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        using var response = await client.SendAsync(request, cancellationToken);
        response.EnsureSuccessStatusCode();

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        var users = await JsonSerializer.DeserializeAsync<List<KeycloakUserRepresentation>>(
            stream, cancellationToken: cancellationToken) ?? [];

        return users
            .Where(u => u.Enabled
                && !string.IsNullOrWhiteSpace(u.Id)
                && !string.IsNullOrWhiteSpace(u.Username)
                && !u.Username.StartsWith("service-account-", StringComparison.OrdinalIgnoreCase))
            .Select(u => new DirectoryUserDto(u.Id!, u.Username!, u.Email))
            .OrderBy(u => u.Username, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private void EnsureConfigured(){
        if (string.IsNullOrWhiteSpace(_tokenEndpoint) || string.IsNullOrWhiteSpace(_clientId) || string.IsNullOrWhiteSpace(_clientSecret)){
            throw new HttpRequestException("Keycloak directory lookup is not configured.");
        }
    }

    private async Task<string> GetAccessTokenAsync(CancellationToken cancellationToken){
        if (_cache.TryGetValue(TokenCacheKey, out string? cachedToken) && !string.IsNullOrWhiteSpace(cachedToken)){
            return cachedToken;
        }

        var client = _httpClientFactory.CreateClient("KeycloakDirectory");
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>{
            ["grant_type"] = "client_credentials",
            ["client_id"] = _clientId,
            ["client_secret"] = _clientSecret,
            ["scope"] = "kc-admin-api"
        });

        using var response = await client.PostAsync(_tokenEndpoint, form, cancellationToken);
        response.EnsureSuccessStatusCode();

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        var tokenPayload = await JsonSerializer.DeserializeAsync<TokenResponse>(
            stream, cancellationToken: cancellationToken);

        if (string.IsNullOrWhiteSpace(tokenPayload?.AccessToken)){
            throw new HttpRequestException("Keycloak token endpoint returned an empty access token.");
        }

        var lifetimeSeconds = Math.Max(10, tokenPayload.ExpiresIn - 30);
        _cache.Set(TokenCacheKey, tokenPayload.AccessToken, TimeSpan.FromSeconds(lifetimeSeconds));

        return tokenPayload.AccessToken;
    }

    private sealed record TokenResponse(
        [property: JsonPropertyName("access_token")] string? AccessToken,
        [property: JsonPropertyName("expires_in")] int ExpiresIn);

    private sealed record KeycloakUserRepresentation(
        [property: JsonPropertyName("id")] string? Id,
        [property: JsonPropertyName("username")] string? Username,
        [property: JsonPropertyName("email")] string? Email,
        [property: JsonPropertyName("enabled")] bool Enabled);
}