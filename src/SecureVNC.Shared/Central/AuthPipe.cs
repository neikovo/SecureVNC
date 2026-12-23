using System.IO.Pipes;
using System.Security.Principal;

namespace SecureVNC.Shared.Central;

/// <summary>Auth Console -> auth service. Everything but status, setup, unlock, lock and login needs the Session from login.</summary>
public sealed class AuthPipeRequest
{
    /// <summary>
    /// status, setup, unlock, lock, login, list, joinkey, newjoinkey, deploykey, adduser, setpassword, setsecret, removeuser,
    /// block, allow, delete, allowrejoin, approval, changemaster.
    /// </summary>
    public string Op { get; set; } = "";
    public string? Session { get; set; }
    public string? User { get; set; }
    public string? Password { get; set; }
    public string? NewPassword { get; set; }
    public string? Code { get; set; }
    /// <summary>adduser / setsecret: authenticator secret (base64) and the time step of the code that confirmed it.</summary>
    public string? Secret { get; set; }
    public long Step { get; set; }
    public string? Computer { get; set; }
    public bool Flag { get; set; }
    /// <summary>deploykey: how long the key of the installation package works.</summary>
    public int Days { get; set; }
}

public sealed record AuthUserInfo(string Name, DateTime CreatedUtc);

public sealed class AuthPipeResponse
{
    public bool Ok { get; set; }
    public string? Error { get; set; }
    /// <summary>"not-set-up", "locked" or "unlocked".</summary>
    public string? State { get; set; }
    /// <summary>status: true while there is no administrator yet (the console may then log in without one).</summary>
    public bool NoUsers { get; set; }
    public string? Session { get; set; }
    public string? JoinKey { get; set; }
    public bool RequireApproval { get; set; }
    public List<AuthUserInfo>? Users { get; set; }
    public List<ComputerRecord>? Computers { get; set; }
}

/// <summary>
/// Named pipe on the auth server machine (Administrators and SYSTEM only). The master password travels only here, never
/// over the network - and only after checking that the pipe really belongs to the service: any user may create a pipe
/// with this name while the service is not running.
/// </summary>
public static class AuthPipe
{
    public const string Name = "SecureVNC.Auth";
    public const int MaxMessageBytes = 4 * 1024 * 1024;

    public static AuthPipeResponse Send(AuthPipeRequest request, int timeoutMs = 3000) => Send(request, timeoutMs, null);

    /// <param name="selfTestOwner">The self-test runs the service without administrator rights, as its own user.</param>
    internal static AuthPipeResponse Send(AuthPipeRequest request, int timeoutMs, SecurityIdentifier? selfTestOwner)
    {
        using var pipe = new NamedPipeClientStream(".", Name, PipeDirection.InOut);
        pipe.Connect(timeoutMs);
        RequireServiceOwner(pipe, selfTestOwner);
        CentralProtocol.Write(pipe, request);
        return CentralProtocol.Read<AuthPipeResponse>(pipe, MaxMessageBytes);
    }

    /// <summary>
    /// Windows makes Administrators or SYSTEM the owner of what a service running as SYSTEM creates; an ordinary user
    /// cannot give an object either of these owners.
    /// </summary>
    private static void RequireServiceOwner(PipeStream pipe, SecurityIdentifier? selfTestOwner)
    {
        SecurityIdentifier? owner;
        try { owner = pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier; }
        catch (UnauthorizedAccessException) { owner = null; }
        if (owner is not null && owner == selfTestOwner) return;
        if (owner is null || !(owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)))
            throw new FakeAuthServiceException(
                $"Another program ({owner?.Value ?? "unknown owner"}) pretends to be the SecureVNC Auth Server on this machine. " +
                "Nothing was sent to it. Do not enter the master password; check this server for malware.");
    }

    /// <summary>Null when the service is not running (or not reachable).</summary>
    public static AuthPipeResponse? Status()
    {
        try { return Send(new AuthPipeRequest { Op = "status" }); }
        catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException) { return null; }
    }
}

public sealed class FakeAuthServiceException(string message) : Exception(message);
