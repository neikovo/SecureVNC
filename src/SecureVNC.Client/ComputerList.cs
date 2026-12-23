using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SecureVNC.Shared.Central;

namespace SecureVNC.Client;

/// <summary>
/// The computers to choose from, and the auth server they come from. The list is received from the auth server at every
/// login and kept in computers.json (names and addresses only). It is a convenience: who may connect is decided by the
/// auth server each time, and a computer is trusted because of its certificate, not because it is listed here.
/// </summary>
public sealed class ComputerList
{
    private const int MaxComputers = 20_000;

    private static string FilePath => Path.Combine(TrustStore.Dir, "computers.json");
    private static string ProfilePath => Path.Combine(TrustStore.Dir, OrganizationProfile.FileName);

    public List<ComputerEntry> Computers { get; set; } = [];
    public DateTime UpdatedUtc { get; set; }

    public static ComputerList Load()
    {
        try
        {
            if (File.Exists(FilePath)) return JsonSerializer.Deserialize<ComputerList>(File.ReadAllText(FilePath)) ?? new();
        }
        catch (JsonException) { /* corrupted: it comes again with the next login */ }
        return new ComputerList();
    }

    public static ComputerList Save(IEnumerable<ComputerEntry> computers)
    {
        var list = new ComputerList { Computers = computers.Take(MaxComputers).ToList(), UpdatedUtc = DateTime.UtcNow };
        Directory.CreateDirectory(TrustStore.Dir);
        File.WriteAllText(FilePath, JsonSerializer.Serialize(list));
        return list;
    }

    /// <summary>The address to try when the name is not found on the network.</summary>
    public string? AddressOf(string name) =>
        Computers.FirstOrDefault(c => c.Name.Equals(name, StringComparison.OrdinalIgnoreCase))?.Address is { Length: > 0 } a ? a : null;

    /// <summary>
    /// The organization this viewer belongs to: from the client package of the Auth Console, or remembered from the last
    /// ticket login. Null when there is none.
    /// </summary>
    public static OrganizationProfile? Organization()
    {
        try { return File.Exists(ProfilePath) ? OrganizationProfile.Read(ProfilePath) : null; }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or FormatException or System.Security.Cryptography.CryptographicException) { return null; }
    }

    /// <summary>First start of a client package: its CA becomes trusted, as if imported.</summary>
    public static OrganizationProfile? UseOrganization()
    {
        if (Organization() is not { } profile) return null;
        using var ca = profile.Ca();
        TrustStore.Load().Import(ca);
        return profile;
    }

    /// <summary>"Import..." of an organization.json.</summary>
    public static string Import(string path)
    {
        var profile = OrganizationProfile.Read(path);
        Directory.CreateDirectory(TrustStore.Dir);
        profile.Save(ProfilePath);
        UseOrganization();
        return $"Trusted for every computer of the auth server {profile.AuthServer}.";
    }

    /// <summary>After a ticket login: this auth server has proven itself with the organization CA the user trusts.</summary>
    public static void Remember(string authServer, X509Certificate2 organizationCa)
    {
        Directory.CreateDirectory(TrustStore.Dir);
        new OrganizationProfile(authServer, Convert.ToBase64String(organizationCa.RawData)).Save(ProfilePath);
    }
}
