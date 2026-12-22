using System.Security.Cryptography;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using SecureVNC.Shared.Hosting;
using SecureVNC.Shared.Security;

namespace SecureVNC.Shared.Central;

/// <summary>Files of the SecureVNC Auth Server, in %ProgramData%\SecureVNC-Auth (Administrators and SYSTEM only).</summary>
public sealed class AuthPaths(string dataDir)
{
    public static string DefaultDir { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SecureVNC-Auth");

    public string DataDir => dataDir;
    public string CaCertFile => Path.Combine(dataDir, "ca.cer");
    public string ConfigFile => Path.Combine(dataDir, "auth-config.json");
    public string LogDir => Path.Combine(dataDir, "logs");

    // Formats before 1.7: read once when upgrading, then deleted.
    public string OldUsersFile => Path.Combine(dataDir, "users.json");
    public string OldComputersFile => Path.Combine(dataDir, "computers.json");
    public string OldSealedCaFile => Path.Combine(dataDir, "ca.pfx.sealed");
    public string OldSealedJoinKeyFile => Path.Combine(dataDir, "join.key.sealed");
    public string LegacyCaKeyFile => Path.Combine(dataDir, "ca.pfx.protected");
    public string LegacyJoinKeyFile => Path.Combine(dataDir, "join.key.protected");
    public string LegacyTlsCertFile => Path.Combine(dataDir, "server.pfx.protected");

    /// <summary>A master password has been set.</summary>
    public bool IsInitialized => Vault.Exists(this);   // ca.cer is only a copy, written again at every unlock

    /// <summary>Data from before the master password exists and waits to be sealed.</summary>
    public bool HasLegacyData => File.Exists(LegacyCaKeyFile);
}

public sealed class AuthConfig
{
    public int Port { get; set; } = CentralProtocol.DefaultPort;
    public string ListenAddress { get; set; } = "::";
    /// <summary>Computers allowed to ask (private networks by default).</summary>
    public List<string> AllowedNetworks { get; set; } = new ServerConfig().AllowedNetworks;
    public int MaxFailedAttempts { get; set; } = 5;
    public int LockoutMinutes { get; set; } = 5;
    /// <summary>Only read when upgrading from before 1.7; the setting now lives in the vault.</summary>
    public bool RequireApproval { get; set; }

    public static AuthConfig Load(AuthPaths paths) =>
        File.Exists(paths.ConfigFile)
            ? JsonSerializer.Deserialize<AuthConfig>(File.ReadAllText(paths.ConfigFile), ServerConfig.Json) ?? new()
            : new();

    public void Save(AuthPaths paths) => File.WriteAllText(paths.ConfigFile, JsonSerializer.Serialize(this, ServerConfig.Json));
}

public sealed class ComputerRecord
{
    public string Name { get; set; } = "";
    public string MachineGuid { get; set; } = "";
    /// <summary>Serial numbers of the certificates issued to this computer (hex).</summary>
    public List<string> Serials { get; set; } = [];
    public DateTime JoinedUtc { get; set; }
    public DateTime LastSeenUtc { get; set; }
    public string LastAddress { get; set; } = "";
    /// <summary>The address in this computer's current certificate ("" = name only).</summary>
    public string CertificateAddress { get; set; } = "";
    /// <summary>Blocked in the Auth Console: cannot log anyone in, renew its certificate or join again.</summary>
    public bool Revoked { get; set; }
    /// <summary>Joined while approval is required: waits for an administrator.</summary>
    public bool Pending { get; set; }
    /// <summary>Someone with the join key asked to join under this name without this computer's certificate.</summary>
    public DateTime RejoinRequestedUtc { get; set; }
    public string RejoinRequestedFrom { get; set; } = "";
    /// <summary>An administrator allowed one such re-join until then (reinstalled computer).</summary>
    public DateTime RejoinAllowedUntilUtc { get; set; }

    public bool Same(string name, string machineGuid) =>
        string.Equals(Name, name, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(MachineGuid, machineGuid, StringComparison.OrdinalIgnoreCase);
}

public static class AuthData
{
    /// <summary>Folder and settings only; nothing secret (the installer runs this, the master password comes later).</summary>
    public static void Prepare(AuthPaths paths)
    {
        ServerPaths.SecureDirectory(paths.DataDir);
        if (!File.Exists(paths.ConfigFile)) new AuthConfig().Save(paths);
    }

    /// <summary>
    /// Sets the master password: a new organization CA and join key - or, when data from before 1.4 exists, that data -
    /// go into the new vault. Called by the auth service only.
    /// </summary>
    public static Vault Setup(AuthPaths paths, string masterPassword, Action<string> log)
    {
        Prepare(paths);
        if (Vault.Exists(paths)) throw new InvalidOperationException("The master password is already set.");
        if (Vault.CheckNewPassword(masterPassword) is { } problem) throw new ArgumentException(problem);

        var state = new AuthState { RequireApproval = AuthConfig.Load(paths).RequireApproval };
        if (paths.HasLegacyData)
        {
            var pfx = Dpapi.Unprotect(File.ReadAllBytes(paths.LegacyCaKeyFile));
            state.CaPfx = Convert.ToBase64String(pfx);
            if (File.Exists(paths.LegacyJoinKeyFile))
                state.JoinKey = Encoding.UTF8.GetString(Dpapi.Unprotect(File.ReadAllBytes(paths.LegacyJoinKeyFile)));
            ImportOldRecords(paths, state, text => Dpapi.Unprotect(Convert.FromBase64String(text)), log);
        }
        else
        {
            using var ca = CertificateManager.CreateCa($"SecureVNC Organization CA ({Environment.MachineName})");
            state.CaPfx = Convert.ToBase64String(ca.Export(X509ContentType.Pkcs12));
            File.WriteAllBytes(paths.CaCertFile, ca.Export(X509ContentType.Cert));
            log($"Organization CA created: {CertificateManager.Fingerprint(ca)}");
        }
        if (state.JoinKey.Length == 0) state.JoinKey = CentralProtocol.NewJoinKey();
        var vault = Vault.Create(paths, masterPassword, state);
        DeleteOldFiles(paths);
        return vault;
    }

    /// <summary>Opens the vault; a 1.4 - 1.6 vault is converted to the current format first. Called by the auth service only.</summary>
    public static Vault Open(AuthPaths paths, string masterPassword, Action<string> log)
    {
        if (Vault.Version(paths) == 1)
        {
            using var old = new VaultV1(paths, masterPassword);
            var state = new AuthState
            {
                CaPfx = Convert.ToBase64String(old.Unseal(File.ReadAllBytes(paths.OldSealedCaFile))),
                JoinKey = Encoding.UTF8.GetString(old.Unseal(File.ReadAllBytes(paths.OldSealedJoinKeyFile))),
                RequireApproval = AuthConfig.Load(paths).RequireApproval,
            };
            ImportOldRecords(paths, state, text => VaultV1.IsSealed(text) ? old.UnsealText(text) : Dpapi.Unprotect(Convert.FromBase64String(text)), log);
            Vault.Create(paths, masterPassword, state).Dispose();   // replaces vault.json in one step
        }
        var vault = Vault.Open(paths, masterPassword);
        // ca.cer is what the console shows and exports: it must be this vault's CA, whatever is on disk.
        using (var ca = OpenCa(vault))
            File.WriteAllBytes(paths.CaCertFile, ca.Export(X509ContentType.Cert));
        DeleteOldFiles(paths);
        return vault;
    }

    /// <summary>Old files were not protected against changes, so the audit names every administrator taken over.</summary>
    private static void ImportOldRecords(AuthPaths paths, AuthState state, Func<string, byte[]> openSecret, Action<string> log)
    {
        if (File.Exists(paths.OldUsersFile))
        {
            state.Users = UserStore.Load(paths.OldUsersFile).Users;
            foreach (var u in state.Users) u.TotpSecret = Convert.ToBase64String(openSecret(u.TotpSecret));
        }
        if (File.Exists(paths.OldComputersFile))
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(paths.OldComputersFile));
            state.Computers = doc.RootElement.GetProperty("computers").Deserialize<List<ComputerRecord>>(ServerConfig.Json) ?? [];
        }
        log($"UPGRADED  data from an older version. Administrators taken over - check that you know all of them: {string.Join(", ", state.Users.Select(u => u.Name))}");
    }

    private static void DeleteOldFiles(AuthPaths paths)
    {
        foreach (var old in new[]
                 {
                     paths.OldUsersFile, paths.OldComputersFile, paths.OldSealedCaFile, paths.OldSealedJoinKeyFile,
                     paths.LegacyCaKeyFile, paths.LegacyJoinKeyFile, paths.LegacyTlsCertFile,
                 })
            if (File.Exists(old)) File.Delete(old);
    }

    /// <summary>The organization CA with its private key, in memory only (never in a Windows key file).</summary>
    public static X509Certificate2 OpenCa(Vault vault)
    {
        var pfx = vault.Read(s => Convert.FromBase64String(s.CaPfx));
        try { return new X509Certificate2(pfx, (string?)null, X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable); }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }

    public static string CaFingerprint(AuthPaths paths)
    {
        using var ca = new X509Certificate2(File.ReadAllBytes(paths.CaCertFile));
        return CertificateManager.Fingerprint(ca);
    }

    public static string AuditFile(AuthPaths paths, DateTime when) => Path.Combine(paths.LogDir, $"audit-{when:yyyyMM}.log");

    private static readonly object AuditLock = new();

    public static void Audit(AuthPaths paths, string line)
    {
        lock (AuditLock)
        {
            try
            {
                Directory.CreateDirectory(paths.LogDir);
                File.AppendAllText(AuditFile(paths, DateTime.Now), $"{DateTime.Now:yyyy-MM-dd HH:mm:ss}  {Log.OneLine(line)}{Environment.NewLine}");
            }
            catch
            {
                // auditing must not take the server down
            }
        }
    }

    /// <summary>Newest audit lines (this month and the previous one).</summary>
    public static IReadOnlyList<string> RecentAudit(AuthPaths paths, int count)
    {
        var lines = new List<string>();
        foreach (var month in new[] { DateTime.Now.AddMonths(-1), DateTime.Now })
        {
            var f = AuditFile(paths, month);
            if (File.Exists(f)) lines.AddRange(File.ReadAllLines(f));
        }
        return lines.TakeLast(count).Reverse().ToList();
    }

    public static string Display(IPAddress a) => NetworkInfo.Display(a);
}
