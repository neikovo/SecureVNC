using System.Security.AccessControl;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using SecureVNC.Shared.Hosting;

namespace SecureVNC.Shared.Central;

/// <summary>A join key made for one installation package; it stops working by itself.</summary>
public sealed class DeployKey
{
    public string Key { get; set; } = "";
    public DateTime CreatedUtc { get; set; }
    public DateTime ExpiresUtc { get; set; }
}

/// <summary>SecureVNC-Deploy.ini: what a computer needs to join without anyone typing it. Contains a join key, so it is secret.</summary>
public sealed record DeployFile(string AuthServer, string Fingerprint, string JoinKey, string Version)
{
    public const string FileName = "SecureVNC-Deploy.ini";

    public string ToText() =>
        $"[SecureVNC]\r\nAuthServer={AuthServer}\r\nFingerprint={Fingerprint}\r\nJoinKey={JoinKey}\r\nVersion={Version}\r\n";

    public static DeployFile Read(string path)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in File.ReadAllLines(path))
        {
            int eq = line.IndexOf('=');
            if (eq > 0) values[line[..eq].Trim()] = line[(eq + 1)..].Trim();
        }
        string Get(string name) => values.GetValueOrDefault(name) is { Length: > 0 } v ? v : throw new InvalidDataException($"{name} is missing in {path}.");
        var file = new DeployFile(Get("AuthServer"), Get("Fingerprint"), Get("JoinKey"), values.GetValueOrDefault("Version") ?? "0.0.0");
        if (CentralProtocol.NormalizeFingerprint(file.Fingerprint).Length != 64) throw new InvalidDataException($"Bad fingerprint in {path}.");
        return file;
    }

    /// <summary>The installed program is at least as new as the package: no need to run its setup.</summary>
    public bool Covers(Version installed) =>
        System.Version.TryParse(Version, out var wanted)
        && installed >= new Version(wanted.Major, wanted.Minor, Math.Max(0, wanted.Build), Math.Max(0, wanted.Revision));

    /// <summary>This computer already uses this auth server.</summary>
    public bool IsJoined()
    {
        var config = ServerConfig.Load();
        return config.IsCentral && File.Exists(ServerPaths.ServerCertFile)
               && CentralProtocol.SameFingerprint(config.AuthServerFingerprint, Fingerprint)
               && string.Equals(config.AuthServer, AuthServer, StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>organization.json: tells a viewer which auth server and CA it belongs to. Public values only.</summary>
public sealed record OrganizationProfile(string AuthServer, string CaCertificate)
{
    public const string FileName = "organization.json";

    public X509Certificate2 Ca()
    {
        var ca = CertificateManager.FromUntrusted(Convert.FromBase64String(CaCertificate));
        if (CertificateManager.IsOrganizationCa(ca)) return ca;
        ca.Dispose();
        throw new InvalidDataException("This file does not contain the CA of a SecureVNC auth server.");
    }

    public static OrganizationProfile Read(string path)
    {
        var profile = JsonSerializer.Deserialize<OrganizationProfile>(File.ReadAllText(path), ServerConfig.Json);
        if (profile is null || string.IsNullOrWhiteSpace(profile.AuthServer) || string.IsNullOrWhiteSpace(profile.CaCertificate))
            throw new InvalidDataException("This is not a SecureVNC organization file.");
        profile.Ca().Dispose();
        return profile;
    }

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, ServerConfig.Json));
}

/// <summary>
/// The Auth Console's installation packages: one folder that installs and joins any computer without questions
/// (double-click, or a domain startup script), and one with a viewer that already knows the organization.
/// </summary>
public static class DeploymentPackage
{
    public const string ComputersFolder = "SecureVNC-Computers";
    public const string ClientFolder = "SecureVNC-Client";
    public const string SetupFile = "SecureVNC-Setup.exe";
    public const string ClientFile = "SecureVNC.Client.exe";
    public const string InstallScript = "Install-SecureVNC.cmd";

    /// <summary>Addresses computers can use for this auth server; all of them are in its certificate.</summary>
    public static IReadOnlyList<string> ServerAddresses(int port)
    {
        var (dns, _) = CertificateManager.CurrentIdentity();
        var full = dns.Where(d => d.StartsWith(Environment.MachineName + ".", StringComparison.OrdinalIgnoreCase)
                                  && !d.EndsWith(".local", StringComparison.OrdinalIgnoreCase));
        return full.Append(Environment.MachineName).Concat(NetworkInfo.LanAddresses())
            .Select(a => port == CentralProtocol.DefaultPort ? a : $"{a}:{port}").ToList();
    }

    /// <param name="programs">Folder with SecureVNC-Setup.exe and SecureVNC.Client.exe (put there by the setup of the auth server).</param>
    public static void Create(string target, string programs, DeployFile deploy, X509Certificate2 organizationCa, string validity)
    {
        foreach (var needed in new[] { SetupFile, ClientFile })
            if (!File.Exists(Path.Combine(programs, needed)))
                throw new FileNotFoundException($"{needed} is missing in {programs}. Run the SecureVNC setup on this auth server again.");
        var computers = Path.Combine(target, ComputersFolder);
        var client = Path.Combine(target, ClientFolder);

        ProtectedFolder(computers);
        File.Copy(Path.Combine(programs, SetupFile), Path.Combine(computers, SetupFile), overwrite: true);
        File.WriteAllText(Path.Combine(computers, DeployFile.FileName), deploy.ToText());
        File.WriteAllText(Path.Combine(computers, InstallScript), Script);
        File.WriteAllText(Path.Combine(computers, "READ-ME.txt"), ReadMe(deploy, validity).ReplaceLineEndings("\r\n"));

        var data = Path.Combine(client, "SecureVNC-data");   // makes the client portable
        Directory.CreateDirectory(data);
        File.Copy(Path.Combine(programs, ClientFile), Path.Combine(client, ClientFile), overwrite: true);
        new OrganizationProfile(deploy.AuthServer, Convert.ToBase64String(organizationCa.RawData)).Save(Path.Combine(data, OrganizationProfile.FileName));
    }

    /// <summary>
    /// The setup in this folder runs as administrator (or SYSTEM) on every computer and the folder holds a join key:
    /// other users of the auth server must neither change nor read it. A copy elsewhere gets the rights of that place.
    /// </summary>
    private static void ProtectedFolder(string path)
    {
        var existed = Directory.Exists(path);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var allowed = new List<SecurityIdentifier>
        {
            new(WellKnownSidType.BuiltinAdministratorsSid, null), new(WellKnownSidType.LocalSystemSid, null),
        };
        if (!ServerPaths.IsAdministrator()) allowed.Add(WindowsIdentity.GetCurrent().User!);   // the self-test
        foreach (var sid in allowed)
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        if (existed && Directory.EnumerateFileSystemEntries(path).Any())
            throw new IOException($"{path} already exists and is not empty. Choose another folder, or delete the old package first.");
        Directory.CreateDirectory(path);
        try { new DirectoryInfo(path).SetAccessControl(security); }
        catch (Exception ex) when (ex is NotSupportedException or InvalidOperationException or IOException)
        {
            // e.g. a USB stick with FAT: no permissions there
        }
    }

    // Exit codes of "SecureVNC.Admin join-file --installed": 0 = nothing to do or joined now, 1 = joining failed
    // (tried again at the next start), 2 = not installed in this version: run the setup. Versions before 1.8 also answer 2.
    private static readonly string Script = """
        @echo off
        rem Installs SecureVNC Server on this computer and joins it to the auth server. No questions.
        rem   Install-SecureVNC.cmd          double-click; Windows asks for an administrator
        rem   Install-SecureVNC.cmd /quiet   for a domain startup script (runs as SYSTEM, shows nothing, safe at every start)
        setlocal
        set "ADMIN=%ProgramFiles%\SecureVNC\Server\SecureVNC.Admin.exe"
        set "INI=%~dp0SecureVNC-Deploy.ini"
        if /i "%~1"=="/quiet" goto quiet

        echo Installing SecureVNC. Please wait...
        start "" /wait "%~dp0SecureVNC-Setup.exe" /SILENT /NORESTART /COMPONENTS=server "/DEPLOYFILE=%INI%"
        set "RESULT=%ERRORLEVEL%"
        echo.
        if "%RESULT%"=="0" echo Done: SecureVNC is installed and this computer has joined the auth server.
        if "%RESULT%"=="10" echo Installed, but this network is set to Public in Windows. Set it to Private.
        if "%RESULT%"=="11" echo Installed, but joining the auth server FAILED. Is it running and unlocked? Then run this file again.
        if not "%RESULT%"=="0" if not "%RESULT%"=="10" if not "%RESULT%"=="11" echo NOT installed (code %RESULT%).
        pause
        exit /b %RESULT%

        :quiet
        if not exist "%ADMIN%" goto quietsetup
        "%ADMIN%" join-file "%INI%" --installed
        if errorlevel 2 goto quietsetup
        exit /b %ERRORLEVEL%
        :quietsetup
        start "" /wait "%~dp0SecureVNC-Setup.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /COMPONENTS=server "/DEPLOYFILE=%INI%"
        exit /b %ERRORLEVEL%
        """.ReplaceLineEndings("\r\n") + "\r\n";

    private static string ReadMe(DeployFile deploy, string validity) => $"""
        SecureVNC {deploy.Version} - installation package for computers
        Auth server: {deploy.AuthServer}
        Package: {validity}

        ONE COMPUTER
          Copy this folder to it (USB stick or network share), double-click {InstallScript}, confirm as administrator.

        MANY COMPUTERS IN A DOMAIN (once, for all)
          1. Put this folder in a network share. Rights of the share AND the folder:
               Administrators: full control     Domain Computers: read     nobody else
          2. Group Policy Management > new policy for the computers > Computer Configuration > Policies >
             Windows Settings > Scripts > Startup > Add:
               Script name:        \\server\share\{ComputersFolder}\{InstallScript}
               Script parameters:  /quiet
          3. In the same policy: Administrative Templates > System > Logon >
             "Always wait for the network at computer startup and logon" = Enabled
          4. Every computer installs SecureVNC and joins at its next start. A computer that is ready is skipped.
             The auth server must be unlocked at that time; otherwise the computer tries again at its next start.

        KEEP THIS FOLDER SECRET
          {DeployFile.FileName} contains a join key: whoever has it can register a computer.
          Whoever can CHANGE this folder controls every computer that installs from it.
          Do not use NETLOGON or SYSVOL: every domain user can read them.
          Delete the folder when all computers are installed.
          If it leaks: Auth Console > New join key... cancels every package.
        """;
}
