using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using SecureVNC.Shared.Security;

namespace SecureVNC.Shared.Hosting;

public sealed class UserRecord
{
    public string Name { get; set; } = "";
    public string PasswordHash { get; set; } = "";
    /// <summary>TOTP seed, DPAPI-protected (machine scope), base64.</summary>
    public string TotpSecret { get; set; } = "";
    /// <summary>Last accepted TOTP step: a code can be used only once.</summary>
    public long LastTotpStep { get; set; }
    public DateTime CreatedUtc { get; set; }
}

public sealed partial class UserStore
{
    private string _file = ServerPaths.UsersFile;

    public List<UserRecord> Users { get; set; } = [];

    [GeneratedRegex("^[A-Za-z0-9._-]{1,32}$")]
    private static partial Regex NamePattern();

    public static bool IsValidName(string name) => NamePattern().IsMatch(name);

    public const string NameRules = "1-32 characters: letters, digits . _ -";

    /// <summary>Returns null when the password is acceptable, otherwise the reason.</summary>
    public static string? CheckPassword(string password)
    {
        if (password.Length < 10) return "The password must be at least 10 characters.";
        if (System.Text.Encoding.UTF8.GetByteCount(password) > 128) return "The password is too long.";
        return null;
    }

    public static UserStore Load() => Load(ServerPaths.UsersFile);

    public static UserStore Load(string file)
    {
        using (FileGate.Enter(file))
        {
            var store = File.Exists(file)
                ? JsonSerializer.Deserialize<UserStore>(File.ReadAllText(file), ServerConfig.Json) ?? new()
                : new();
            store._file = file;
            return store;
        }
    }

    public void Save()
    {
        using (FileGate.Enter(_file))
        {
            var tmp = _file + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(this, ServerConfig.Json));
            File.Move(tmp, _file, overwrite: true);
        }
    }

    public UserRecord? Find(string name) =>
        Users.FirstOrDefault(u => string.Equals(u.Name, name, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Loads the current file, changes it and saves it, while no other process (agent, Manager, Admin) can write it.
    /// Always change users this way: a Load ... Save far apart would undo what someone else saved in between.
    /// </summary>
    public static void Update(Action<UserStore> change)
    {
        var file = ServerPaths.UsersFile;
        using (FileGate.Enter(file))
        {
            var store = Load(file);
            change(store);
            store.Save();
        }
    }

    public static UserRecord CreateRecord(string name, string password, byte[] totpSecret, long acceptedStep) => new()
    {
        Name = name,
        PasswordHash = PasswordHasher.Hash(password),
        TotpSecret = Convert.ToBase64String(Dpapi.Protect(totpSecret)),
        LastTotpStep = acceptedStep,
        CreatedUtc = DateTime.UtcNow,
    };

    /// <summary>
    /// Verifies password + TOTP. Re-reads the file each time so changes made by
    /// SecureVNC.Admin apply without restarting the server.
    /// </summary>
    public static bool Authenticate(string name, string password, string code)
    {
        if (CheckLogin(Load().Find(name), password, code, s => Dpapi.Unprotect(Convert.FromBase64String(s))) is not { } login) return false;
        bool accepted = false;
        Update(store => accepted = UseCode(store.Find(name), login));
        return accepted;
    }

    /// <summary>A login that passed password and code; the code still has to be used up with <see cref="UseCode"/>.</summary>
    public sealed record PassedLogin(string PasswordHash, string TotpSecret, long Step);

    /// <summary>The slow part, without any lock. Null when password or code is wrong; unknown users take as long as known ones.</summary>
    public static PassedLogin? CheckLogin(UserRecord? user, string password, string code, Func<string, byte[]> openSecret)
    {
        if (user is null)
        {
            PasswordHasher.BurnTime(password);
            return null;
        }
        if (!PasswordHasher.Verify(password, user.PasswordHash)) return null;
        var secret = openSecret(user.TotpSecret);
        long step;
        try { step = Totp.Verify(secret, code, DateTimeOffset.UtcNow); }
        finally { CryptographicOperations.ZeroMemory(secret); }
        return step < 0 || step <= user.LastTotpStep ? null : new PassedLogin(user.PasswordHash, user.TotpSecret, step);
    }

    /// <summary>
    /// Under the caller's lock, on the freshly loaded record: the user must still exist with the same password and
    /// authenticator, and the code must not have been used meanwhile.
    /// </summary>
    public static bool UseCode(UserRecord? user, PassedLogin login)
    {
        if (user is null || user.PasswordHash != login.PasswordHash || user.TotpSecret != login.TotpSecret || login.Step <= user.LastTotpStep) return false;
        user.LastTotpStep = login.Step;
        return true;
    }
}
