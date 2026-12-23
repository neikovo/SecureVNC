using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecureVNC.Shared.Hosting;

namespace SecureVNC.Shared.Central;

/// <summary>Everything the auth server knows that must be secret or must not be changed behind its back.</summary>
public sealed class AuthState
{
    /// <summary>Organization CA with its private key (PKCS#12, base64).</summary>
    public string CaPfx { get; set; } = "";
    public string JoinKey { get; set; } = "";
    /// <summary>Join keys of installation packages, each with its own end date.</summary>
    public List<DeployKey> DeployKeys { get; set; } = [];
    /// <summary>Administrators; TotpSecret is plain base64 here (the whole state is encrypted).</summary>
    public List<UserRecord> Users { get; set; } = [];
    public List<ComputerRecord> Computers { get; set; } = [];
    /// <summary>New computers may log no one in until an administrator approves them.</summary>
    public bool RequireApproval { get; set; }

    public UserRecord? FindUser(string name) =>
        Users.FirstOrDefault(u => string.Equals(u.Name, name, StringComparison.OrdinalIgnoreCase));

    public ComputerRecord? FindComputer(string name) =>
        Computers.FirstOrDefault(c => string.Equals(c.Name, name, StringComparison.OrdinalIgnoreCase));

    public ComputerRecord? BySerial(string serial) =>
        Computers.FirstOrDefault(c => c.Serials.Contains(serial, StringComparer.OrdinalIgnoreCase));
}

/// <summary>vault.json, version 2: the data key wrapped by the master password, and the state encrypted with the data key.</summary>
public sealed class VaultFile
{
    public int V { get; set; } = 2;
    public string Kdf { get; set; } = "PBKDF2-SHA256";
    public int Iterations { get; set; }
    public string Salt { get; set; } = "";
    /// <summary>Data key, AES-256-GCM under the password key (nonce | tag | data).</summary>
    public string WrappedKey { get; set; } = "";
    /// <summary>The state, AES-256-GCM under the data key (nonce | tag | data).</summary>
    public string State { get; set; } = "";

    // Version 1 (1.4 - 1.6), only read when upgrading.
    public string? PublicKey { get; set; }
    public string? WrappedPrivateKey { get; set; }
}

/// <summary>
/// The auth server's single data file. The master password is never stored: after a restart the server is locked - no
/// network, no tickets - until someone enters it. Without it the file can be neither read nor changed: AES-GCM also
/// authenticates, so an account or a computer slipped into the file while the server is locked is detected.
/// One file, replaced in one step, written by the auth service only.
///
/// Not covered: someone who controls the running, unlocked server; and putting back an older copy of the whole file.
/// </summary>
public sealed class Vault : IDisposable
{
    public const int MinPasswordLength = 12;
    private const int Iterations = 600_000;
    private static readonly byte[] KeyContext = Encoding.ASCII.GetBytes("SecureVNC-vault-v2-key");
    private static readonly byte[] StateContext = Encoding.ASCII.GetBytes("SecureVNC-vault-v2-state");

    private readonly object _gate = new();
    private readonly string _path;
    private byte[] _dataKey;
    private VaultFile _file;
    private AuthState _state;
    private bool _disposed;

    private Vault(string path, byte[] dataKey, VaultFile file, AuthState state) =>
        (_path, _dataKey, _file, _state) = (path, dataKey, file, state);

    public static string FilePath(AuthPaths paths) => Path.Combine(paths.DataDir, "vault.json");
    public static bool Exists(AuthPaths paths) => File.Exists(FilePath(paths));

    public static string? CheckNewPassword(string password) =>
        password.Length < MinPasswordLength ? $"The master password must be at least {MinPasswordLength} characters." : null;

    public static int Version(AuthPaths paths) => ReadFile(paths).V;

    public static Vault Create(AuthPaths paths, string masterPassword, AuthState state)
    {
        if (CheckNewPassword(masterPassword) is { } problem) throw new ArgumentException(problem);
        var (dataKey, file) = NewKeys(masterPassword);
        var vault = new Vault(FilePath(paths), dataKey, file, state);
        vault.Write(state);
        return vault;
    }

    /// <summary>Throws CryptographicException when the password is wrong or the file was changed by someone else.</summary>
    public static Vault Open(AuthPaths paths, string masterPassword)
    {
        var file = ReadFile(paths);
        if (file.V != 2) throw new InvalidDataException($"Unexpected vault version {file.V}.");
        var dataKey = UnwrapKey(file, masterPassword);
        byte[] json;
        try
        {
            json = Decrypt(dataKey, Convert.FromBase64String(file.State), StateContext);
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(dataKey);
            throw new InvalidDataException("The auth server data was changed outside the auth server. Restore vault.json from a backup.");
        }
        var state = JsonSerializer.Deserialize<AuthState>(json, ServerConfig.Json) ?? throw new InvalidDataException("Empty state.");
        CryptographicOperations.ZeroMemory(json);
        return new Vault(FilePath(paths), dataKey, file, state);
    }

    /// <summary>Reads under the lock. Do not keep references to records outside the function.</summary>
    public T Read<T>(Func<AuthState, T> read)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return read(_state);
        }
    }

    /// <summary>Changes the state and saves it; when saving fails nothing has changed.</summary>
    public T Update<T>(Func<AuthState, T> change)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var copy = JsonSerializer.Deserialize<AuthState>(JsonSerializer.SerializeToUtf8Bytes(_state, ServerConfig.Json), ServerConfig.Json)!;
            var result = change(copy);
            Write(copy);
            _state = copy;
            return result;
        }
    }

    public void Update(Action<AuthState> change) => Update(s => { change(s); return true; });

    /// <summary>New password and a new data key: an old copy of the file with the old password does not open what is written from now on.</summary>
    public void ChangePassword(string oldPassword, string newPassword)
    {
        if (CheckNewPassword(newPassword) is { } problem) throw new ArgumentException(problem);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            CryptographicOperations.ZeroMemory(UnwrapKey(_file, oldPassword));   // throws when wrong
            var (previousKey, previousFile) = (_dataKey, _file);
            (_dataKey, _file) = NewKeys(newPassword);
            try
            {
                Write(_state);
            }
            catch
            {
                (_dataKey, _file) = (previousKey, previousFile);
                throw;
            }
            CryptographicOperations.ZeroMemory(previousKey);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            CryptographicOperations.ZeroMemory(_dataKey);
            _state = new AuthState();
        }
    }

    private void Write(AuthState state)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(state, ServerConfig.Json);
        _file.State = Convert.ToBase64String(Encrypt(_dataKey, json, StateContext));
        CryptographicOperations.ZeroMemory(json);
        var tmp = _path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_file, ServerConfig.Json));
        File.Move(tmp, _path, overwrite: true);
    }

    private static (byte[] DataKey, VaultFile File) NewKeys(string password)
    {
        var dataKey = RandomNumberGenerator.GetBytes(32);
        var salt = RandomNumberGenerator.GetBytes(16);
        var passwordKey = DeriveKey(password, salt, Iterations);
        var file = new VaultFile
        {
            Iterations = Iterations,
            Salt = Convert.ToBase64String(salt),
            WrappedKey = Convert.ToBase64String(Encrypt(passwordKey, dataKey, KeyContext)),
        };
        CryptographicOperations.ZeroMemory(passwordKey);
        return (dataKey, file);
    }

    private static byte[] UnwrapKey(VaultFile file, string password)
    {
        var passwordKey = DeriveKey(password, Convert.FromBase64String(file.Salt), file.Iterations);
        try
        {
            return Decrypt(passwordKey, Convert.FromBase64String(file.WrappedKey), KeyContext);
        }
        catch (CryptographicException)
        {
            throw new CryptographicException("Wrong master password.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordKey);
        }
    }

    internal static VaultFile ReadFile(AuthPaths paths) =>
        JsonSerializer.Deserialize<VaultFile>(File.ReadAllText(FilePath(paths)), ServerConfig.Json)
        ?? throw new InvalidDataException("Bad vault file.");

    internal static byte[] DeriveKey(string password, byte[] salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, iterations, HashAlgorithmName.SHA256, 32);

    private static byte[] Encrypt(byte[] key, byte[] data, byte[] context)
    {
        var output = new byte[28 + data.Length];
        RandomNumberGenerator.Fill(output.AsSpan(0, 12));
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(output.AsSpan(0, 12), data, output.AsSpan(28), output.AsSpan(12, 16), context);
        return output;
    }

    internal static byte[] Decrypt(byte[] key, byte[] input, byte[] context)
    {
        if (input.Length < 28) throw new CryptographicException("Truncated data.");
        var data = new byte[input.Length - 28];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(input.AsSpan(0, 12), input.AsSpan(28), input.AsSpan(12, 16), data, context);
        return data;
    }
}

/// <summary>Reads the 1.4 - 1.6 format (key pair in vault.json, separate sealed files) once, to upgrade it.</summary>
internal sealed class VaultV1 : IDisposable
{
    private const string SealPrefix = "sealed:";
    private static readonly byte[] WrapContext = Encoding.ASCII.GetBytes("SecureVNC-vault-v1");
    private static readonly byte[] SealContext = Encoding.ASCII.GetBytes("SecureVNC-seal-v1");
    private readonly ECDiffieHellman _key;

    public VaultV1(AuthPaths paths, string masterPassword)
    {
        var file = Vault.ReadFile(paths);
        var passwordKey = Vault.DeriveKey(masterPassword, Convert.FromBase64String(file.Salt), file.Iterations);
        byte[] pkcs8;
        try { pkcs8 = Vault.Decrypt(passwordKey, Convert.FromBase64String(file.WrappedPrivateKey ?? ""), WrapContext); }
        catch (CryptographicException) { throw new CryptographicException("Wrong master password."); }
        _key = ECDiffieHellman.Create();
        _key.ImportPkcs8PrivateKey(pkcs8, out _);
        CryptographicOperations.ZeroMemory(pkcs8);
        CryptographicOperations.ZeroMemory(passwordKey);
    }

    public byte[] Unseal(byte[] sealedData)
    {
        int pubLen = (sealedData[0] << 8) | sealedData[1];
        using var sender = ECDiffieHellman.Create();
        sender.ImportSubjectPublicKeyInfo(sealedData.AsSpan(2, pubLen), out _);
        var aesKey = _key.DeriveKeyFromHash(sender.PublicKey, HashAlgorithmName.SHA256, SealContext, null);
        return Vault.Decrypt(aesKey, sealedData[(2 + pubLen)..], SealContext);
    }

    public static bool IsSealed(string text) => text.StartsWith(SealPrefix, StringComparison.Ordinal);
    public byte[] UnsealText(string text) => Unseal(Convert.FromBase64String(text[SealPrefix.Length..]));
    public void Dispose() => _key.Dispose();
}
