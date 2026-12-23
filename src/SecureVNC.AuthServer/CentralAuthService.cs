using System.IO.Pipes;
using System.Net;
using System.Net.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using SecureVNC.Shared.Central;
using SecureVNC.Shared.Hosting;
using SecureVNC.Shared.Security;

namespace SecureVNC.AuthServer;

/// <summary>
/// SecureVNC Auth Server: administrators (password + Google Authenticator) are kept here, viewers get tickets here,
/// computers join with the join key and get a certificate from the organization CA. Every decision goes to the audit.
/// All data is in one file sealed with the master password (see <see cref="Vault"/>): after a restart the server is
/// locked - it does not even listen on the network - until an administrator unlocks it in the Auth Console. This service
/// is the only one that writes the file; the console asks for every change over a local pipe.
/// </summary>
public sealed partial class CentralAuthService(AuthPaths paths)
{
    private AuthConfig _config = AuthConfig.Load(paths);
    private readonly CancellationTokenSource _cts = new();
    private readonly object _credsLock = new();
    private readonly object _stateLock = new();
    private readonly AuthThrottle _unlockThrottle = new(5, TimeSpan.FromMinutes(5));
    private AuthThrottle _throttle = new(5, TimeSpan.FromMinutes(5));
    private CancellationTokenSource? _listenCts;
    private TcpListener? _listener;
    private ServerCredentials? _creds;
    private DateTime _credsCheckedUtc;
    private X509Certificate2? _ca;
    private X509Certificate2? _caKey;
    private Vault? _vault;
    private readonly Dictionary<string, DateTime> _sessions = [];   // logged-in Auth Consoles
    private static readonly TimeSpan SessionLife = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan RequestDeadline = TimeSpan.FromSeconds(20);
    private string? _listenAddress;
    private readonly ConnectionLimiter _limiter = new(maxTotal: 64, maxPerAddress: 8);
    private readonly TicketBook _tickets = new();

    public int Port => _config.Port;

    /// <summary>"not-set-up" (no master password yet), "locked" or "unlocked".</summary>
    public string State
    {
        get
        {
            lock (_stateLock) return !paths.IsInitialized ? "not-set-up" : _caKey is null ? "locked" : "unlocked";
        }
    }

    /// <summary>Starts locked: only the local unlock pipe runs until <see cref="Unlock"/>.</summary>
    public void Start(string? listenAddress = null, bool unlockPipe = true)
    {
        if (Directory.Exists(paths.DataDir)) ServerPaths.Harden(paths.DataDir);   // ownership and links, see ServerPaths
        AuthData.Prepare(paths);
        _config = AuthConfig.Load(paths);
        _listenAddress = listenAddress;
        if (unlockPipe) _ = Task.Run(PipeLoopAsync);
        Log.Info(State == "not-set-up"
            ? "Auth server waits for a master password (open the SecureVNC Auth Console)"
            : "Auth server is locked: enter the master password in the SecureVNC Auth Console");
    }

    public void Stop()
    {
        Lock("service stopping");
        _cts.Cancel();
        Log.Info("Auth server stopped");
    }

    private Vault Data => _vault ?? throw new InvalidOperationException("The auth server is locked.");

    /// <summary>First start: sets the master password (a new organization CA, or the data of a version before 1.4).</summary>
    public void Setup(string masterPassword)
    {
        lock (_stateLock)
        {
            if (paths.IsInitialized) throw new InvalidOperationException("The master password is already set.");
            AuthData.Setup(paths, masterPassword, AuditLine).Dispose();
            Unlock(masterPassword);
        }
    }

    /// <summary>Opens the vault with the master password and starts serving the network.</summary>
    public void Unlock(string masterPassword)
    {
        lock (_stateLock)
        {
            if (!paths.IsInitialized) throw new InvalidOperationException("No master password has been set yet.");
            if (_caKey is not null) return;
            if (_unlockThrottle.IsLocked("unlock")) throw new InvalidOperationException("Too many wrong master passwords. Wait 5 minutes.");
            try
            {
                _vault = AuthData.Open(paths, masterPassword, AuditLine);
            }
            catch (CryptographicException)
            {
                _unlockThrottle.Fail("unlock");
                AuditLine("UNLOCK-FAILED  wrong master password");
                Thread.Sleep(1000);
                throw new InvalidOperationException("Wrong master password.");
            }
            catch (InvalidDataException ex)
            {
                AuditLine($"UNLOCK-FAILED  {ex.Message}");
                throw new InvalidOperationException(ex.Message);
            }
            _unlockThrottle.Success("unlock");
            _caKey = AuthData.OpenCa(_vault);
            _ca = new X509Certificate2(_caKey.Export(X509ContentType.Cert));
            _throttle = new AuthThrottle(_config.MaxFailedAttempts, TimeSpan.FromMinutes(_config.LockoutMinutes));
            _creds = null;
            GetCredentials();

            var address = IPAddress.Parse(_listenAddress ?? _config.ListenAddress);
            _listenCts = new CancellationTokenSource();
            _listener = new TcpListener(address, _config.Port);
            if (address.Equals(IPAddress.IPv6Any)) _listener.Server.DualMode = true;
            _listener.Start();
            _ = AcceptLoop(_listener, _listenCts.Token);
            AuditLine($"UNLOCKED  auth server listening on port {_config.Port}");
        }
    }

    /// <summary>Forgets the keys and stops serving the network until the master password is entered again.</summary>
    public void Lock(string reason)
    {
        lock (_stateLock)
        {
            if (_caKey is null) return;
            _listenCts?.Cancel();
            _listener?.Stop();
            _caKey.Dispose();
            _caKey = null;
            lock (_credsLock)
            {
                _creds?.ServerCertificate.Dispose();   // also deletes its temporary Windows key file
                _creds = null;
            }
            _vault?.Dispose();
            _vault = null;
            lock (_sessions) _sessions.Clear();
            AuditLine($"LOCKED  ({reason})");
        }
    }

    /// <summary>
    /// Local pipe for the Auth Console. One pipe object for the whole life of the service: if it were created anew for
    /// each request, another program could take the name in between. FirstPipeInstance refuses to share a name that
    /// someone already took.
    /// </summary>
    private async Task PipeLoopAsync()
    {
        var security = new PipeSecurity();
        foreach (var sid in new[] { WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid })
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(sid, null), PipeAccessRights.FullControl, AccessControlType.Allow));

        if (!ServerPaths.IsAdministrator())   // only the self-test: the real service runs as SYSTEM
            security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User!, PipeAccessRights.FullControl, AccessControlType.Allow));

        while (!_cts.IsCancellationRequested)
        {
            try
            {
                using var pipe = NamedPipeServerStreamAcl.Create(AuthPipe.Name, PipeDirection.InOut, 1,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 0, 0, security);
                while (!_cts.IsCancellationRequested)
                {
                    await pipe.WaitForConnectionAsync(_cts.Token);
                    try
                    {
                        // A console that connects and says nothing must not block the others.
                        using var silent = new Timer(_ => { try { pipe.Disconnect(); } catch { /* already gone */ } }, null, 10_000, Timeout.Infinite);
                        var request = CentralProtocol.Read<AuthPipeRequest>(pipe);
                        silent.Change(Timeout.Infinite, Timeout.Infinite);
                        CentralProtocol.Write(pipe, HandleConsole(request));
                        pipe.WaitForPipeDrain();
                    }
                    catch (Exception ex) when (ex is IOException or InvalidDataException or System.Text.Json.JsonException or InvalidOperationException)
                    {
                        Log.Info($"Auth Console pipe: {ex.Message}");
                    }
                    if (pipe.IsConnected) pipe.Disconnect();
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Log.Info($"Auth Console pipe not available (is another program using its name?): {ex.Message}");
                try { await Task.Delay(5000, _cts.Token); } catch (OperationCanceledException) { break; }
            }
        }
    }

    private string NewSession()
    {
        var id = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        lock (_sessions)
        {
            foreach (var old in _sessions.Where(s => s.Value < DateTime.UtcNow).Select(s => s.Key).ToList()) _sessions.Remove(old);
            _sessions[id] = DateTime.UtcNow + SessionLife;
        }
        return id;
    }

    private bool SessionValid(string? id)
    {
        lock (_sessions)
        {
            if (id is null || !_sessions.TryGetValue(id, out var until) || until < DateTime.UtcNow) return false;
            _sessions[id] = DateTime.UtcNow + SessionLife;
            return true;
        }
    }

    /// <summary>One request of the Auth Console (also called directly by the self-test).</summary>
    public AuthPipeResponse HandleConsole(AuthPipeRequest r)
    {
        try
        {
            switch (r.Op)
            {
                case "status":
                    return Status();
                case "setup":
                    Setup(r.Password ?? "");
                    return Status();
                case "unlock":
                    Unlock(r.Password ?? "");
                    return Status();
                case "lock":
                    Lock("Auth Console");
                    return Status();
                case "login":
                    return ConsoleLogin(r);
            }
            if (!SessionValid(r.Session)) return new AuthPipeResponse { Error = "Log in to the Auth Console again.", State = State };
            return Manage(r);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or CryptographicException or FormatException)
        {
            return new AuthPipeResponse { Error = ex is ObjectDisposedException ? "The auth server is locked." : ex.Message, State = State };
        }
    }

    private AuthPipeResponse Status()
    {
        var state = State;
        return new AuthPipeResponse { Ok = true, State = state, NoUsers = state == "unlocked" && Data.Read(s => s.Users.Count == 0) };
    }

    private AuthPipeResponse ConsoleLogin(AuthPipeRequest r)
    {
        if (Data.Read(s => s.Users.Count == 0))   // right after setup: the first administrator is about to be added
            return new AuthPipeResponse { Ok = true, Session = NewSession() };
        var user = r.User ?? "";
        string key = $"console:{user.ToLowerInvariant()}";
        bool ok = !_throttle.IsLocked(key) && CheckLogin(user, r.Password ?? "", r.Code ?? "") is not null;
        if (ok) _throttle.Success(key); else { _throttle.Fail(key); Thread.Sleep(1000); }
        AuditLine($"{(ok ? "CONSOLE-LOGIN" : "CONSOLE-LOGIN-FAILED")}  user '{user}'");
        return ok ? new AuthPipeResponse { Ok = true, Session = NewSession() } : new AuthPipeResponse { Error = "Wrong user name, password or code." };
    }

    private AuthPipeResponse Manage(AuthPipeRequest r)
    {
        var done = new AuthPipeResponse { Ok = true };
        var name = r.User ?? "";
        UserRecord User(AuthState s) => s.FindUser(name) ?? throw new InvalidOperationException($"No administrator '{name}'.");
        ComputerRecord Computer(AuthState s) => s.FindComputer(r.Computer ?? "") ?? throw new InvalidOperationException($"No computer '{r.Computer}'.");
        string PasswordHash()
        {
            if (UserStore.CheckPassword(r.Password ?? "") is { } problem) throw new ArgumentException(problem);
            return PasswordHasher.Hash(r.Password!);
        }
        string Secret()
        {
            if (Convert.FromBase64String(r.Secret ?? "").Length < 16) throw new ArgumentException("Bad authenticator secret.");
            return r.Secret!;
        }

        switch (r.Op)
        {
            case "list":
                Data.Read(s =>
                {
                    done.Users = s.Users.Select(u => new AuthUserInfo(u.Name, u.CreatedUtc)).ToList();
                    done.Computers = System.Text.Json.JsonSerializer.Deserialize<List<ComputerRecord>>(System.Text.Json.JsonSerializer.Serialize(s.Computers));
                    done.RequireApproval = s.RequireApproval;
                    return true;
                });
                done.State = State;
                return done;
            case "joinkey":
                done.JoinKey = Data.Read(s => s.JoinKey);
                return done;
            case "newjoinkey":
                done.JoinKey = Data.Update(s =>
                {
                    s.DeployKeys.Clear();   // a leaked package must stop working too
                    return s.JoinKey = CentralProtocol.NewJoinKey();
                });
                AuditLine("JOIN-KEY  changed in the Auth Console; the keys of all installation packages are cancelled");
                return done;
            case "deploykey":
            {
                if (r.Days is < 1 or > 90) throw new ArgumentException("An installation package can be valid for 1 to 90 days.");
                var key = new DeployKey { Key = CentralProtocol.NewJoinKey(), CreatedUtc = DateTime.UtcNow, ExpiresUtc = DateTime.UtcNow.AddDays(r.Days) };
                Data.Update(s =>
                {
                    s.DeployKeys.RemoveAll(k => k.ExpiresUtc < DateTime.UtcNow.AddDays(-90));
                    if (s.DeployKeys.Count >= 50) throw new InvalidOperationException("Too many installation packages. 'New join key...' cancels all of them.");
                    s.DeployKeys.Add(key);
                });
                done.JoinKey = key.Key;
                AuditLine($"DEPLOY-KEY  for an installation package, valid until {key.ExpiresUtc.ToLocalTime():yyyy-MM-dd HH:mm}");
                return done;
            }
            case "adduser":
            {
                if (!UserStore.IsValidName(name)) throw new ArgumentException("User name: " + UserStore.NameRules);
                var record = new UserRecord { Name = name, PasswordHash = PasswordHash(), TotpSecret = Secret(), LastTotpStep = r.Step, CreatedUtc = DateTime.UtcNow };
                Data.Update(s =>
                {
                    if (s.FindUser(name) is not null) throw new InvalidOperationException($"'{name}' already exists.");
                    s.Users.Add(record);
                });
                break;
            }
            case "setpassword":
            {
                var hash = PasswordHash();
                Data.Update(s => { User(s).PasswordHash = hash; });
                break;
            }
            case "setsecret":
            {
                var secret = Secret();
                Data.Update(s =>
                {
                    var u = User(s);
                    (u.TotpSecret, u.LastTotpStep) = (secret, r.Step);
                });
                break;
            }
            case "removeuser":
                Data.Update(s =>
                {
                    var u = User(s);
                    if (s.Users.Count == 1) throw new InvalidOperationException("This is the last administrator. Add another one first.");
                    s.Users.Remove(u);
                });
                break;
            case "block":
                Data.Update(s => { Computer(s).Revoked = true; });
                break;
            case "allow":
                Data.Update(s =>
                {
                    var c = Computer(s);
                    c.Revoked = c.Pending = false;
                });
                break;
            case "delete":
                Data.Update(s => { s.Computers.Remove(Computer(s)); });
                break;
            case "allowrejoin":
                Data.Update(s => { Computer(s).RejoinAllowedUntilUtc = DateTime.UtcNow.AddMinutes(15); });
                break;
            case "approval":
                Data.Update(s => { s.RequireApproval = r.Flag; });
                break;
            case "changemaster":
                Data.ChangePassword(r.Password ?? "", r.NewPassword ?? "");
                break;
            default:
                return new AuthPipeResponse { Error = "Unknown request." };
        }
        AuditLine($"CONSOLE  {r.Op} {name}{r.Computer}{(r.Op == "approval" ? r.Flag ? "required" : "not required" : "")}");
        return done;
    }

    /// <summary>Password and code of an administrator; uses the code up. Returns the name as stored, or null.</summary>
    private string? CheckLogin(string user, string password, string code)
    {
        var record = Data.Read(s => s.FindUser(user) is { } u
            ? new UserRecord { Name = u.Name, PasswordHash = u.PasswordHash, TotpSecret = u.TotpSecret, LastTotpStep = u.LastTotpStep } : null);
        if (UserStore.CheckLogin(record, password, code, Convert.FromBase64String) is not { } login) return null;
        // The administrator may have been removed or changed during the slow password check.
        return Data.Update(s => UserStore.UseCode(s.FindUser(user), login)) ? record!.Name : null;
    }

    private async Task AcceptLoop(TcpListener listener, CancellationToken token)
    {
        var allowed = _config.AllowedNetworks.Select(IPNetwork.Parse).ToList();
        while (!token.IsCancellationRequested)
        {
            TcpClient tcp;
            try
            {
                tcp = await listener.AcceptTcpClientAsync(token);
            }
            catch (Exception) when (token.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException ex)
            {
                Log.Info($"Accept failed: {ex.Message}");
                continue;
            }

            var ep = (IPEndPoint)tcp.Client.RemoteEndPoint!;
            var ip = ep.Address.IsIPv4MappedToIPv6 ? ep.Address.MapToIPv4() : ep.Address;
            if (!allowed.Any(n => n.Contains(ip)))
            {
                Log.Info($"{ip}: rejected, not in allowed networks");
                tcp.Dispose();
                continue;
            }
            if (!_limiter.TryEnter(ip, Log.Info))
            {
                tcp.Dispose();
                continue;
            }
            _ = Task.Run(() =>
            {
                try { Handle(tcp, ip); }
                finally { _limiter.Leave(ip); }
            });
        }
    }

    private void Handle(TcpClient tcp, IPAddress ip)
    {
        using var _ = tcp;
        using var deadline = new LoginDeadline(tcp, RequestDeadline);
        try
        {
            var ns = tcp.GetStream();
            ns.ReadTimeout = ns.WriteTimeout = 15_000;
            using var ssl = new SslStream(ns, leaveInnerStreamOpen: false, ValidateComputerCertificate);
            ssl.AuthenticateAsServer(new SslServerAuthenticationOptions
            {
                ServerCertificateContext = GetCredentials().Context,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                ClientCertificateRequired = true,   // optional in practice: joining computers have none yet
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            });
            var computerCert = ssl.RemoteCertificate is null ? null : new X509Certificate2(ssl.RemoteCertificate);
            var request = CentralProtocol.Read<CentralRequest>(ssl);
            var response = request.Op switch
            {
                "enroll" => Enroll(request, computerCert, ip),
                "renew" => WithComputer(computerCert, ip, c => Renew(request, c, ip), allowPending: true),
                "verify" => WithComputer(computerCert, ip, c => Verify(request, c, ip)),
                "ping" => WithComputer(computerCert, ip, c => new CentralResponse { Ok = true, MachineName = c.Name }),
                "ticket" => IssueTicket(request, ip),
                "computers" => ListComputers(request, ip),
                "confirm" => WithComputer(computerCert, ip, c => ConfirmTicket(request, c, ip)),
                _ => new CentralResponse { Error = "Unknown request." },
            };
            CentralProtocol.Write(ssl, response);
        }
        catch (Exception ex) when (ex is IOException or AuthenticationException or InvalidDataException or System.Text.Json.JsonException or ObjectDisposedException)
        {
            Log.Info($"{ip}: {ex.Message}");
        }
        catch (Exception ex)
        {
            Log.Info($"{ip}: error: {ex}");
        }
    }

    /// <summary>
    /// A computer certificate, when sent, must come from the organization CA. An expired one is let through here so that
    /// a computer that was off for a while can prove who it is when joining again; nothing else accepts it.
    /// </summary>
    private bool ValidateComputerCertificate(object sender, X509Certificate? cert, X509Chain? _, SslPolicyErrors errors)
    {
        if (cert is null) return true;   // joining computer; requests other than "enroll" are refused below
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(_ca!);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));   // clientAuth
        return chain.Build(new X509Certificate2(cert));
    }

    private CentralResponse WithComputer(X509Certificate2? cert, IPAddress ip, Func<ComputerRecord, CentralResponse> action, bool allowPending = false)
    {
        if (cert is null) return new CentralResponse { Error = "This computer has not joined." };
        if (cert.NotAfter < DateTime.Now) return new CentralResponse { Error = "This computer's certificate has expired. Join it again." };
        var computer = Data.Read(s => s.BySerial(cert.SerialNumber));
        if (computer is null || computer.Revoked)
        {
            AuditLine($"REFUSED  computer certificate {cert.Subject} from {ip}: {(computer is null ? "unknown or deleted" : "blocked")} computer");
            return new CentralResponse { Error = computer is null ? "This computer is not registered. Join it again." : "This computer is blocked in the Auth Console." };
        }
        if (computer.Pending && !allowPending)
            return new CentralResponse { Error = "This computer waits for approval in the Auth Console." };
        return action(computer);
    }

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")]
    private static partial Regex ComputerNamePattern();

    private CentralResponse Enroll(CentralRequest r, X509Certificate2? cert, IPAddress ip)
    {
        string ipKey = $"enroll:{ip}";
        if (_throttle.IsLocked(ipKey)) return new CentralResponse { Error = "Too many failed attempts. Try again later." };

        var name = r.MachineName ?? "";
        var guid = r.MachineGuid ?? "";
        bool wellFormed = ComputerNamePattern().IsMatch(name) && !string.IsNullOrEmpty(r.PublicKey) && guid.Length <= 64;

        // A registered computer that proves itself with its own certificate needs no key: the key of the package it was
        // installed from has usually ended by the time a computer that was off for weeks joins again.
        bool Proves(ComputerRecord? c) => cert is not null && c is { Revoked: false } && c.Same(name, guid)
                                          && c.Serials.Contains(cert.SerialNumber, StringComparer.OrdinalIgnoreCase);
        var (keyOk, keyInfo) = CheckJoinKey(r.JoinKey);
        if (!keyOk && !(wellFormed && Data.Read(s => Proves(s.FindComputer(name)))))
        {
            _throttle.Fail(ipKey);
            AuditLine($"JOIN-REFUSED  {name} from {ip}: {keyInfo}");
            Thread.Sleep(1000);
            return new CentralResponse
            {
                Error = keyInfo == ExpiredPackage
                    ? "The key of this installation package has expired. Create a new package in the Auth Console." : "Wrong join key.",
            };
        }
        _throttle.Success(ipKey);
        if (!wellFormed) return new CentralResponse { Error = "Bad request." };

        // Viewers trust a name because of its certificate, so a registered name is not given away for the join key alone:
        // every joined computer holds that key, and plain clones even share the machine GUID. The computer proves itself
        // with its current certificate, or an administrator allows the re-join. The registered computer is not touched
        // by a refused attempt. Decided and recorded in one step, so two requests cannot both get the name.
        string? refusal = null, audit = null;
        bool pending = false;
        X509Certificate2? issued = null;
        Data.Update(s =>
        {
            var record = s.FindComputer(name);
            if (!keyOk && !Proves(record))   // blocked, deleted or replaced since the check above
            {
                refusal = "Wrong join key.";
                audit = $"JOIN-REFUSED  {name} from {ip}: {keyInfo}";
                return;
            }
            if (record is { Revoked: true })
            {
                refusal = "This computer is blocked in the Auth Console.";
                audit = $"JOIN-REFUSED  {name} from {ip}: the computer is blocked";
                return;
            }
            if (record is not null)
            {
                bool proven = Proves(record);
                if (!proven && record.RejoinAllowedUntilUtc < DateTime.UtcNow)
                {
                    record.RejoinRequestedUtc = DateTime.UtcNow;
                    record.RejoinRequestedFrom = AuthData.Display(ip);
                    refusal = $"A computer named {name} is already registered. If this is the same computer (reinstalled), select it in the " +
                              "Auth Console > Computers, click 'Allow re-join' and join again within 15 minutes.";
                    audit = $"JOIN-REFUSED  {name} from {ip}: the name is registered and the request does not prove to be that computer";
                    return;
                }
            }
            else
            {
                record = new ComputerRecord { Name = name, Pending = s.RequireApproval };
                s.Computers.Add(record);
            }
            (issued, var certAddress) = Issue(s, name, r.PublicKey!, ip);
            pending = record.Pending;
            record.MachineGuid = guid;
            record.Serials = [issued.SerialNumber];   // joining again replaces the old certificates
            record.CertificateAddress = certAddress;
            record.JoinedUtc = record.LastSeenUtc = DateTime.UtcNow;
            record.LastAddress = AuthData.Display(ip);
            (record.RejoinAllowedUntilUtc, record.RejoinRequestedUtc, record.RejoinRequestedFrom) = (default, default, "");
        });
        if (refusal is not null)
        {
            AuditLine(audit!);
            return new CentralResponse { Error = refusal };
        }
        AuditLine($"JOINED  {name} from {ip} ({(keyOk ? keyInfo : "own certificate")}){(pending ? " - waits for approval" : "")}");
        return Certificate(name, issued!);
    }

    private const string ExpiredPackage = "the key of its installation package has expired";

    /// <summary>The permanent join key, or the key of an installation package that has not ended. The text is for the audit.</summary>
    private (bool Ok, string Info) CheckJoinKey(string? key)
    {
        static byte[] Bytes(string? k) => Encoding.ASCII.GetBytes(CentralProtocol.NormalizeJoinKey(k));
        var given = Bytes(key);
        return Data.Read(s =>
        {
            if (CryptographicOperations.FixedTimeEquals(Bytes(s.JoinKey), given)) return (true, "join key");
            DeployKey? package = null;
            foreach (var k in s.DeployKeys)
                if (CryptographicOperations.FixedTimeEquals(Bytes(k.Key), given)) package = k;
            if (package is null) return (false, "wrong join key");
            return package.ExpiresUtc > DateTime.UtcNow
                ? (true, $"package of {package.CreatedUtc.ToLocalTime():yyyy-MM-dd HH:mm}") : (false, ExpiredPackage);
        });
    }

    private CentralResponse Certificate(string name, X509Certificate2 issued) => new()
    {
        Ok = true, MachineName = name,
        Certificate = Convert.ToBase64String(issued.RawData),
        CaCertificate = Convert.ToBase64String(_ca!.RawData),
    };

    private CentralResponse Renew(CentralRequest r, ComputerRecord computer, IPAddress ip)
    {
        if (string.IsNullOrEmpty(r.PublicKey)) return new CentralResponse { Error = "Bad request." };
        var issued = Data.Update(s =>
        {
            // Read again: it may have been blocked or deleted since the request was accepted.
            if (s.FindComputer(computer.Name) is not { Revoked: false } record) return null;
            var (cert, certAddress) = Issue(s, computer.Name, r.PublicKey, ip);
            record.Serials.Add(cert.SerialNumber);
            if (record.Serials.Count > 3) record.Serials.RemoveAt(0);
            record.CertificateAddress = certAddress;
            record.LastSeenUtc = DateTime.UtcNow;
            record.LastAddress = AuthData.Display(ip);
            return cert;
        });
        if (issued is null) return new CentralResponse { Error = "This computer is not allowed." };
        AuditLine($"RENEWED  {computer.Name} at {ip}");
        return Certificate(computer.Name, issued);
    }

    private void Seen(ComputerRecord computer, IPAddress ip) => Data.Update(s =>
    {
        if (s.FindComputer(computer.Name) is not { } record) return;
        record.LastSeenUtc = DateTime.UtcNow;
        record.LastAddress = AuthData.Display(ip);
    });

    private CentralResponse Verify(CentralRequest r, ComputerRecord computer, IPAddress ip)
    {
        var user = r.User ?? "";
        var client = r.ClientAddress ?? "?";
        string userKey = $"user:{user.ToLowerInvariant()}", clientKey = $"client:{client}";

        bool ok = !_throttle.IsLocked(userKey) && !_throttle.IsLocked(clientKey)
                  && CheckLogin(user, r.Password ?? "", r.Code ?? "") is not null;

        Seen(computer, ip);

        if (!ok)
        {
            _throttle.Fail(userKey);
            _throttle.Fail(clientKey);
            AuditLine($"LOGIN-FAILED  user '{user}' from {client} to {computer.Name} ({ip})");
            Thread.Sleep(1000);
            return new CentralResponse { Error = $"Login failed for '{user}'." };
        }
        _throttle.Success(userKey);
        _throttle.Success(clientKey);
        AuditLine($"LOGIN  user '{user}' from {client} to {computer.Name} ({ip})");
        return new CentralResponse { Ok = true, MachineName = computer.Name };
    }

    /// <summary>Password and code of someone at a viewer, with the lockout for the user and for the viewer's address.</summary>
    private bool ViewerLogin(CentralRequest r, string viewer, string purpose)
    {
        var user = r.User ?? "";
        string userKey = $"user:{user.ToLowerInvariant()}", clientKey = $"client:{viewer}";
        bool ok = !_throttle.IsLocked(userKey) && !_throttle.IsLocked(clientKey)
                  && CheckLogin(user, r.Password ?? "", r.Code ?? "") is not null;
        if (ok)
        {
            _throttle.Success(userKey);
            _throttle.Success(clientKey);
            return true;
        }
        _throttle.Fail(userKey);
        _throttle.Fail(clientKey);
        AuditLine($"LOGIN-FAILED  user '{user}' from {viewer} to {purpose}");
        Thread.Sleep(1000);
        return false;
    }

    private List<ComputerEntry> AllowedComputers() => Data.Read(s => s.Computers.Where(c => !c.Revoked && !c.Pending)
        .Select(c => new ComputerEntry(c.Name, c.LastAddress)).OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ToList());

    /// <summary>The viewer's list of computers; administrators may connect to all of them.</summary>
    private CentralResponse ListComputers(CentralRequest r, IPAddress ip)
    {
        string viewer = AuthData.Display(ip);
        if (!ViewerLogin(r, viewer, "the list of computers")) return new CentralResponse { Error = "Authentication failed." };
        AuditLine($"COMPUTER-LIST  user '{r.User}' from {viewer}");
        return new CentralResponse { Ok = true, Computers = AllowedComputers() };
    }

    /// <summary>
    /// A viewer asks for a ticket to one computer. Password and code are checked here; the computer only ever sees
    /// the signed ticket, which is bound to it, to this viewer's address and to one connection.
    /// </summary>
    private CentralResponse IssueTicket(CentralRequest r, IPAddress ip)
    {
        var user = r.User ?? "";
        var computerName = r.Computer ?? "";
        string viewer = AuthData.Display(ip);
        if (!ViewerLogin(r, viewer, computerName)) return new CentralResponse { Error = "Authentication failed." };

        var computer = Data.Read(s => s.FindComputer(computerName));
        if (computer is null || computer.Revoked || computer.Pending)
        {
            AuditLine($"TICKET-REFUSED  user '{user}' from {viewer} to {computerName}: computer {(computer is null ? "not registered" : computer.Revoked ? "blocked" : "waits for approval")}");
            return new CentralResponse { Error = $"{computerName} is not allowed by the auth server." };
        }
        byte[] nonce;
        try { nonce = Convert.FromBase64String(r.Nonce ?? ""); }
        catch (FormatException) { return new CentralResponse { Error = "Bad request." }; }
        if (nonce.Length != 32) return new CentralResponse { Error = "Bad request." };

        var payload = new TicketPayload
        {
            Id = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)),
            User = Data.Read(s => s.FindUser(user)?.Name) ?? user,
            Computer = computer.Name,
            ClientAddress = viewer,
            Nonce = Convert.ToBase64String(nonce),
            IssuedUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
        };
        using var key = (_caKey ?? throw new InvalidOperationException("locked")).GetECDsaPrivateKey()!;
        var (ticket, signature) = Tickets.Sign(payload, key);
        _tickets.Add(payload);
        AuditLine($"TICKET  user '{payload.User}' from {viewer} to {computer.Name}");
        return new CentralResponse
        {
            Ok = true, Ticket = Convert.ToBase64String(ticket), Signature = Convert.ToBase64String(signature),
            Computers = r.WantComputers ? AllowedComputers() : null,
        };
    }

    /// <summary>The computer asks: did you issue this ticket for me? Each ticket is confirmed once.</summary>
    private CentralResponse ConfirmTicket(CentralRequest r, ComputerRecord computer, IPAddress ip)
    {
        var payload = _tickets.Confirm(r.TicketId ?? "", computer.Name, r.Nonce ?? "");
        if (payload is not null && Data.Read(s => s.FindUser(payload.User)) is null) payload = null;   // removed since
        if (payload is null)
        {
            AuditLine($"CONFIRM-REFUSED  ticket {r.TicketId} on {computer.Name} ({ip}): unknown, used, expired or for another computer");
            return new CentralResponse { Error = "The auth server did not issue this ticket for this computer (or it was already used)." };
        }
        Seen(computer, ip);
        AuditLine($"LOGIN  user '{payload.User}' from {payload.ClientAddress} to {computer.Name} ({ip})");
        return new CentralResponse { Ok = true, User = payload.User, MachineName = computer.Name };
    }

    /// <summary>
    /// The certificate names only this computer: its name and the address the auth server sees it on.
    /// Addresses the computer claims are not used, so it cannot obtain a certificate for someone else's address.
    /// </summary>
    private (X509Certificate2 Certificate, string Address) Issue(AuthState state, string name, string publicKeyBase64, IPAddress ip)
    {
        var publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(Convert.FromBase64String(publicKeyBase64), out _);

        // An address another registered computer used recently stays out of the certificate (DHCP reuse, or
        // someone taking the address of a computer that is off): viewers must not trust a stranger at that address.
        string address = AuthData.Display(ip);
        var holder = state.Computers.FirstOrDefault(c =>
            !c.Revoked && !string.Equals(c.Name, name, StringComparison.OrdinalIgnoreCase) && c.CertificateAddress == address &&
            c.LastSeenUtc > DateTime.UtcNow - CentralProtocol.ComputerCertificateLifetime - TimeSpan.FromDays(1));
        IPAddress[] ips = holder is null ? [ip] : [];
        if (holder is not null)
            AuditLine($"ADDRESS-IN-USE  {name}: {address} was used by {holder.Name}; certificate issued for the name only");

        var ca = _caKey ?? throw new InvalidOperationException("locked");
        var cert = CertificateManager.IssueCertificate(ca, publicKey, name, [name, name + ".local"], ips, clientAuth: true,
            CentralProtocol.ComputerCertificateLifetime);
        return (cert, holder is null ? address : "");
    }

    private void AuditLine(string line)
    {
        AuthData.Audit(paths, line);
        Log.Info(line);
    }

    private ServerCredentials GetCredentials()
    {
        lock (_credsLock)
        {
            if (_creds is null || DateTime.UtcNow - _credsCheckedUtc > TimeSpan.FromMinutes(1))
            {
                // The CA key stays in memory. Windows TLS insists on a key file for the server's own certificate, and a crash
                // or power cut can leave that file behind - so this certificate is good for one day only.
                var ca = _caKey ?? throw new InvalidOperationException("The auth server is locked.");
                var (dns, ips) = CertificateManager.CurrentIdentity();
                if (_creds is null || _creds.ServerCertificate.NotAfter < DateTime.Now.AddHours(12) || !CertificateManager.Covers(_creds.ServerCertificate, dns, ips))
                {
                    using var fresh = CertificateManager.IssueServerCertificate(ca, dns, ips, Tickets.AuthServerEkuOid, TimeSpan.FromDays(1));
                    var leaf = new X509Certificate2(fresh.Export(X509ContentType.Pkcs12), (string?)null, X509KeyStorageFlags.Exportable);
                    _creds = new ServerCredentials(leaf, _ca!, CertificateManager.TlsContext(leaf, _ca!));
                }
                _credsCheckedUtc = DateTime.UtcNow;
            }
            return _creds;
        }
    }
}
