using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SecureVNC.Client;
using SecureVNC.AuthServer;
using SecureVNC.Server;
using SecureVNC.Shared.Central;
using SecureVNC.Shared.Hosting;
using SecureVNC.Shared.Protocol;
using SecureVNC.Shared.Security;

// End-to-end self-test: real server + real client on loopback, temporary data folder.
// Does not inject any input, so it never touches the mouse or keyboard.

if (args.Length == 2 && args[0] == "--child-users")   // second process of the "two programs change users.json" test
{
    ServerPaths.UseDataDir(args[1]);
    for (int i = 0; i < 60; i++) UserStore.Update(s => s.Users.Add(new UserRecord { Name = $"child-{i}" }));
    return 0;
}

// .NET leaves every CA a TLS server used in the account's "Intermediate CA" store: take away what this run adds.
HashSet<string> StoredCas(Action<X509Store>? change = null)
{
    using var store = new X509Store(StoreName.CertificateAuthority, StoreLocation.CurrentUser);
    store.Open(change is null ? OpenFlags.ReadOnly : OpenFlags.ReadWrite);
    change?.Invoke(store);
    return store.Certificates.Where(c => c.Subject.StartsWith("CN=SecureVNC ")).Select(c => c.Thumbprint).ToHashSet();
}
var casBefore = StoredCas();

Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);   // same as the real server
int failures = 0;
void Check(bool ok, string what)
{
    Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  {what}");
    if (!ok) failures++;
}

// 1. TOTP against the RFC 6238 test vectors (SHA-1, last 6 of the 8 digits).
var rfcSecret = Encoding.ASCII.GetBytes("12345678901234567890");
Check(Totp.Compute(rfcSecret, 59 / 30) == "287082", "TOTP RFC 6238 vector t=59");
Check(Totp.Compute(rfcSecret, 1111111109 / 30) == "081804", "TOTP RFC 6238 vector t=1111111109");
Check(Base32.Encode(Encoding.ASCII.GetBytes("foobar")) == "MZXW6YTBOI", "Base32 RFC 4648 vector");

if (!args.Contains("--cold"))
using (var cap = new ScreenCapturer())
{
    bool ok = cap.Capture();
    int nonBlack = 0;
    var px = ok ? cap.Pixels : default;
    for (int i = 0; i < px.Length; i += 4 * 97) if (px[i] != 0 || px[i + 1] != 0 || px[i + 2] != 0) nonBlack++;
    Check(ok && nonBlack > 0, $"screen capture {cap.Width}x{cap.Height}, ok={ok}, sampled non-black={nonBlack}, err={System.Runtime.InteropServices.Marshal.GetLastPInvokeError()}");
}

string? desktopName = null;
bool firstSync = false, secondSync = true;
var syncThread = new Thread(() =>
{
    firstSync = DesktopSwitcher.SyncThreadToInputDesktop();
    secondSync = DesktopSwitcher.SyncThreadToInputDesktop();
    desktopName = DesktopSwitcher.CurrentName;
});
syncThread.Start();
syncThread.Join();
Check(firstSync && !secondSync && desktopName == "Default", $"worker thread follows input desktop ('{desktopName}')");

// 2. PKI + user in a temporary data folder.
var temp = Path.Combine(Path.GetTempPath(), "securevnc-selftest-" + Guid.NewGuid().ToString("N"));
ServerPaths.UseDataDirForTesting(temp);
TrustStore.UseDirForTesting(Path.Combine(temp, "client"));
using (var ca = CertificateManager.InitializePki(force: true))
    Check(ca.Subject.Contains("SecureVNC CA"), $"local CA created ({CertificateManager.Fingerprint(ca)[..23]}...)");

var secret = Totp.NewSecret();
const string password = "correct horse battery";
var store = new UserStore();
store.Users.Add(UserStore.CreateRecord("tester", password, secret, acceptedStep: 0));
store.Save();

var config = new ServerConfig { Port = 15901, ListenAddress = "127.0.0.1" };
var server = new RfbServer(config);
server.Start();

int prompts = 0;
bool Trust(System.Security.Cryptography.X509Certificates.X509Certificate2 ca, bool changed)
{
    prompts++;
    return true;
}

string Code(int offset) => Totp.Compute(secret, Totp.CurrentStep(DateTimeOffset.UtcNow) + offset);

Exception? Try(Action a)
{
    try { a(); return null; }
    catch (Exception ex) { return ex; }
}

// 3. Good login, receive a frame.
var code0 = Code(0);
RfbClient? client = null;
var err = Try(() => client = RfbClient.Connect(new ConnectOptions("127.0.0.1", 15901, "tester", password, code0), TrustStore.Load(), Trust));
Check(err is null && client is not null, $"login with password + TOTP {(err is null ? $"({client!.TlsInfo})" : err.Message)}");
Check(prompts == 1, "first connection asked to trust the CA");
if (client is not null)
{
    var frame = new ManualResetEventSlim();
    int pixelsSeen = 0;
    client.RegionUpdated += r =>
    {
        pixelsSeen += r.Width * r.Height;
        frame.Set();
    };
    client.Disconnected += e => Console.WriteLine($"      client disconnected: {e}");
    client.Start();
    bool got = frame.Wait(TimeSpan.FromSeconds(10));
    Check(got && client.Width > 0 && client.Height > 0, $"received screen {client.Width}x{client.Height} ({pixelsSeen} px)");
    Check(server.Sessions.Count == 1, "server lists 1 active session");

    // Without the service, Ctrl+Alt+Del cannot be done; the session must survive the request.
    client.SendCtrlAltDel();
    Thread.Sleep(3000);
    Check(server.Sessions.Count == 1, "Ctrl+Alt+Del without service: session stays up");

    // ----- Picture: monitor list, monitor choice, JPEG and 16-bit colour on the real screen -----
    var vc = VideoChoice.Parse(new VideoPreferences(PictureQuality.LowBandwidth, 5, 2).ToEncodings());
    Check(vc is { Mode: RectMode.Jpeg, JpegQuality: 50, MaxFps: 5, Monitor: 2, WantsMonitorList: true }, "viewer choices travel in SetEncodings and are read back");
    var monitorsSeen = new ManualResetEventSlim();
    client.MonitorsChanged += () => monitorsSeen.Set();
    if (client.Monitors.Count == 0) monitorsSeen.Wait(5000);
    Check(client.Monitors.Count >= 1, $"monitor list received ({string.Join(", ", client.Monitors.Select(m => $"{m.Width}x{m.Height}{(m.Primary ? "*" : "")}"))})");

    long FullFrame(VideoPreferences prefs)
    {
        using var full = new ManualResetEventSlim();
        void OnRegion(System.Drawing.Rectangle r) { if (r.X == 0 && r.Y == 0 && r.Width == client!.Width && r.Height == client.Height) full.Set(); }
        long before = client!.BytesReceived;
        client.RegionUpdated += OnRegion;
        client.SetVideo(prefs);
        bool got = full.Wait(10_000);
        client.RegionUpdated -= OnRegion;
        return got ? client.BytesReceived - before : -1;
    }
    // (asking for the mode already in use sends no new full picture, so start with a change)
    long jpeg80 = FullFrame(new VideoPreferences(PictureQuality.Balanced));
    long jpeg50 = FullFrame(new VideoPreferences(PictureQuality.LowBandwidth));
    long colors16 = FullFrame(new VideoPreferences(PictureQuality.Colors16));
    long lossless = FullFrame(new VideoPreferences(PictureQuality.Lossless));
    Check(lossless > 0 && jpeg80 > 0 && jpeg50 > 0 && colors16 > 0 && server.Sessions.Count == 1,
        $"picture modes work: lossless {lossless / 1024} KB, JPEG 80 {jpeg80 / 1024} KB, JPEG 50 {jpeg50 / 1024} KB, 16-bit {colors16 / 1024} KB per full screen");

    if (client.Monitors.Count >= 1)
    {
        var first = client.Monitors[0];
        long one = FullFrame(client.Video with { Quality = PictureQuality.Lossless, Monitor = 1 });
        Check(one > 0 && client.Width == first.Width && client.Height == first.Height,
            $"monitor 1 only: picture is {client.Width}x{client.Height} (monitor {first.Width}x{first.Height})");
        FullFrame(client.Video with { Monitor = 0 });
        Check(client.Width >= first.Width, $"all monitors again: {client.Width}x{client.Height}");
    }
    client.Dispose();
}

// Attack test: malformed and hostile handshakes from the network must not crash or wedge the server.
var rnd = new Random(20261123);
// Own instance with a huge lockout limit, so that the garbage "logins" do not lock 127.0.0.1 for the tests below.
var fuzzServer = new RfbServer(new ServerConfig { Port = 15903, ListenAddress = "127.0.0.1", MaxFailedAttempts = 1_000_000 });
fuzzServer.Start();
int fuzzRuns = 90;
var fuzzOutcomes = new Dictionary<string, int>();
var fuzzWatch = System.Diagnostics.Stopwatch.StartNew();
for (int i = 0; i < fuzzRuns; i++)
{
    try
    {
        using var t = new System.Net.Sockets.TcpClient();
        t.Connect("127.0.0.1", 15903);
        var st = t.GetStream();
        st.ReadTimeout = st.WriteTimeout = 3000;
        var junk = new byte[rnd.Next(1, 6000)];
        rnd.NextBytes(junk);
        if (i % 3 == 0)
        {
            st.Write(junk);   // not even TLS
            try { st.ReadByte(); } catch (IOException) { }
        }
        else
        {
            using var ssl = new System.Net.Security.SslStream(st, false, (_, _, _, _) => true);
            ssl.AuthenticateAsClient("localhost");
            ssl.ReadExactly(new byte[12]);
            if (i % 3 == 1)
            {
                ssl.Write(junk);   // garbage instead of the version
                try { ssl.ReadByte(); } catch (IOException) { }
            }
            else
            {
                ssl.Write(Encoding.ASCII.GetBytes("RFB 003.008\n"));
                int n = ssl.ReadByte();
                ssl.ReadExactly(new byte[n]);
                ssl.WriteByte(0x80);
                var lenBytes = new byte[4];
                ssl.ReadExactly(lenBytes);
                ssl.ReadExactly(new byte[System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(lenBytes)]);
                junk[0] = (byte)(i % 2 == 0 ? 255 : rnd.Next(1, 64));   // oversized or random user name length
                ssl.Write(junk);
                try { while (ssl.ReadByte() >= 0) { } } catch (IOException) { }   // until the server hangs up
            }
        }
    }
    catch (Exception ex) { fuzzOutcomes[ex.GetType().Name] = fuzzOutcomes.GetValueOrDefault(ex.GetType().Name) + 1; continue; }
    fuzzOutcomes["closed by server"] = fuzzOutcomes.GetValueOrDefault("closed by server") + 1;
}
bool alive;
using (var probe = new System.Net.Sockets.TcpClient())
{
    probe.Connect("127.0.0.1", 15903);
    using var ssl = new System.Net.Security.SslStream(probe.GetStream(), false, (_, _, _, _) => true);
    ssl.AuthenticateAsClient("localhost");
    var v = new byte[12];
    ssl.ReadExactly(v);
    alive = Encoding.ASCII.GetString(v) == "RFB 003.008\n";
}
Check(alive && fuzzServer.Sessions.Count == 0,
    $"attack test: {fuzzRuns} malformed/hostile handshakes, server still answers ({fuzzWatch.Elapsed.TotalSeconds:F1} s; {string.Join(", ", fuzzOutcomes.Select(kv => $"{kv.Key} {kv.Value}"))})");

// 4. Replay of the same code must fail.
err = Try(() => RfbClient.Connect(new ConnectOptions("127.0.0.1", 15901, "tester", password, code0), TrustStore.Load(), Trust).Dispose());
Check(err is AuthenticationException, $"reused TOTP code rejected ({err?.Message})");

// 5. Wrong password must fail.
err = Try(() => RfbClient.Connect(new ConnectOptions("127.0.0.1", 15901, "tester", "wrong password!!", Code(1)), TrustStore.Load(), Trust).Dispose());
Check(err is AuthenticationException, $"wrong password rejected ({err?.Message})");

// 6. Unknown user must fail the same way.
err = Try(() => RfbClient.Connect(new ConnectOptions("127.0.0.1", 15901, "nobody", password, Code(1)), TrustStore.Load(), Trust).Dispose());
Check(err is AuthenticationException, $"unknown user rejected ({err?.Message})");

// 7. The server certificate covers exactly this machine's names and addresses.
using (var leaf = CertificateManager.LoadProtected(ServerPaths.ServerCertFile))
{
    Check(leaf.MatchesHostname("127.0.0.1", false, false) && leaf.MatchesHostname(Environment.MachineName, false, false)
          && !leaf.MatchesHostname("127.0.0.2", false, false) && !leaf.MatchesHostname("evil.example", false, false),
        "certificate host name check (machine name/IPs yes, others no)");
}

// 8. Another host name in the certificate, with the next code.
err = Try(() => RfbClient.Connect(new ConnectOptions("localhost", 15901, "tester", password, Code(1)), TrustStore.Load(), Trust).Dispose());
Check(err is null, $"login as 'localhost' with next code {(err is null ? "" : err.Message)}");
Check(prompts == 2, "new host name asked once for trust (per-host pinning)");

// 9. Lockout after repeated failures.
for (int i = 0; i < 5; i++)
    Try(() => RfbClient.Connect(new ConnectOptions("127.0.0.1", 15901, "tester", "bad password " + i, "000000"), TrustStore.Load(), Trust).Dispose());
err = Try(() => RfbClient.Connect(new ConnectOptions("127.0.0.1", 15901, "tester", password, Code(1)), TrustStore.Load(), Trust).Dispose());
Check(err is AuthenticationException && err.Message.Contains("Too many"), $"lockout after failed attempts ({err?.Message})");

server.Stop();
Thread.Sleep(300);

// Third audit: a connection that sends one byte now and then must not keep its place. Runs while the other tests go on.
(Func<string?> Result, Thread Worker) SlowConnection(int port, int limitSeconds)
{
    string? result = null;
    var worker = new Thread(() =>
    {
        using var slow = new System.Net.Sockets.TcpClient();
        slow.Connect("127.0.0.1", port);
        var hello = new byte[] { 0x16, 3, 1, 2, 0, 1, 0, 1, 0xfc, 3, 3 };   // start of a real TLS hello, then zeros
        var watch = System.Diagnostics.Stopwatch.StartNew();
        for (int i = 0; watch.Elapsed.TotalSeconds < limitSeconds + 8; i++)
        {
            try
            {
                slow.GetStream().Write([i < hello.Length ? hello[i] : (byte)0]);
                if (slow.Client.Poll(500_000, System.Net.Sockets.SelectMode.SelectRead) && slow.Available == 0) break;
            }
            catch (IOException) { break; }
        }
        result = $"{watch.Elapsed.TotalSeconds:F0}";
    });
    worker.Start();
    return (() => result, worker);
}
var slowComputer = SlowConnection(15903, 10);

// ===== Central mode: SecureVNC Auth Server decides, the computer only asks =====
var authPaths = new AuthPaths(Path.Combine(temp, "auth"));
const string master = "correct horse master battery";
AuthData.Prepare(authPaths);
var authConfig = AuthConfig.Load(authPaths);
authConfig.Port = 15902;
authConfig.Save(authPaths);
var adminSecret = Totp.NewSecret();
var adminSecret2 = Totp.NewSecret();
// A code works once, so each console login of this test has its own administrator.
var consoleSecrets = Enumerable.Range(0, 3).Select(_ => Totp.NewSecret()).ToArray();
var auth = new CentralAuthService(authPaths);
auth.Start("127.0.0.1", unlockPipe: false);
string? session = null;
AuthPipeResponse Console_(string op, Action<AuthPipeRequest>? fill = null)   // what the Auth Console sends
{
    var request = new AuthPipeRequest { Op = op, Session = session };
    fill?.Invoke(request);
    return auth.HandleConsole(request);
}
Check(auth.State == "not-set-up" && Console_("setup", r => r.Password = master).State == "unlocked", "first start: setting the master password unlocks the auth server");
session = Console_("login").Session;
foreach (var (name, secretBytes) in new[] { ("central", adminSecret), ("central2", adminSecret2) }.Concat(consoleSecrets.Select((x, i) => ($"console{i}", x))))
    Console_("adduser", r => (r.User, r.Password, r.Secret, r.Step) = (name, password, Convert.ToBase64String(secretBytes), 0));
var onDisk = string.Concat(Directory.GetFiles(authPaths.DataDir).Where(f => !f.EndsWith("ca.cer")).Select(File.ReadAllText));
Check(Console_("list").Users!.Count == 5 && !onDisk.Contains("central") && !onDisk.Contains(Convert.ToBase64String(adminSecret))
      && Directory.GetFiles(authPaths.DataDir).Select(Path.GetFileName).Order().SequenceEqual(["auth-config.json", "ca.cer", "vault.json"]),
    "auth server data is one sealed file: no names, hashes, secrets or keys readable on disk");
auth.Stop();
File.Delete(authPaths.CaCertFile);   // only a copy: written again when unlocked
auth = new CentralAuthService(authPaths);
auth.Start("127.0.0.1", unlockPipe: false);
const string authAddress = "127.0.0.1:15902";
err = Try(() => CentralClient.Join(authAddress, new string('A', 64), "x", _ => { }));
Check(auth.State == "locked" && err is not null, $"after a restart the auth server is locked and not on the network ({err?.Message})");
err = Try(() => auth.Unlock("this is not the master password"));
Check(err is not null && auth.State == "locked", $"wrong master password refused ({err?.Message})");
auth.Unlock(master);
Check(auth.State == "unlocked", "master password unlocks the auth server");
string fingerprint = AuthData.CaFingerprint(authPaths);
Check(!Console_("joinkey").Ok && !Console_("list").Ok, "after a restart the console must log in again before it gets or changes anything");
string? ConsoleLogin(int i) => Console_("login", r => (r.User, r.Password, r.Code) = ($"console{i}", password, Totp.Compute(consoleSecrets[i], Totp.CurrentStep(DateTimeOffset.UtcNow)))).Session;
session = ConsoleLogin(0);
string joinKey = Console_("joinkey").JoinKey!;
var slowAuth = SlowConnection(15902, 20);
ComputerRecord Pc(string name) => Console_("list").Computers!.Single(c => c.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

err = Try(() => CentralClient.Join(authAddress, new string('A', 64), joinKey, _ => { }));
Check(err is not null, $"join refuses an auth server with another CA fingerprint ({err?.Message})");
err = Try(() => CentralClient.Join(authAddress, fingerprint, "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF", _ => { }));
Check(err?.Message.Contains("Wrong join key") == true, $"join refused with a wrong join key ({err?.Message})");
err = Try(() => CentralClient.Join(authAddress, fingerprint, joinKey, _ => { }));
Check(err is null && ServerConfig.Load().IsCentral && !File.Exists(ServerPaths.CaKeyFile), $"computer joined the auth server {err?.Message}");
File.Delete(ServerPaths.UsersFile);   // no local emergency users

server = new RfbServer(config);
server.Start();
string CentralCode(int offset) => Totp.Compute(adminSecret, Totp.CurrentStep(DateTimeOffset.UtcNow) + offset);
var centralCode0 = CentralCode(0);
err = Try(() => RfbClient.Connect(new ConnectOptions("127.0.0.1", 15901, "central", password, centralCode0), TrustStore.Load(), Trust).Dispose());
Check(err is null, $"central login with a ticket (password + TOTP go only to the auth server) {err?.Message}");
err = Try(() => RfbClient.Connect(new ConnectOptions("127.0.0.1", 15901, "central", password, centralCode0), TrustStore.Load(), Trust).Dispose());
Check(err is AuthenticationException, $"central: reused code rejected ({err?.Message})");
err = Try(() => RfbClient.Connect(new ConnectOptions("127.0.0.1", 15901, "tester", password, Code(1)), TrustStore.Load(), Trust).Dispose());
Check(err is AuthenticationException, $"central: local-only user rejected ({err?.Message})");
Check(AuthData.RecentAudit(authPaths, 20).Any(l => l.Contains("LOGIN  user 'central'")), "auth server audit log has the login");

using (var issued = CertificateManager.LoadProtected(ServerPaths.ServerCertFile))
    Check(issued.NotAfter <= DateTime.Now.AddDays(7).AddHours(1), $"computer certificate lives 7 days (until {issued.NotAfter:yyyy-MM-dd HH:mm})");

// Someone with the join key enrolls another computer from an address a registered computer uses.
string NewPublicKey() { using var k = System.Security.Cryptography.ECDsa.Create(); return Convert.ToBase64String(k.ExportSubjectPublicKeyInfo()); }
var fake = CentralClient.Request(authAddress, fingerprint, null, new CentralRequest
{
    Op = "enroll", JoinKey = joinKey, MachineName = "FAKE-PC", MachineGuid = Guid.NewGuid().ToString(), PublicKey = NewPublicKey(),
});
using (var fakeCert = new System.Security.Cryptography.X509Certificates.X509Certificate2(Convert.FromBase64String(fake.Certificate ?? "")))
    Check(fake.Ok && CertificateManager.SanAddresses(fakeCert).Count == 0, "address used by another computer is left out of a new certificate");

Console_("approval", r => r.Flag = true);
var waiting = CentralClient.Request(authAddress, fingerprint, null, new CentralRequest
{
    Op = "enroll", JoinKey = joinKey, MachineName = "WAIT-PC", MachineGuid = Guid.NewGuid().ToString(), PublicKey = NewPublicKey(),
});
Check(waiting.Ok && Pc("WAIT-PC").Pending, "with approval required, a new computer waits");
Console_("approval", r => r.Flag = false);

Console_("block", r => r.Computer = Environment.MachineName);
err = Try(() => RfbClient.Connect(new ConnectOptions("127.0.0.1", 15901, "central", password, CentralCode(1)), TrustStore.Load(), Trust).Dispose());
Check(err is AuthenticationException, $"central: blocked computer cannot log anyone in ({err?.Message})");
err = Try(() => CentralClient.Join(authAddress, fingerprint, joinKey, _ => { }));
Check(err?.Message.Contains("blocked") == true, $"blocked computer cannot unblock itself by joining again ({err?.Message})");
Console_("allow", r => r.Computer = Environment.MachineName);

// ----- Third audit: a registered name is not given away for the join key alone -----
CentralResponse Enroll(string name, string guid, System.Security.Cryptography.X509Certificates.X509Certificate2? cert = null) =>
    CentralClient.Request(authAddress, fingerprint, cert, new CentralRequest { Op = "enroll", JoinKey = joinKey, MachineName = name, MachineGuid = guid, PublicKey = NewPublicKey() });
using (var victimKey = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256))
{
    var victim = CentralClient.Request(authAddress, fingerprint, null, new CentralRequest
    {
        Op = "enroll", JoinKey = joinKey, MachineName = "PC-ACCOUNTING", MachineGuid = "image-guid",
        PublicKey = Convert.ToBase64String(victimKey.ExportSubjectPublicKeyInfo()),
    });
    using var plain = CertificateManager.FromUntrusted(Convert.FromBase64String(victim.Certificate!));
    using var withKey = plain.CopyWithPrivateKey(victimKey);
    using var victimCert = new System.Security.Cryptography.X509Certificates.X509Certificate2(withKey.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pkcs12));
    bool VictimWorks() => CentralClient.Request(authAddress, fingerprint, victimCert, new CentralRequest { Op = "ping" }).Ok;

    var thief = Enroll("PC-ACCOUNTING", "image-guid");
    Check(!thief.Ok && VictimWorks() && Pc("PC-ACCOUNTING").RejoinRequestedUtc != default,
        $"join key + same machine GUID (plain clone) cannot take a registered name; the real computer keeps working ({thief.Error?[..60]}...)");
    using (var other = CertificateManager.LoadProtected(ServerPaths.ServerCertFile))
        Check(!Enroll("PC-ACCOUNTING", "image-guid", other).Ok && VictimWorks(), "another joined computer's certificate does not help either");
    Check(Enroll("PC-ACCOUNTING-2", "image-guid", victimCert).Ok && VictimWorks(), "a renamed clone joins as a new computer, the original stays");
    var proven = Enroll("PC-ACCOUNTING", "image-guid", victimCert);
    Check(proven.Ok && !VictimWorks(), "the computer itself (its certificate as proof) may join again; the old certificate is replaced");
    Console_("allowrejoin", r => r.Computer = "PC-ACCOUNTING");
    Check(Enroll("PC-ACCOUNTING", "new-windows").Ok && !Enroll("PC-ACCOUNTING", "new-windows").Ok, "'Allow re-join' lets a reinstalled computer in exactly once");
}

// ----- Tickets: what a computer accepts -----
var orgCa = new System.Security.Cryptography.X509Certificates.X509Certificate2(authPaths.CaCertFile);
string myName;
using (var mine = CertificateManager.LoadProtected(ServerPaths.ServerCertFile))
{
    myName = Tickets.MyRegisteredName(mine);
    Check(!Tickets.IsAuthServer(mine, myName, orgCa), "a computer certificate cannot pose as the auth server");
}
var nonceA = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
var tr = Tickets.RequestTicket(authAddress, orgCa, "central2", password,
    Totp.Compute(adminSecret2, Totp.CurrentStep(DateTimeOffset.UtcNow)), myName, nonceA);
Check(tr.Ok, $"auth server issues a ticket {tr.Error}");
if (tr.Ok)
{
    var tk = Convert.FromBase64String(tr.Ticket!);
    var sg = Convert.FromBase64String(tr.Signature!);
    TicketPayload? payload = null;
    err = Try(() => payload = Tickets.Check(tk, sg, orgCa, myName, nonceA, "127.0.0.1"));
    Check(err is null && payload?.User == "central2", $"valid ticket accepted {err?.Message}");
    Check(Try(() => Tickets.Check(tk, sg, orgCa, myName, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32), "127.0.0.1")) is not null,
        "ticket for another connection (nonce) refused");
    Check(Try(() => Tickets.Check(tk, sg, orgCa, "OTHER-PC", nonceA, "127.0.0.1")) is not null, "ticket for another computer refused");
    Check(Try(() => Tickets.Check(tk, sg, orgCa, myName, nonceA, "192.168.1.99")) is not null, "ticket used from another address refused");
    var forged = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(tk).Replace("central2", "centralX"));
    Check(Try(() => Tickets.Check(forged, sg, orgCa, myName, nonceA, "127.0.0.1")) is AuthenticationException, "changed ticket (forged user) refused");
    var confirm1 = CentralClient.ConfirmTicket(ServerConfig.Load(), payload!.Id, payload.Nonce);
    var confirm2 = CentralClient.ConfirmTicket(ServerConfig.Load(), payload.Id, payload.Nonce);
    Check(confirm1.Ok && confirm1.User == "central2" && !confirm2.Ok, "auth server confirms a ticket to its computer exactly once");
}

// Local emergency account: only with "Emergency login", password checked on the computer itself.
var rescueSecret = Totp.NewSecret();
var rescue = new UserStore();
rescue.Users.Add(UserStore.CreateRecord("rescue", password, rescueSecret, acceptedStep: 0));
rescue.Save();
err = Try(() => RfbClient.Connect(new ConnectOptions("127.0.0.1", 15901, "rescue", password,
    Totp.Compute(rescueSecret, Totp.CurrentStep(DateTimeOffset.UtcNow)), Emergency: true), TrustStore.Load(), Trust).Dispose());
Check(err is null, $"emergency login with a local account {err?.Message}");
File.Delete(ServerPaths.UsersFile);

// Half-open connections are capped per address; the cap frees up again.
var raw = new List<System.Net.Sockets.TcpClient>();
for (int i = 0; i < 4; i++) { var t = new System.Net.Sockets.TcpClient(); t.Connect("127.0.0.1", 15901); raw.Add(t); }
Thread.Sleep(300);
var extra = new System.Net.Sockets.TcpClient();
extra.Connect("127.0.0.1", 15901);
extra.GetStream().ReadTimeout = 3000;
int readResult = -2;
try { readResult = extra.GetStream().Read(new byte[1], 0, 1); } catch (IOException) { readResult = -1; }
Check(readResult <= 0, $"5th half-open connection from one address is closed at once (read={readResult})");
extra.Dispose();
foreach (var t in raw) t.Dispose();
Thread.Sleep(500);

Check(Log.OneLine("bob\r\n2026-01-01 LOGIN  user 'admin'") == "bob  2026-01-01 LOGIN  user 'admin'", "log lines cannot be split by names from the network");

auth.Stop();
Thread.Sleep(300);
err = Try(() => RfbClient.Connect(new ConnectOptions("127.0.0.1", 15901, "central", password, CentralCode(1)), TrustStore.Load(), Trust).Dispose());
Check(err is not null && err.Message.Contains("not reachable"), $"central: auth server down -> nobody logs in ({err?.Message})");

// A clone: the saved identity is another computer's -> joins again with the saved join key.
auth = new CentralAuthService(authPaths);
auth.Start("127.0.0.1", unlockPipe: false);
auth.Unlock(master);
// Off for more than a week: the certificate has expired but still proves who the computer is.
using (var expiredKey = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256))
{
    using var vaultCopy = Vault.Open(authPaths, master);
    using var caKey = AuthData.OpenCa(vaultCopy);
    using var expired = CertificateManager.IssueCertificate(caKey,
        System.Security.Cryptography.X509Certificates.PublicKey.CreateFromSubjectPublicKeyInfo(expiredKey.ExportSubjectPublicKeyInfo(), out _),
        "OLD-PC", ["OLD-PC"], [], clientAuth: true, TimeSpan.FromMinutes(5));
    using var expiredWithKey = expired.CopyWithPrivateKey(expiredKey);
    using var expiredCert = new System.Security.Cryptography.X509Certificates.X509Certificate2(expiredWithKey.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pkcs12));
    auth.Lock("test edits the data");
    vaultCopy.Update(s => s.Computers.Add(new ComputerRecord { Name = "OLD-PC", MachineGuid = "old", Serials = [expired.SerialNumber] }));
    auth.Unlock(master);
    var ping = CentralClient.Request(authAddress, fingerprint, expiredCert, new CentralRequest { Op = "ping" });
    var again = CentralClient.Request(authAddress, fingerprint, expiredCert, new CentralRequest { Op = "enroll", JoinKey = joinKey, MachineName = "OLD-PC", MachineGuid = "old", PublicKey = NewPublicKey() });
    Check(expiredCert.NotAfter < DateTime.Now && !ping.Ok && again.Ok, $"expired certificate: refused for work, accepted as proof when joining again ({again.Error})");
}
File.WriteAllText(ServerPaths.IdentityFile, """{"machineGuid":"00000000-0000-0000-0000-000000000000","machineName":"ORIGINAL-PC"}""");
bool rejoined = false;
err = Try(() => rejoined = MachineIdentity.Guard(_ => { }));
Check(err is null && rejoined && MachineIdentity.Saved is { } id && MachineIdentity.Matches(id, MachineIdentity.Current),
    $"cloned computer joins again by itself {err?.Message}");
err = Try(() => RfbClient.Connect(new ConnectOptions("OTHER-PC", 15901, "central2", password, "000000", Address: "127.0.0.1"), TrustStore.Load(), Trust).Dispose());
Check(err is AuthenticationException && err.Message.Contains("OTHER-PC"), $"computer list: another computer at the saved address is refused before any password is sent ({err?.Message})");
List<ComputerEntry>? listed = null;
string? listedServer = null;
err = Try(() =>
{
    using var c = RfbClient.Connect(new ConnectOptions(myName + ".local", 15901, "central2", password,
        Totp.Compute(adminSecret2, Totp.CurrentStep(DateTimeOffset.UtcNow) + 1), Address: "127.0.0.1"), TrustStore.Load(), Trust);
    (listed, listedServer) = (c.Computers, c.AuthServer);
    ComputerList.Remember(c.AuthServer!, c.OrganizationCa!);
    ComputerList.Save(c.Computers!);
});
Check(err is null, $"central login after re-join; a name that is not found is reached at the saved address {err?.Message}");
Check(listed is not null && listed.Any(c => c.Name == myName) && listed.All(c => c.Name != "WAIT-PC") && listedServer == authAddress
      && ComputerList.Load().AddressOf(myName) == "127.0.0.1" && ComputerList.Organization()?.AuthServer == authAddress,
    $"a login brings the list of allowed computers ({listed?.Count}), without the ones that wait for approval");

// ----- Master password: lock, change -----
auth.Lock("test");
err = Try(() => Tickets.RequestTicket(authAddress, orgCa, "central2", password, "000000", myName, nonceA));
Check(err is not null && auth.State == "locked", $"Lock now: the auth server leaves the network at once ({err?.Message})");
auth.Unlock(master);
session = ConsoleLogin(1);
var stolenDir = new AuthPaths(Path.Combine(temp, "stolen"));
Directory.CreateDirectory(stolenDir.DataDir);
File.Copy(Vault.FilePath(authPaths), Vault.FilePath(stolenDir));   // an old backup
const string master2 = "a completely new master password";
var change = Console_("changemaster", r => (r.Password, r.NewPassword) = (master, master2));
Check(change.Ok && Try(() => Vault.Open(authPaths, master).Dispose()) is not null && Try(() => Vault.Open(authPaths, master2).Dispose()) is null,
    $"master password change: the old one stops working, the new one opens the vault {change.Error}");
var newState = System.Text.Json.JsonDocument.Parse(File.ReadAllText(Vault.FilePath(authPaths))).RootElement;
var mixed = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(Vault.FilePath(stolenDir)))!;
mixed["state"] = newState.GetProperty("state").GetString();
File.WriteAllText(Vault.FilePath(stolenDir), mixed.ToJsonString());
Check(Try(() => Vault.Open(stolenDir, master).Dispose()) is InvalidDataException, "an old key file with the old password does not open data written after the change");

// Windows administrator edits the file while the server is locked.
auth.Lock("test");
var good = File.ReadAllText(Vault.FilePath(authPaths));
var tamperedVault = System.Text.Json.Nodes.JsonNode.Parse(good)!;
var stateBytes = Convert.FromBase64String((string)tamperedVault["state"]!);
stateBytes[^20] ^= 1;
tamperedVault["state"] = Convert.ToBase64String(stateBytes);
File.WriteAllText(Vault.FilePath(authPaths), tamperedVault.ToJsonString());
var planted = new UserStore { Users = { UserStore.CreateRecord("evil", password, Totp.NewSecret(), 0) } };
File.WriteAllText(authPaths.OldUsersFile, System.Text.Json.JsonSerializer.Serialize(planted, ServerConfig.Json));
var tamperedUnlock = Console_("unlock", r => r.Password = master2);
File.WriteAllText(Vault.FilePath(authPaths), good);
var goodUnlock = Console_("unlock", r => r.Password = master2);
session = ConsoleLogin(2);
Check(!tamperedUnlock.Ok && tamperedUnlock.Error!.Contains("changed outside") && goodUnlock.Ok && !File.Exists(authPaths.OldUsersFile)
      && Console_("list").Users!.All(u => u.Name != "evil"),
    $"data changed while locked is detected; an account planted next to it is ignored ({tamperedUnlock.Error})");

// Removing administrators.
foreach (var name in new[] { "central", "central2", "console0", "console1" }) Console_("removeuser", r => r.User = name);
Check(Console_("list").Users!.Count == 1 && !Console_("removeuser", r => r.User = "console2").Ok,
    "an administrator can be removed, the last one cannot");

// The organization CA key is never in a Windows key file.
using (var opened = Vault.Open(authPaths, master2))
using (var caInMemory = AuthData.OpenCa(opened))
using (var caPrivate = caInMemory.GetECDsaPrivateKey())
    Check(caPrivate is System.Security.Cryptography.ECDsaCng { Key.IsEphemeral: true }, "the organization CA key stays in memory (no key file a crash could leave behind)");

// Another program with the name of the service's pipe must not get the master password.
using (var fakePipe = new System.IO.Pipes.NamedPipeServerStream(AuthPipe.Name, System.IO.Pipes.PipeDirection.InOut, 1, System.IO.Pipes.PipeTransmissionMode.Byte, System.IO.Pipes.PipeOptions.Asynchronous))
{
    var received = Task.Run(() => { fakePipe.WaitForConnection(); try { return fakePipe.ReadByte(); } catch (IOException) { return -1; } });
    err = Try(() => AuthPipe.Send(new AuthPipeRequest { Op = "unlock", Password = master2 }));
    Check((err is FakeAuthServiceException && received.Wait(3000) && received.Result == -1) || ServerPaths.IsAdministrator(),
        $"a program posing as the auth service gets nothing ({err?.Message[..70]}...)");
}

// The real pipe: many requests in a row, and a client that says nothing does not block the console for long.
if (!ServerPaths.IsAdministrator())
{
    var pipePaths = new AuthPaths(Path.Combine(temp, "auth-pipe"));
    AuthData.Prepare(pipePaths);
    var pipeConfig = AuthConfig.Load(pipePaths);
    pipeConfig.Port = 15905;
    pipeConfig.Save(pipePaths);
    var pipeService = new CentralAuthService(pipePaths);
    pipeService.Start("127.0.0.1");
    var me = System.Security.Principal.WindowsIdentity.GetCurrent().User!;
    AuthPipeResponse OverPipe(AuthPipeRequest r, int timeout = 5000) => AuthPipe.Send(r, timeout, me);
    var first = OverPipe(new AuthPipeRequest { Op = "status" });
    var setup = OverPipe(new AuthPipeRequest { Op = "setup", Password = master });
    var pipeSession = OverPipe(new AuthPipeRequest { Op = "login" }).Session;
    int served = Enumerable.Range(0, 30).Count(_ => OverPipe(new AuthPipeRequest { Op = "list", Session = pipeSession }).Ok);
    var stranger = OverPipe(new AuthPipeRequest { Op = "joinkey", Session = "guess" });
    using var silent = new System.IO.Pipes.NamedPipeClientStream(".", AuthPipe.Name, System.IO.Pipes.PipeDirection.InOut);
    silent.Connect(3000);
    var silentWatch = System.Diagnostics.Stopwatch.StartNew();
    var afterSilent = OverPipe(new AuthPipeRequest { Op = "status" }, 20_000);
    Check(first.State == "not-set-up" && setup.State == "unlocked" && served == 30 && !stranger.Ok && afterSilent.Ok && silentWatch.Elapsed.TotalSeconds < 14,
        $"Auth Console pipe: setup, login, 30 requests; no session, no answer; a silent client is dropped after {silentWatch.Elapsed.TotalSeconds:F0} s");
    pipeService.Stop();
}

// ----- Installation packages: own auth server, nobody types anything -----
{
    var depPaths = new AuthPaths(Path.Combine(temp, "auth-deploy"));
    AuthData.Prepare(depPaths);
    var depConfig = AuthConfig.Load(depPaths);
    depConfig.Port = 15906;
    depConfig.Save(depPaths);
    var dep = new CentralAuthService(depPaths);
    dep.Start("127.0.0.1", unlockPipe: false);
    dep.HandleConsole(new AuthPipeRequest { Op = "setup", Password = master });
    var depSession = dep.HandleConsole(new AuthPipeRequest { Op = "login" }).Session;
    AuthPipeResponse Dep(string op, Action<AuthPipeRequest>? fill = null)
    {
        var request = new AuthPipeRequest { Op = op, Session = depSession };
        fill?.Invoke(request);
        return dep.HandleConsole(request);
    }
    const string depAddress = "127.0.0.1:15906";
    var depPrint = AuthData.CaFingerprint(depPaths);
    using var depCa = new X509Certificate2(File.ReadAllBytes(depPaths.CaCertFile));
    (CentralResponse Response, X509Certificate2? Cert) DepEnroll(string name, string key, X509Certificate2? proof = null)
    {
        using var k = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var response = CentralClient.Request(depAddress, depPrint, proof, new CentralRequest
        {
            Op = "enroll", JoinKey = key, MachineName = name, MachineGuid = "g-" + name, PublicKey = Convert.ToBase64String(k.ExportSubjectPublicKeyInfo()),
        });
        if (!response.Ok) return (response, null);
        using var plain = CertificateManager.FromUntrusted(Convert.FromBase64String(response.Certificate!));
        using var full = plain.CopyWithPrivateKey(k);
        return (response, new X509Certificate2(full.Export(X509ContentType.Pkcs12)));
    }

    Check(!Dep("deploykey").Ok && !Dep("deploykey", r => r.Days = 9999).Ok && !dep.HandleConsole(new AuthPipeRequest { Op = "deploykey", Days = 7 }).Ok,
        "package key: only for a logged-in administrator, 1 to 90 days");
    var packageKey = Dep("deploykey", r => r.Days = 7).JoinKey!;
    var programs = Path.Combine(temp, "programs");
    Directory.CreateDirectory(programs);
    File.WriteAllText(Path.Combine(programs, DeploymentPackage.SetupFile), "setup");
    File.WriteAllText(Path.Combine(programs, DeploymentPackage.ClientFile), "client");
    var packageDir = Path.Combine(temp, "package");
    var deployFile = new DeployFile(depAddress, depPrint, packageKey, "1.8.0");
    DeploymentPackage.Create(packageDir, programs, deployFile, depCa, "works until tomorrow");
    var computersDir = Path.Combine(packageDir, DeploymentPackage.ComputersFolder);
    var read = DeployFile.Read(Path.Combine(computersDir, DeployFile.FileName));
    var rights = new DirectoryInfo(computersDir).GetAccessControl().GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier))
        .Cast<System.Security.AccessControl.FileSystemAccessRule>().Select(x => ((System.Security.Principal.SecurityIdentifier)x.IdentityReference)).ToList();
    var clientFiles = string.Concat(Directory.GetFiles(Path.Combine(packageDir, DeploymentPackage.ClientFolder), "*", SearchOption.AllDirectories).Select(File.ReadAllText));
    Check(read == deployFile && !clientFiles.Contains(packageKey)
          && !rights.Any(x => x.IsWellKnown(System.Security.Principal.WellKnownSidType.BuiltinUsersSid) || x.IsWellKnown(System.Security.Principal.WellKnownSidType.AuthenticatedUserSid)),
        "package: computers get server, fingerprint and key; the client folder has no key; other users cannot open the computers folder");
    Check(Try(() => DeploymentPackage.Create(packageDir, programs, deployFile, depCa, "")) is IOException, "package: an existing one is not overwritten");
    Check(deployFile.Covers(new Version(1, 8, 0, 0)) && deployFile.Covers(new Version(1, 10, 0, 0)) && !deployFile.Covers(new Version(1, 7, 0, 0)),
        "package: a computer with the same or a newer version is skipped, an older one is updated");

    var names = Enumerable.Range(1, 25).Select(i => $"PC-{i:00}").ToList();
    Dep("approval", r => r.Flag = true);
    var joined = names.AsParallel().WithDegreeOfParallelism(5).Select(n => (Name: n, Result: DepEnroll(n, read.JoinKey))).ToList();
    Dep("approval", r => r.Flag = false);
    var waitingCount = Dep("list").Computers!.Count(c => c.Pending);
    foreach (var n in names.Take(24)) Dep("allow", r => r.Computer = n);
    Check(joined.All(j => j.Result.Response.Ok) && waitingCount == 25 && Dep("list").Computers!.Count(c => !c.Pending) == 24,
        $"25 computers join with one package, wait for approval and are approved ({joined.Count(j => j.Result.Response.Ok)} joined)");

    // The package ends.
    dep.Lock("test edits the data");
    using (var v = Vault.Open(depPaths, master))
        v.Update(s => s.DeployKeys.ForEach(k => k.ExpiresUtc = DateTime.UtcNow.AddMinutes(-1)));
    dep.Unlock(master);
    depSession = dep.HandleConsole(new AuthPipeRequest { Op = "login" }).Session;
    var late = DepEnroll("PC-LATE", packageKey).Response;
    Check(!late.Ok && late.Error!.Contains("expired"), $"after its end the package joins nobody ({late.Error})");
    var pc1 = joined.Single(j => j.Name == "PC-01").Result.Cert!;
    var pc2 = joined.Single(j => j.Name == "PC-02").Result.Cert!;
    Check(!DepEnroll("PC-01", packageKey).Response.Ok && !DepEnroll("PC-01", packageKey, pc2).Response.Ok && !DepEnroll("PC-NEW", packageKey, pc1).Response.Ok
          && DepEnroll("PC-01", packageKey, pc1).Response.Ok,
        "after the package ended a joined computer still renews itself with its own certificate, and only itself");
    Dep("block", r => r.Computer = "PC-02");
    Dep("delete", r => r.Computer = "PC-03");
    Check(!DepEnroll("PC-02", packageKey, pc2).Response.Ok && !DepEnroll("PC-03", packageKey, joined.Single(j => j.Name == "PC-03").Result.Cert).Response.Ok,
        "a blocked or deleted computer does not come back with its certificate alone");
    dep.Stop();   // forgets the refused attempts of 127.0.0.1
    dep = new CentralAuthService(depPaths);
    dep.Start("127.0.0.1", unlockPipe: false);
    dep.Unlock(master);
    depSession = dep.HandleConsole(new AuthPipeRequest { Op = "login" }).Session;
    var leaked = Dep("deploykey", r => r.Days = 7).JoinKey!;
    var before = DepEnroll("PC-A", leaked).Response.Ok;
    Dep("newjoinkey");
    Check(before && !DepEnroll("PC-B", leaked).Response.Ok, "'New join key' cancels the packages that are out there");

    // The viewer: its list of computers, and the ready client folder.
    var listSecret = Totp.NewSecret();
    Dep("adduser", r => (r.User, r.Password, r.Secret, r.Step) = ("lister", password, Convert.ToBase64String(listSecret), 0));
    var listCode = Totp.Compute(listSecret, Totp.CurrentStep(DateTimeOffset.UtcNow));
    var refused = Tickets.RequestComputers(depAddress, depCa, "lister", "wrong password", listCode);
    var allowed = Tickets.RequestComputers(depAddress, depCa, "lister", password, listCode);
    var again = Tickets.RequestComputers(depAddress, depCa, "lister", password, listCode);
    Check(!refused.Ok && refused.Computers is null && allowed.Ok && allowed.Computers!.Count == 23 && allowed.Computers.All(c => c.Name is not ("PC-02" or "PC-25"))
          && !again.Ok, $"list of computers: password and a fresh code needed; no blocked or waiting ones ({allowed.Computers?.Count})");
    var clientDir = Path.Combine(packageDir, DeploymentPackage.ClientFolder, "SecureVNC-data");
    TrustStore.UseDirForTesting(clientDir);
    var profile = ComputerList.UseOrganization();
    using (var single = CertificateManager.CreateCa("SecureVNC CA PC-A"))
    {
        var odd = Path.Combine(temp, "odd.json");
        new OrganizationProfile("evil", Convert.ToBase64String(single.RawData)).Save(odd);
        Check(profile?.AuthServer == depAddress && TrustStore.Load().Imported().Any(c => c.Thumbprint == depCa.Thumbprint)
              && Try(() => ComputerList.Import(odd)) is InvalidDataException,
            "ready client: trusts the organization at first start; a file with another kind of CA is refused");
    }
    TrustStore.UseDirForTesting(Path.Combine(temp, "client"));
    dep.Stop();
}

// Upgrade of 1.4 - 1.6 data (key pair vault, separate sealed files).
{
    var v1 = new AuthPaths(Path.Combine(temp, "auth-v1"));
    Directory.CreateDirectory(v1.DataDir);
    using var pair = System.Security.Cryptography.ECDiffieHellman.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
    byte[] Gcm(byte[] key, byte[] data, string context)
    {
        var o = new byte[28 + data.Length];
        System.Security.Cryptography.RandomNumberGenerator.Fill(o.AsSpan(0, 12));
        using var aes = new System.Security.Cryptography.AesGcm(key, 16);
        aes.Encrypt(o.AsSpan(0, 12), data, o.AsSpan(28), o.AsSpan(12, 16), Encoding.ASCII.GetBytes(context));
        return o;
    }
    byte[] Seal(byte[] data)
    {
        using var e = System.Security.Cryptography.ECDiffieHellman.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var pub = e.ExportSubjectPublicKeyInfo();
        var k = e.DeriveKeyFromHash(pair.PublicKey, System.Security.Cryptography.HashAlgorithmName.SHA256, Encoding.ASCII.GetBytes("SecureVNC-seal-v1"), null);
        return [(byte)(pub.Length >> 8), (byte)pub.Length, .. pub, .. Gcm(k, data, "SecureVNC-seal-v1")];
    }
    var salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
    var kek = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(master), salt, 600_000, System.Security.Cryptography.HashAlgorithmName.SHA256, 32);
    File.WriteAllText(Vault.FilePath(v1), System.Text.Json.JsonSerializer.Serialize(new
    {
        v = 1, kdf = "PBKDF2-SHA256", iterations = 600_000, salt = Convert.ToBase64String(salt),
        publicKey = Convert.ToBase64String(pair.ExportSubjectPublicKeyInfo()),
        wrappedPrivateKey = Convert.ToBase64String(Gcm(kek, pair.ExportPkcs8PrivateKey(), "SecureVNC-vault-v1")),
    }));
    using var v1Ca = CertificateManager.CreateCa("SecureVNC Organization CA (OLD)");
    File.WriteAllBytes(v1.CaCertFile, v1Ca.RawData);
    File.WriteAllBytes(v1.OldSealedCaFile, Seal(v1Ca.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pkcs12)));
    File.WriteAllBytes(v1.OldSealedJoinKeyFile, Seal(Encoding.UTF8.GetBytes("OLD-JOIN-KEY")));
    var v1Secret = Totp.NewSecret();
    var record = UserStore.CreateRecord("veteran", password, v1Secret, 0);
    record.TotpSecret = "sealed:" + Convert.ToBase64String(Seal(v1Secret));
    File.WriteAllText(v1.OldUsersFile, System.Text.Json.JsonSerializer.Serialize(new UserStore { Users = { record } }, ServerConfig.Json));
    File.WriteAllText(v1.OldComputersFile, """{"computers":[{"name":"PC-OLD","machineGuid":"g","serials":["AB"],"revoked":true}]}""");

    var wrong = Try(() => AuthData.Open(v1, "not the right password", _ => { }).Dispose());
    var untouched = File.Exists(v1.OldSealedCaFile);
    var messages = new List<string>();
    using (var upgraded = AuthData.Open(v1, master, messages.Add))
    using (var upgradedCa = AuthData.OpenCa(upgraded))
        Check(wrong is System.Security.Cryptography.CryptographicException && untouched && Vault.Version(v1) == 2
              && upgradedCa.Thumbprint == v1Ca.Thumbprint && upgradedCa.HasPrivateKey
              && upgraded.Read(s => s.JoinKey == "OLD-JOIN-KEY" && s.FindUser("veteran")!.TotpSecret == Convert.ToBase64String(v1Secret) && s.FindComputer("PC-OLD")!.Revoked)
              && !File.Exists(v1.OldSealedCaFile) && !File.Exists(v1.OldUsersFile) && messages.Any(m => m.Contains("veteran")),
            "data of 1.4 - 1.6 is taken over (CA, join key, administrators, computers), old files deleted, administrators named in the audit");
}

// Two programs change users.json at the same time (Manager and the running agent).
{
    var both = Path.Combine(temp, "both");
    Directory.CreateDirectory(both);
    var keep = ServerPaths.DataDir;
    ServerPaths.UseDataDir(both);
    using var child = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Environment.ProcessPath!, ["--child-users", both]) { UseShellExecute = false })!;
    for (int i = 0; i < 60; i++) UserStore.Update(s => s.Users.Add(new UserRecord { Name = $"parent-{i}" }));
    child.WaitForExit(60_000);
    int count = UserStore.Load().Users.Count;
    ServerPaths.UseDataDir(keep);
    Check(count == 120, $"two processes changing the users at once: nothing lost ({count} of 120)");
}

// One machine with many IPv6 addresses leaves room for others.
{
    var limiter = new ConnectionLimiter(32, 4);
    int taken = Enumerable.Range(1, 60).Count(i => limiter.TryEnter(System.Net.IPAddress.Parse($"fe80::{i:x}"), _ => { }));
    Check(taken == 16 && limiter.TryEnter(System.Net.IPAddress.Parse("192.168.1.10"), _ => { }), $"many IPv6 addresses get at most half of the places ({taken} of 32)");
    Check(NetworkInfo.Display(System.Net.IPAddress.Parse("fe80::1%12")) == "fe80::1", "link-local addresses are compared without the interface number");
}

// The CA of one computer counts only for that computer.
using (var caA = CertificateManager.CreateCa("SecureVNC CA PC-A"))
using (var caAPublic = new System.Security.Cryptography.X509Certificates.X509Certificate2(caA.RawData))
using (var leafA = CertificateManager.IssueCertificate(caA, System.Security.Cryptography.X509Certificates.PublicKey.CreateFromSubjectPublicKeyInfo(Convert.FromBase64String(NewPublicKey()), out _),
           "PC-A", ["PC-A"], [System.Net.IPAddress.Parse("192.168.1.50")], false))
using (var forgedB = CertificateManager.IssueCertificate(caA, System.Security.Cryptography.X509Certificates.PublicKey.CreateFromSubjectPublicKeyInfo(Convert.FromBase64String(NewPublicKey()), out _),
           "PC-B", ["PC-B"], [], false))
using (var sneakyB = CertificateManager.IssueCertificate(caA, System.Security.Cryptography.X509Certificates.PublicKey.CreateFromSubjectPublicKeyInfo(Convert.FromBase64String(NewPublicKey()), out _),
           "PC-A", ["PC-A", "PC-B"], [], false))
{
    var caFile = Path.Combine(temp, "pc-a.cer");
    File.WriteAllBytes(caFile, caA.RawData);
    int asked = 0;
    bool Verified(string host, System.Security.Cryptography.X509Certificates.X509Certificate2 leaf)
    {
        asked = 0;
        var trust = new TrustStore();
        trust.Import(caFile);
        return Try(() => RfbClient.VerifyServer(host, leaf, caAPublic, trust, (_, _) => { asked++; return false; })) is null;
    }
    Check(Verified("PC-A", leafA) && asked == 0, "imported CA of PC-A: PC-A itself is trusted without a question");
    Check(!Verified("PC-B", forgedB) && asked == 1 && !Verified("PC-B", sneakyB) && asked == 1 && !Verified("192.168.1.50", leafA) && asked == 1,
        "imported CA of PC-A: for PC-B, or a bare address, the user is asked first");
}

// Picture data that is not the announced JPEG never reaches the Windows decoder.
{
    byte[] Encode(System.Drawing.Imaging.ImageFormat format)
    {
        using var picture = new System.Drawing.Bitmap(40, 30);
        using var stream = new MemoryStream();
        picture.Save(stream, format);
        return stream.ToArray();
    }
    var jpeg = Encode(System.Drawing.Imaging.ImageFormat.Jpeg);
    Check(JpegCheck.IsJpegOfSize(jpeg, 40, 30) && !JpegCheck.IsJpegOfSize(jpeg, 41, 30) && !JpegCheck.IsJpegOfSize(jpeg.AsSpan(0, 20), 40, 30)
          && new[] { System.Drawing.Imaging.ImageFormat.Png, System.Drawing.Imaging.ImageFormat.Gif, System.Drawing.Imaging.ImageFormat.Tiff, System.Drawing.Imaging.ImageFormat.Bmp }
              .All(f => !JpegCheck.IsJpegOfSize(Encode(f), 40, 30)),
        "picture data: only a JPEG of the announced size is decoded (PNG, GIF, TIFF, BMP, wrong size refused)");
}

// ----- Second audit -----
// A: only Administrators / SYSTEM (or a member of Administrators) may own SecureVNC data.
Check(LocalAdmins.IsTrustedOwner(new System.Security.Principal.SecurityIdentifier("S-1-5-32-544"))
      && LocalAdmins.IsTrustedOwner(new System.Security.Principal.SecurityIdentifier("S-1-5-18"))
      && !LocalAdmins.IsTrustedOwner(new System.Security.Principal.SecurityIdentifier("S-1-5-32-545"))
      && !LocalAdmins.IsTrustedOwner(new System.Security.Principal.SecurityIdentifier("S-1-1-0")),
    "data folder owner check: Administrators/SYSTEM yes, Users/Everyone no");

// C: with the organization CA imported, a computer with another CA is refused (no password goes to it).
using (var foreignCa = CertificateManager.CreateCa("Impostor CA"))
using (var foreignLeaf = CertificateManager.IssueServerCertificate(foreignCa, ["fake-host"], [System.Net.IPAddress.Loopback]))
using (var foreignCaPublic = new System.Security.Cryptography.X509Certificates.X509Certificate2(foreignCa.RawData))
{
    var orgCaFile = Path.Combine(temp, "org-ca.cer");
    File.Copy(authPaths.CaCertFile, orgCaFile, overwrite: true);
    var orgTrust = TrustStore.Load();
    orgTrust.Import(orgCaFile);
    int asked = 0;
    err = Try(() => RfbClient.VerifyServer("fake-host", foreignLeaf, foreignCaPublic, orgTrust, (_, _) => { asked++; return true; }));
    Check(err is AuthenticationException && asked == 0, $"organization CA imported: impostor with its own CA refused without asking ({err?.Message})");
    err = Try(() => RfbClient.VerifyServer("fake-host", foreignLeaf, foreignCaPublic, orgTrust, (_, _) => { asked++; return true; }, emergency: true));
    Check(err is null && asked == 1, "with Emergency login the user may still decide (asked once)");
}

// D: millions of made-up user names cannot fill memory.
var bounded = new AuthThrottle(5, TimeSpan.FromMinutes(5));
for (int i = 0; i < 25_000; i++) bounded.Fail($"user:made-up-{i}");
Check(bounded.TrackedCount <= 10_000, $"lockout memory stays bounded ({bounded.TrackedCount} entries after 25000 names)");

// E: writing a log never creates the data folder (setup creates it locked).
var realDataDir = ServerPaths.DataDir;
var missing = Path.Combine(temp, "not-created");
ServerPaths.UseDataDir(missing);
Log.Info("test");
bool created = Directory.Exists(missing);
ServerPaths.UseDataDir(realDataDir);
Check(!created, "a log line does not create a missing data folder");

// ----- "Request help" (signed UDP broadcast) -----
using (var mine = CertificateManager.LoadProtected(ServerPaths.ServerCertFile))
using (var impostorCa = CertificateManager.CreateCa("Impostor CA"))
using (var impostorLeaf = CertificateManager.IssueServerCertificate(impostorCa, [Environment.MachineName], [System.Net.IPAddress.Loopback]))
{
    var trusted = new List<SecureVNC.Shared.Help.TrustedCa> { new(orgCa, []) };
    var loopback = System.Net.IPAddress.Loopback;
    var packet = SecureVNC.Shared.Help.HelpRequests.Create(mine, "ivan", "printer does not print\r\nFAKE LINE");
    SecureVNC.Shared.Help.VerifiedHelpRequest? help = null;
    err = Try(() => help = SecureVNC.Shared.Help.HelpRequests.Verify(packet, loopback, trusted));
    Check(err is null && help!.Request.User == "ivan" && help.Request.Computer == myName && !help.Request.Text.Contains('\n'),
        $"help request: signed by the computer, accepted, text kept on one line {err?.Message}");
    Check(help is not null && (help.ConnectTo == "127.0.0.1" || help.ConnectTo == myName), $"help request: Connect goes to the certificate's address or name ({help?.ConnectTo})");

    var tampered = (byte[])packet.Clone();
    int textAt = System.Text.Encoding.ASCII.GetString(tampered).IndexOf("printer", StringComparison.Ordinal);
    tampered[textAt] = (byte)'P';
    Check(Try(() => SecureVNC.Shared.Help.HelpRequests.Verify(tampered, loopback, trusted)) is not null, "help request: changed text refused (signature)");
    Check(Try(() => SecureVNC.Shared.Help.HelpRequests.Verify(SecureVNC.Shared.Help.HelpRequests.Create(impostorLeaf, "eve", "click me"), loopback, trusted)) is not null,
        "help request: computer with an untrusted certificate refused");
    Check(Try(() => SecureVNC.Shared.Help.HelpRequests.Verify(SecureVNC.Shared.Help.HelpRequests.Create(mine, "ivan", "x", DateTimeOffset.UtcNow.AddMinutes(-10)), loopback, trusted)) is not null,
        "help request: old (replayed) request refused");
    Check(Try(() => SecureVNC.Shared.Help.HelpRequests.Verify(SecureVNC.Shared.Help.HelpRequests.Create(mine, "ivan", "x", computer: "OTHER-PC"), loopback, trusted)) is not null,
        "help request: request naming another computer refused");

    // Third audit: the CA of one computer cannot speak for another; other file types are refused before they cost time.
    using (var caOfA = CertificateManager.CreateCa("SecureVNC CA PC-A"))
    using (var boss = CertificateManager.IssueServerCertificate(caOfA, ["PC-ACCOUNTING"], [loopback]))   // certificate name: this machine, not PC-A
    using (var caOfMe = CertificateManager.CreateCa($"SecureVNC CA {Environment.MachineName}"))
    using (var me = CertificateManager.IssueServerCertificate(caOfMe, [Environment.MachineName], [loopback]))
    {
        SecureVNC.Shared.Help.VerifiedHelpRequest? local = null;
        Check(Try(() => SecureVNC.Shared.Help.HelpRequests.Verify(SecureVNC.Shared.Help.HelpRequests.Create(boss, "boss", "urgent"), loopback, [new(caOfA, ["PC-A"])])) is not null
              && Try(() => local = SecureVNC.Shared.Help.HelpRequests.Verify(SecureVNC.Shared.Help.HelpRequests.Create(me, "ivan", "x"), loopback, [new(caOfMe, [])])) is null
              && local!.ConnectTo == Environment.MachineName,
            "help request: a computer's own CA counts only for that computer, and Connect uses its name");
        var pfx = me.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pkcs12);
        byte[] pfxPacket = [.. "SVNCHELP1"u8, 0, 1, 1, (byte)(pfx.Length >> 8), (byte)pfx.Length, .. pfx, 0, 1, 1];
        var pfxWatch = System.Diagnostics.Stopwatch.StartNew();
        err = Try(() => SecureVNC.Shared.Help.HelpRequests.Verify(pfxPacket, loopback, trusted));
        Check(err?.Message == "Not a certificate.", $"help request: a PKCS#12 file instead of a certificate is refused unopened ({pfxWatch.ElapsedMilliseconds} ms)");
    }

    // Over the network: sent 3 times, shown once.
    int shown = 0;
    using var gotOne = new ManualResetEventSlim();
    using (var listener = new SecureVNC.Shared.Help.HelpListener(() => trusted, port: 15904, bind: loopback))
    {
        listener.Received += _ => { Interlocked.Increment(ref shown); gotOne.Set(); };
        SecureVNC.Shared.Help.HelpRequests.Broadcast(SecureVNC.Shared.Help.HelpRequests.Create(mine, "ivan", "help"), [new System.Net.IPEndPoint(loopback, 15904)]);
        gotOne.Wait(3000);
        Thread.Sleep(500);
    }
    Check(shown == 1, $"help request over UDP: received and shown once (shown {shown}x)");
}

slowComputer.Worker.Join();
slowAuth.Worker.Join();
Check(int.Parse(slowComputer.Result()!) <= 12 && int.Parse(slowAuth.Result()!) <= 22,
    $"one byte now and then does not keep a place: closed after {slowComputer.Result()} s (computer, limit 10) and {slowAuth.Result()} s (auth server, limit 20)");
fuzzServer.Stop();

server.Stop();
auth.Stop();
Thread.Sleep(300);
var casAfter = StoredCas(store =>
{
    foreach (var c in store.Certificates.Where(c => c.Subject.StartsWith("CN=SecureVNC ") && !casBefore.Contains(c.Thumbprint))) store.Remove(c);
});
Check(casAfter.SetEquals(casBefore), "the self-test leaves no certificates behind in Windows");
if (failures == 0)
{
    try { Directory.Delete(temp, recursive: true); } catch { /* key files may still be open */ }
}
else
{
    foreach (var f in Directory.GetFiles(ServerPaths.LogDir)) Console.WriteLine(File.ReadAllText(f));
}
Console.WriteLine(failures == 0 ? "\nALL PASSED" : $"\n{failures} FAILED");
return failures == 0 ? 0 : 1;
