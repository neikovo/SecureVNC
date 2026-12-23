using System.Drawing;
using System.Drawing.Imaging;
using System.IO.Compression;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SecureVNC.Shared.Central;
using SecureVNC.Shared.Hosting;
using SecureVNC.Shared.Protocol;

namespace SecureVNC.Client;

/// <param name="Emergency">Send the password to the computer itself (local emergency account), even if it belongs to an auth server.</param>
/// <param name="Address">Where to connect when the name Host is not found. The certificate must still be for Host.</param>
public sealed record ConnectOptions(string Host, int Port, string User, string Password, string Code, bool Emergency = false, string? Address = null);

/// <summary>How the user answered a certificate question.</summary>
public delegate bool TrustPrompt(X509Certificate2 ca, bool caChanged);

/// <summary>SecureVNC viewer side of the protocol. The frame buffer is a Bitmap guarded by FrameLock.</summary>
public sealed class RfbClient : IDisposable
{
    private readonly object _writeLock = new();
    private readonly RfbWriter _w = new();
    private TcpClient? _tcp;
    private SslStream? _ssl;
    private RfbReader? _r;
    private volatile bool _closing;
    private byte[] _pixels = [];
    private byte[] _compressed = [];

    public object FrameLock { get; } = new();
    public Bitmap? Frame { get; private set; }
    public int Width { get; private set; }
    public int Height { get; private set; }
    public string DesktopName { get; private set; } = "";
    public string TlsInfo { get; private set; } = "";

    public event Action<Rectangle>? RegionUpdated;
    public event Action? Resized;
    /// <summary>The remote computer's monitors changed (or the server confirmed a choice).</summary>
    public event Action? MonitorsChanged;

    public VideoPreferences Video { get; private set; } = new();
    /// <summary>Picture data received (encoded bytes), for diagnostics and tests.</summary>
    public long BytesReceived { get; private set; }
    public IReadOnlyList<MonitorInfo> Monitors { get; private set; } = [];
    public int SelectedMonitor { get; private set; }

    /// <summary>Picture quality, frame rate and monitor; takes effect with the next frame.</summary>
    public void SetVideo(VideoPreferences video)
    {
        Video = video;
        SendPreferences();
    }

    private void SendPreferences()
    {
        var encodings = Video.ToEncodings();
        Send(w =>
        {
            w.U8(Rfb.ClientSetEncodings).U8(0).U16((ushort)encodings.Length);
            foreach (var e in encodings) w.S32(e);
        });
    }
    public event Action<Exception?>? Disconnected;

    public static RfbClient Connect(ConnectOptions o, TrustStore trust, TrustPrompt prompt)
    {
        var c = new RfbClient();
        try
        {
            c.DoConnect(o, trust, prompt);
            return c;
        }
        catch
        {
            c.Dispose();
            throw;
        }
    }

    private void DoConnect(ConnectOptions o, TrustStore trust, TrustPrompt prompt)
    {
        try
        {
            _tcp = NetworkInfo.Connect(o.Host, o.Port, TimeSpan.FromSeconds(8));
        }
        catch (Exception ex) when (o.Address is not null && ex is SocketException or TimeoutException)
        {
            _tcp = NetworkInfo.Connect(o.Address!, o.Port, TimeSpan.FromSeconds(8));
        }
        _tcp.NoDelay = true;
        var ns = _tcp.GetStream();
        ns.ReadTimeout = 30_000;

        // The certificate is checked after the handshake (below), before any secret is sent.
        X509Certificate2? leaf = null;
        _ssl = new SslStream(ns, false, (_, cert, _, _) =>
        {
            if (cert is not null) leaf = new X509Certificate2(cert);
            return cert is not null;
        });
        _ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
        {
            TargetHost = o.Host,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        });
        TlsInfo = $"{_ssl.SslProtocol}, {_ssl.NegotiatedCipherSuite}";
        _r = new RfbReader(_ssl);

        var version = Encoding.ASCII.GetString(_r.ReadBytes(12));
        if (!version.StartsWith("RFB ")) throw new ProtocolException("Not a SecureVNC server.");
        Send(w => w.Bytes(Encoding.ASCII.GetBytes(Rfb.ProtocolVersion)));

        int count = _r.U8();
        if (count == 0) throw new AuthenticationException(_r.LengthPrefixedString(4096));
        var types = _r.ReadBytes(count);
        bool useTicket = types.Contains(Rfb.SecurityTypeTicket) && !o.Emergency;
        if (!useTicket && !types.Contains(Rfb.SecurityTypeSecureVnc))
            throw new ProtocolException(o.Emergency
                ? "This computer has no local emergency accounts: use a normal login."
                : "The server does not offer SecureVNC authentication.");
        Send(w => w.U8(useTicket ? Rfb.SecurityTypeTicket : Rfb.SecurityTypeSecureVnc));

        uint caLen = _r.U32();
        if (caLen is 0 or > 65536) throw new ProtocolException("Bad CA certificate from server.");
        using var presentedCa = CertificateManager.FromUntrusted(_r.ReadBytes((int)caLen));
        string computerName = "", authServer = "";
        byte[] nonce = [];
        if (useTicket)
        {
            computerName = _r.LengthPrefixedString(255);
            authServer = _r.LengthPrefixedString(255);
            nonce = _r.ReadBytes(Rfb.TicketNonceBytes);
        }
        // The CA this user trusts for the host - never the one the computer merely sent along.
        var trustedCa = VerifyServer(o.Host, leaf ?? throw new AuthenticationException("No server certificate."), presentedCa, trust, prompt, o.Emergency);
        if (useTicket && !string.Equals(computerName, Tickets.MyRegisteredName(leaf), StringComparison.OrdinalIgnoreCase))
            throw new AuthenticationException($"The computer calls itself '{computerName}', but its certificate is for '{Tickets.MyRegisteredName(leaf)}'. Not connecting.");

        var user = Encoding.UTF8.GetBytes(o.User);
        var pass = Encoding.UTF8.GetBytes(o.Password);
        if (user.Length is 0 or > Rfb.MaxUserNameBytes) throw new ArgumentException("User name is empty or too long.");
        if (pass.Length > Rfb.MaxPasswordBytes) throw new ArgumentException("Password is too long.");
        if (o.Code.Length != Rfb.TotpCodeLength || !o.Code.All(char.IsAsciiDigit))
            throw new ArgumentException("The authenticator code must be 6 digits.");

        if (useTicket)
        {
            // The password goes only to the auth server; the computer gets a ticket bound to it and to this connection.
            var response = Tickets.RequestTicket(authServer, trustedCa, o.User, o.Password, o.Code, computerName, nonce);
            if (!response.Ok) throw new AuthenticationException(response.Error ?? "The auth server refused the login.");
            var ticket = Convert.FromBase64String(response.Ticket!);
            var signature = Convert.FromBase64String(response.Signature!);
            Send(w => w.U16((ushort)ticket.Length).Bytes(ticket).U16((ushort)signature.Length).Bytes(signature));
            LoginMethod = $"ticket from {authServer}";
            AuthServer = authServer;
            OrganizationCa = new X509Certificate2(trustedCa.RawData);   // the original is disposed with this method
            Computers = response.Computers;
        }
        else
        {
            if (IsOrganizationCa(trustedCa) && !o.Emergency)
                throw new AuthenticationException(
                    "This computer belongs to a SecureVNC auth server but asked for the password directly. It was NOT sent: " +
                    "the computer may be an impostor. (Tick \"Emergency login\" only for a local emergency account on it.)");
            Send(w => w.U8((byte)user.Length).Bytes(user).U8((byte)pass.Length).Bytes(pass).Bytes(Encoding.ASCII.GetBytes(o.Code)));
            LoginMethod = o.Emergency ? "local emergency account" : "password checked by the computer";
        }

        if (_r.U32() != Rfb.SecurityResultOk) throw new AuthenticationException(_r.LengthPrefixedString(4096));

        Send(w => w.U8(1));   // ClientInit: shared
        Width = _r.U16();
        Height = _r.U16();
        CheckScreenSize(Width, Height);
        var pf = _r.ReadBytes(16);
        if (pf[0] != 32) throw new ProtocolException("Unsupported pixel format.");
        DesktopName = _r.LengthPrefixedString(1024);
        Frame = new Bitmap(Math.Max(1, Width), Math.Max(1, Height), PixelFormat.Format32bppRgb);
        ns.ReadTimeout = Timeout.Infinite;

        SendPreferences();
    }

    /// <summary>
    /// Accepts the server only if its certificate is valid for the typed host name and chains to a CA
    /// this user trusts. A new CA needs the user's OK (fingerprint shown); a changed CA gets a warning.
    /// </summary>
    internal static X509Certificate2 VerifyServer(string host, X509Certificate2 leaf, X509Certificate2 presentedCa, TrustStore trust,
        TrustPrompt prompt, bool emergency = false)
    {
        if (!leaf.MatchesHostname(host, allowWildcards: false, allowCommonName: false))
            throw new AuthenticationException($"The server certificate is not valid for '{host}'. Use the computer name or its current IP address.");

        var known = trust.CaForHost(host);
        if (known is not null && TrustStore.ChainsTo(leaf, [known])) return known;
        var imported = known is null ? trust.Imported().FirstOrDefault(ca => TrustStore.ChainsTo(leaf, [ca])) : null;
        if (imported is not null)
        {
            // An imported CA of a single computer is enough only for that computer, by its name. For an address, or any
            // other name, the user decides: that computer could have issued a certificate for anything.
            var name = Tickets.MyRegisteredName(leaf);
            bool asked = !CertificateManager.IsOrganizationCa(imported);
            if (asked && CertificateManager.MayVouchFor(imported, name)
                      && (host.Equals(name, StringComparison.OrdinalIgnoreCase) || host.StartsWith(name + ".", StringComparison.OrdinalIgnoreCase))) asked = false;
            if (asked && !prompt(imported, caChanged: false))
                throw new OperationCanceledException("Connection cancelled: the server certificate was not trusted.");
            trust.TrustHost(host, imported);
            return imported;
        }

        if (!TrustStore.IsCa(presentedCa) || !TrustStore.ChainsTo(leaf, [presentedCa]))
            throw new AuthenticationException("The server's certificate chain is invalid.");
        // With your organization's CA imported, a computer with some other CA is not one of yours - unless you say so.
        if (!emergency && trust.Imported().Any(IsOrganizationCa) && !IsOrganizationCa(presentedCa))
            throw new AuthenticationException(
                $"{host} does not have a certificate from your organization's auth server. It may be an impostor: not connecting. " +
                "(For a computer that really uses local accounts, tick \"Emergency login\".)");
        if (!prompt(presentedCa, caChanged: known is not null))
            throw new OperationCanceledException("Connection cancelled: the server certificate was not trusted.");
        trust.TrustHost(host, presentedCa);
        return presentedCa;
    }

    /// <summary>"ticket from srv01", "local emergency account", ... (shown in the viewer).</summary>
    public string LoginMethod { get; private set; } = "";
    /// <summary>After a ticket login: the auth server, its CA and the computers it lets this user connect to.</summary>
    public string? AuthServer { get; private set; }
    public X509Certificate2? OrganizationCa { get; private set; }
    public List<ComputerEntry>? Computers { get; private set; }

    /// <summary>The organization CA of an auth server, as opposed to one computer's own CA.</summary>
    private static bool IsOrganizationCa(X509Certificate2 ca) => CertificateManager.IsOrganizationCa(ca);

    public void Start()
    {
        new Thread(ReadLoop) { IsBackground = true, Name = "rfb reader" }.Start();
        RequestUpdate(incremental: false);
    }

    public void RequestUpdate(bool incremental) =>
        Send(w => w.U8(Rfb.ClientFramebufferUpdateRequest).U8((byte)(incremental ? 1 : 0))
            .U16(0).U16(0).U16((ushort)Width).U16((ushort)Height));

    public void SendPointer(byte mask, int x, int y) =>
        Send(w => w.U8(Rfb.ClientPointerEvent).U8(mask).U16((ushort)Math.Max(0, x)).U16((ushort)Math.Max(0, y)));

    public void SendKey(bool down, ushort vk, ushort scan, bool extended) =>
        Send(w => w.U8(Rfb.ClientWinKeyEvent).U8((byte)(down ? 1 : 0)).U16(vk).U16(scan).U16((ushort)(extended ? 1 : 0)));

    /// <summary>Works when the server runs as a service (login, lock screen, task manager menu).</summary>
    public void SendCtrlAltDel() => Send(w => w.U8(Rfb.ClientCtrlAltDel));

    private void Send(Action<RfbWriter> build)
    {
        lock (_writeLock)
        {
            if (_ssl is null) return;
            build(_w.Reset());
            try { _w.WriteTo(_ssl); }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                // A broken connection is reported once, by the reader thread.
            }
        }
    }

    private void ReadLoop()
    {
        Exception? error = null;
        try
        {
            while (true)
            {
                byte type = _r!.U8();
                switch (type)
                {
                    case Rfb.ServerFramebufferUpdate:
                        ReadUpdate();
                        RequestUpdate(incremental: true);
                        break;
                    case Rfb.ServerBell:
                        break;
                    case Rfb.ServerCutText:
                        _r.Skip(3);
                        uint len = _r.U32();
                        if (len > 8_000_000) throw new ProtocolException("Clipboard text too large.");
                        _r.Skip(len);
                        break;
                    default:
                        throw new ProtocolException($"Unknown server message {type}.");
                }
            }
        }
        catch (Exception ex)
        {
            if (!_closing) error = ex;
        }
        Disconnected?.Invoke(error);
    }

    private void ReadUpdate()
    {
        var r = _r!;
        r.Skip(1);
        int count = r.U16();
        Rectangle dirty = Rectangle.Empty;
        for (int i = 0; i < count; i++)
        {
            int x = r.U16(), y = r.U16(), w = r.U16(), h = r.U16();
            int encoding = r.S32();
            if (encoding is not (Rfb.PseudoEncodingDesktopSize or Rfb.PseudoMonitorList) && (x + w > Width || y + h > Height))
                throw new ProtocolException("Rectangle outside the screen.");
            switch (encoding)
            {
                case Rfb.PseudoEncodingDesktopSize:
                    CheckScreenSize(w, h);
                    lock (FrameLock)
                    {
                        Frame?.Dispose();
                        Frame = new Bitmap(Math.Max(1, w), Math.Max(1, h), PixelFormat.Format32bppRgb);
                        Width = w;
                        Height = h;
                    }
                    Resized?.Invoke();
                    continue;
                case Rfb.PseudoMonitorList:
                {
                    int selected = r.U8(), n = r.U8();
                    if (n > Rfb.MaxMonitors) throw new ProtocolException("Too many monitors.");
                    var list = new List<MonitorInfo>(n);
                    for (int m = 0; m < n; m++)
                        list.Add(new MonitorInfo(r.S32(), r.S32(), r.U16(), r.U16(), r.U8() != 0));
                    Monitors = list;
                    SelectedMonitor = selected <= n ? selected : 0;
                    MonitorsChanged?.Invoke();
                    continue;
                }
                case Rfb.EncodingJpegRect:
                {
                    int jlen = (int)r.U32();
                    if (jlen <= 0 || jlen > 64 * 1024 * 1024) throw new ProtocolException("Bad JPEG rectangle.");
                    EnsureCapacity(ref _compressed, jlen);
                    r.ReadExactly(_compressed.AsSpan(0, jlen));
                    BytesReceived += jlen;
                    DecodeJpeg(jlen, w, h);
                    break;
                }
                case Rfb.EncodingZlib16Rect:
                {
                    int clen16 = (int)r.U32();
                    if (clen16 <= 0 || clen16 > 64 * 1024 * 1024) throw new ProtocolException("Rectangle too large.");
                    EnsureCapacity(ref _compressed, clen16);
                    r.ReadExactly(_compressed.AsSpan(0, clen16));
                    BytesReceived += clen16;
                    int pixels = w * h;
                    EnsureCapacity(ref _rgb565, pixels * 2);
                    using (var z = new ZLibStream(new MemoryStream(_compressed, 0, clen16), CompressionMode.Decompress))
                        z.ReadExactly(_rgb565, 0, pixels * 2);
                    EnsureCapacity(ref _pixels, pixels * 4);
                    for (int p = 0; p < pixels; p++)
                    {
                        int v = _rgb565[p * 2] | (_rgb565[p * 2 + 1] << 8);
                        int red = (v >> 11) & 31, green = (v >> 5) & 63, blue = v & 31;
                        _pixels[p * 4] = (byte)((blue << 3) | (blue >> 2));
                        _pixels[p * 4 + 1] = (byte)((green << 2) | (green >> 4));
                        _pixels[p * 4 + 2] = (byte)((red << 3) | (red >> 2));
                        _pixels[p * 4 + 3] = 255;
                    }
                    break;
                }
                case Rfb.EncodingRaw:
                {
                    int len = w * h * 4;
                    EnsureCapacity(ref _pixels, len);
                    r.ReadExactly(_pixels.AsSpan(0, len));
                    BytesReceived += len;
                    break;
                }
                case Rfb.EncodingZlibRect:
                {
                    int clen = (int)r.U32();
                    if (clen > 64 * 1024 * 1024) throw new ProtocolException("Rectangle too large.");
                    EnsureCapacity(ref _compressed, clen);
                    r.ReadExactly(_compressed.AsSpan(0, clen));
                    BytesReceived += clen;
                    int len = w * h * 4;
                    EnsureCapacity(ref _pixels, len);
                    using var z = new ZLibStream(new MemoryStream(_compressed, 0, clen), CompressionMode.Decompress);
                    z.ReadExactly(_pixels, 0, len);
                    break;
                }
                default:
                    throw new ProtocolException($"Unsupported encoding {encoding}.");
            }
            Blit(x, y, w, h);
            var rect = new Rectangle(x, y, w, h);
            dirty = dirty.IsEmpty ? rect : Rectangle.Union(dirty, rect);
        }
        if (!dirty.IsEmpty) RegionUpdated?.Invoke(dirty);
    }

    private unsafe void Blit(int x, int y, int w, int h)
    {
        if (w == 0 || h == 0) return;
        lock (FrameLock)
        {
            if (Frame is null || x + w > Frame.Width || y + h > Frame.Height || (long)w * h * 4 > _pixels.Length)
                throw new ProtocolException("Rectangle outside the screen.");
            var data = Frame.LockBits(new Rectangle(x, y, w, h), ImageLockMode.WriteOnly, PixelFormat.Format32bppRgb);
            try
            {
                int rowBytes = w * 4;
                fixed (byte* src = _pixels)
                {
                    for (int row = 0; row < h; row++)
                        Buffer.MemoryCopy(src + row * rowBytes, (byte*)data.Scan0 + row * data.Stride, rowBytes, rowBytes);
                }
            }
            finally
            {
                Frame.UnlockBits(data);
            }
        }
    }

    /// <summary>A malicious server must not make the client allocate gigabytes or overflow size calculations.</summary>
    private static void CheckScreenSize(int width, int height)
    {
        if (width > MaxScreenSide || height > MaxScreenSide)
            throw new ProtocolException($"Screen size {width}x{height} is not supported.");
    }

    private const int MaxScreenSide = 16384;   // 16384 x 16384 x 4 bytes = 1 GiB at most; real screens are far smaller

    private byte[] _rgb565 = [];

    /// <summary>JPEG rectangle -> 32bpp pixels in <c>_pixels</c> (size must match the rectangle).</summary>
    private void DecodeJpeg(int length, int w, int h)
    {
        if (!JpegCheck.IsJpegOfSize(_compressed.AsSpan(0, length), w, h)) throw new ProtocolException("Picture data is not a JPEG of the announced size.");
        using var ms = new MemoryStream(_compressed, 0, length);
        using var img = new Bitmap(ms);
        if (img.Width != w || img.Height != h) throw new ProtocolException("JPEG size does not match the rectangle.");
        EnsureCapacity(ref _pixels, w * h * 4);
        var data = img.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.ReadOnly, PixelFormat.Format32bppRgb);
        try
        {
            for (int row = 0; row < h; row++)
                System.Runtime.InteropServices.Marshal.Copy(data.Scan0 + row * data.Stride, _pixels, row * w * 4, w * 4);
        }
        finally
        {
            img.UnlockBits(data);
        }
    }

    private static void EnsureCapacity(ref byte[] buffer, int size)
    {
        if (buffer.Length < size) buffer = new byte[size];
    }

    public void Dispose()
    {
        _closing = true;
        try { _ssl?.Dispose(); } catch { /* ignore */ }
        _tcp?.Dispose();
    }
}
