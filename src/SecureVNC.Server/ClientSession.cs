using System.Diagnostics;
using System.Drawing;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using SecureVNC.Shared.Central;
using SecureVNC.Shared.Hosting;
using SecureVNC.Shared.Protocol;
using SecureVNC.Shared.Security;

namespace SecureVNC.Server;

/// <summary>
/// One connected viewer: TLS handshake, RFB handshake with password + TOTP,
/// then a reader thread (input) and an update thread (screen).
/// </summary>
internal sealed class ClientSession(
    TcpClient tcp, IPAddress remote, ServerConfig config, ServerCredentials creds, AuthThrottle throttle)
{
    private readonly object _writeLock = new();
    private readonly object _requestLock = new();
    private readonly InputInjector _input = new();
    private volatile bool _closed;
    private bool _requestPending, _requestFull;
    private SslStream? _ssl;
    private volatile VideoChoice _video = VideoChoice.Default;
    private volatile int _pointerOffsetX, _pointerOffsetY;   // shown monitor's position inside the whole desktop

    public IPAddress Remote => remote;
    public string? UserName { get; private set; }
    public DateTime StartedAt { get; } = DateTime.Now;

    public event Action<ClientSession>? Authenticated;

    public void Run()
    {
        // Overall limits, however slowly the other side sends: TLS in 10 s, the login (with a certificate question and the
        // way to the auth server) in 60 s.
        using var deadline = new LoginDeadline(tcp, TimeSpan.FromSeconds(10));
        try
        {
            DesktopSwitcher.SyncThreadToInputDesktop();
            tcp.NoDelay = true;
            var ns = tcp.GetStream();
            ns.ReadTimeout = 30_000;
            ns.WriteTimeout = 30_000;
            _ssl = new SslStream(ns, leaveInnerStreamOpen: false);
            _ssl.AuthenticateAsServer(new SslServerAuthenticationOptions
            {
                ServerCertificateContext = creds.Context,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                ClientCertificateRequired = false,
                CertificateRevocationCheckMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck,
            });
            deadline.Extend(TimeSpan.FromSeconds(60));
            var r = new RfbReader(_ssl);
            if (!Handshake(r) || !deadline.Finish()) return;

            ns.ReadTimeout = Timeout.Infinite;
            Authenticated?.Invoke(this);
            Log.Info($"{remote}: user '{UserName}' connected ({_ssl.SslProtocol}, {_ssl.NegotiatedCipherSuite})");

            var updater = new Thread(UpdateLoop) { IsBackground = true, Name = $"updates {remote}" };
            updater.Start();
            ReadLoop(r);
        }
        catch (Exception ex) when (ex is IOException or AuthenticationException or ProtocolException or ObjectDisposedException or SocketException)
        {
            if (!_closed) Log.Info($"{remote}: {(UserName is null ? "handshake" : "session")} ended: {ex.Message}");
        }
        catch (Exception ex)
        {
            Log.Info($"{remote}: error: {ex}");
        }
        finally
        {
            if (UserName is not null) Log.Info($"{remote}: user '{UserName}' disconnected");
            Close();
            try { if (!config.ViewOnly) _input.ReleaseAll(); } catch { /* ignore */ }
        }
    }

    public void Close()
    {
        _closed = true;
        lock (_requestLock) Monitor.PulseAll(_requestLock);
        try { _ssl?.Dispose(); } catch { /* ignore */ }
        tcp.Dispose();
    }

    private bool Handshake(RfbReader r)
    {
        var w = new RfbWriter();
        Send(w.Reset().Bytes(Encoding.ASCII.GetBytes(Rfb.ProtocolVersion)));
        var version = Encoding.ASCII.GetString(r.ReadBytes(12));
        if (version != Rfb.ProtocolVersion) throw new ProtocolException($"Unsupported client version '{version.Trim()}'");

        string ipKey = $"ip:{remote}";
        if (throttle.IsLocked(ipKey))
        {
            Send(w.Reset().U8(0).LengthPrefixedString("Too many failed attempts. Try again later."));
            Log.Info($"{remote}: rejected, address is locked out");
            return false;
        }

        // Central mode: ticket login (the password goes only to the auth server). Password login is offered there
        // only for local emergency users, and never relayed to the auth server.
        var config = ServerConfig.Load();
        var offered = new List<byte>();
        if (config.IsCentral) offered.Add(Rfb.SecurityTypeTicket);
        if (!config.IsCentral || UserStore.Load().Users.Count > 0) offered.Add(Rfb.SecurityTypeSecureVnc);
        Send(w.Reset().U8((byte)offered.Count).Bytes(offered.ToArray()));
        byte chosen = r.U8();
        if (!offered.Contains(chosen)) throw new ProtocolException("Client chose an unsupported security type");

        // Send our CA so a new client can show its fingerprint for first-time trust.
        var ca = creds.CaCertificate.RawData;
        string user;
        bool ok;
        string message = "Authentication failed.";
        if (chosen == Rfb.SecurityTypeTicket)
        {
            var nonce = System.Security.Cryptography.RandomNumberGenerator.GetBytes(Rfb.TicketNonceBytes);
            var myName = Tickets.MyRegisteredName(creds.ServerCertificate);
            Send(w.Reset().U32((uint)ca.Length).Bytes(ca)
                .LengthPrefixedString(myName).LengthPrefixedString(config.AuthServer!).Bytes(nonce));

            int ticketLen = r.U16();
            if (ticketLen is 0 or > Rfb.MaxTicketBytes) throw new ProtocolException("Bad ticket length");
            var ticket = r.ReadBytes(ticketLen);
            int signatureLen = r.U16();
            if (signatureLen is 0 or > 256) throw new ProtocolException("Bad signature length");
            var signature = r.ReadBytes(signatureLen);
            (ok, user, message) = CheckTicket(config, ticket, signature, myName, nonce);
        }
        else
        {
            Send(w.Reset().U32((uint)ca.Length).Bytes(ca));
            int userLen = r.U8();
            if (userLen is 0 or > Rfb.MaxUserNameBytes) throw new ProtocolException("Bad user name length");
            user = Encoding.UTF8.GetString(r.ReadBytes(userLen));
            int passLen = r.U8();
            if (passLen > Rfb.MaxPasswordBytes) throw new ProtocolException("Bad password length");
            var password = Encoding.UTF8.GetString(r.ReadBytes(passLen));
            var code = Encoding.ASCII.GetString(r.ReadBytes(Rfb.TotpCodeLength));
            ok = !throttle.IsLocked($"user:{user.ToLowerInvariant()}") && UserStore.Authenticate(user, password, code);
            if (ok && config.IsCentral) Log.Info($"{remote}: '{user}' logged in with a LOCAL EMERGENCY account");
        }

        string userKey = $"user:{user.ToLowerInvariant()}";
        if (!ok)
        {
            throttle.Fail(ipKey);
            throttle.Fail(userKey);
            Log.Info($"{remote}: failed login for '{user}': {message}");
            Thread.Sleep(1000);
            Send(w.Reset().U32(Rfb.SecurityResultFailed).LengthPrefixedString(message));
            return false;
        }
        throttle.Success(ipKey);
        throttle.Success(userKey);
        UserName = user;
        Send(w.Reset().U32(Rfb.SecurityResultOk));

        r.U8(); // ClientInit shared flag: sessions are always shared

        using var probe = new ScreenCapturer();
        probe.Capture();
        w.Reset().U16((ushort)probe.Width).U16((ushort)probe.Height);
        Rfb.WritePixelFormat(w);
        w.LengthPrefixedString(Environment.MachineName);
        Send(w);
        return true;
    }

    /// <summary>
    /// Ticket login: signature by the organization CA, for this computer, this connection and this viewer's address,
    /// then the auth server itself confirms that it issued exactly this ticket for this computer (once).
    /// </summary>
    private (bool Ok, string User, string Message) CheckTicket(ServerConfig config, byte[] ticket, byte[] signature, string myName, byte[] nonce)
    {
        TicketPayload payload;
        try
        {
            payload = Tickets.Check(ticket, signature, creds.CaCertificate, myName, nonce, NetworkInfo.Display(remote));
        }
        catch (Exception ex) when (ex is AuthenticationException or System.Text.Json.JsonException or FormatException)
        {
            return (false, "?", ex.Message);
        }
        if (throttle.IsLocked($"user:{payload.User.ToLowerInvariant()}")) return (false, payload.User, "Too many failed attempts.");

        try
        {
            var confirm = CentralClient.ConfirmTicket(config, payload.Id, payload.Nonce);
            return confirm.Ok && string.Equals(confirm.User, payload.User, StringComparison.Ordinal)
                ? (true, payload.User, "")
                : (false, payload.User, confirm.Error ?? "The auth server did not confirm the ticket.");
        }
        catch (Exception ex)
        {
            Log.Info($"{remote}: cannot confirm the ticket with the auth server: {ex.Message}");
            return (false, payload.User, "The SecureVNC authentication server is not reachable. Try again later.");
        }
    }

    private void ReadLoop(RfbReader r)
    {
        while (!_closed)
        {
            byte type = r.U8();
            switch (type)
            {
                case Rfb.ClientSetPixelFormat:
                    r.Skip(3 + 16);   // always 32bpp BGRX
                    break;
                case Rfb.ClientSetEncodings:
                {
                    r.Skip(1);
                    int count = r.U16();
                    if (count > 64) throw new ProtocolException("Too many encodings");
                    var encodings = new int[count];
                    for (int i = 0; i < count; i++) encodings[i] = r.S32();
                    var before = _video;
                    _video = VideoChoice.Parse(encodings);
                    if (before.Monitor != _video.Monitor || before.Mode != _video.Mode || before.JpegQuality != _video.JpegQuality)
                    {
                        lock (_requestLock)
                        {
                            _requestPending = _requestFull = true;   // new picture settings: send the whole picture again
                            Monitor.Pulse(_requestLock);
                        }
                    }
                    break;
                }
                case Rfb.ClientFramebufferUpdateRequest:
                    bool incremental = r.U8() != 0;
                    r.Skip(8);   // region: we always consider the whole screen
                    lock (_requestLock)
                    {
                        _requestPending = true;
                        if (!incremental) _requestFull = true;
                        Monitor.Pulse(_requestLock);
                    }
                    break;
                case Rfb.ClientKeyEvent:
                    r.Skip(7);   // X11 keysyms are not supported; our client sends WinKeyEvent
                    break;
                case Rfb.ClientPointerEvent:
                {
                    byte mask = r.U8();
                    int x = r.U16(), y = r.U16();
                    if (!config.ViewOnly)
                    {
                        DesktopSwitcher.SyncThreadToInputDesktop();   // input must go to the visible desktop
                        _input.Pointer(mask, x + _pointerOffsetX, y + _pointerOffsetY);
                    }
                    break;
                }
                case Rfb.ClientCutText:
                {
                    r.Skip(3);
                    uint len = r.U32();
                    if (len > 1_000_000) throw new ProtocolException("Clipboard text too large");
                    r.Skip(len);
                    break;
                }
                case Rfb.ClientWinKeyEvent:
                {
                    bool down = r.U8() != 0;
                    ushort vk = r.U16(), scan = r.U16(), flags = r.U16();
                    if (!config.ViewOnly)
                    {
                        DesktopSwitcher.SyncThreadToInputDesktop();
                        _input.Key(down, vk, scan, (flags & 1) != 0);
                    }
                    break;
                }
                case Rfb.ClientCtrlAltDel:
                    if (!config.ViewOnly)
                    {
                        bool sent = ServiceLink.RequestCtrlAltDel();
                        Log.Info($"{remote}: '{UserName}' sent Ctrl+Alt+Del{(sent ? "" : " (failed)")}");
                    }
                    break;
                default:
                    throw new ProtocolException($"Unknown client message {type}");
            }
        }
    }

    private void UpdateLoop()
    {
        var clock = Stopwatch.StartNew();
        var lastFrame = TimeSpan.Zero;
        List<Rectangle> monitors = [];
        var monitorsCheckedAt = TimeSpan.FromSeconds(-10);
        string sentMonitorKey = "";
        var encoder = new FrameEncoder();
        var w = new RfbWriter();
        int sentW = 0, sentH = 0;
        bool captureBlocked = false;
        using var capturer = new ScreenCapturer();
        try
        {
            while (!_closed)
            {
                bool full;
                lock (_requestLock)
                {
                    while (!_requestPending && !_closed) Monitor.Wait(_requestLock, 500);
                    if (_closed) break;
                    full = _requestFull;
                }

                var video = _video;
                var frameInterval = TimeSpan.FromMilliseconds(1000.0 / Math.Clamp(Math.Min(config.MaxFramesPerSecond, video.MaxFps), 1, 60));
                var wait = lastFrame + frameInterval - clock.Elapsed;
                if (wait > TimeSpan.Zero) Thread.Sleep(wait);
                lastFrame = clock.Elapsed;

                if (DesktopSwitcher.SyncThreadToInputDesktop())
                {
                    capturer.ResetDesktop();
                    Log.Info($"{remote}: now showing desktop '{DesktopSwitcher.CurrentName}'");
                }
                if (clock.Elapsed - monitorsCheckedAt > TimeSpan.FromSeconds(2))
                {
                    monitors = Monitors.Bounds();
                    monitorsCheckedAt = clock.Elapsed;
                }
                int selected = video.Monitor >= 1 && video.Monitor <= monitors.Count ? video.Monitor : 0;
                capturer.Region = selected == 0 ? null : monitors[selected - 1];
                if (!capturer.Capture())
                {
                    // Lock screen / UAC secure desktop cannot be read from the user session.
                    if (!captureBlocked) Log.Info($"{remote}: screen not readable (locked or secure desktop), waiting");
                    captureBlocked = true;
                    Thread.Sleep(200);
                    continue;
                }
                if (captureBlocked) Log.Info($"{remote}: screen readable again");
                captureBlocked = false;
                _pointerOffsetX = capturer.Left - capturer.VirtualLeft;
                _pointerOffsetY = capturer.Top - capturer.VirtualTop;
                int cw = capturer.Width, ch = capturer.Height;
                bool resized = sentW != 0 && (cw != sentW || ch != sentH);
                var pixels = capturer.Pixels;
                List<Rectangle> rects = encoder.Diff(pixels, cw, ch, full || resized);

                // Monitor list for the viewer's menu: sent first time and whenever monitors or the choice change.
                List<MonitorInfo>? monitorList = null;
                if (video.WantsMonitorList)
                {
                    var described = Monitors.Describe(monitors, capturer.VirtualLeft, capturer.VirtualTop);
                    var key = selected + "|" + string.Join(";", described);
                    if (key != sentMonitorKey)
                    {
                        monitorList = described;
                        sentMonitorKey = key;
                    }
                }
                if (rects.Count == 0 && monitorList is null) continue;   // nothing changed; the request stays pending

                lock (_requestLock)
                {
                    _requestPending = false;
                    if (full) _requestFull = false;
                }

                w.Reset().U8(Rfb.ServerFramebufferUpdate).U8(0).U16((ushort)(rects.Count + (resized ? 1 : 0) + (monitorList is null ? 0 : 1)));
                if (resized)
                    w.U16(0).U16(0).U16((ushort)cw).U16((ushort)ch).S32(Rfb.PseudoEncodingDesktopSize);
                if (monitorList is not null)
                {
                    w.U16(0).U16(0).U16(0).U16(0).S32(Rfb.PseudoMonitorList).U8((byte)selected).U8((byte)monitorList.Count);
                    foreach (var m in monitorList)
                        w.S32(m.X).S32(m.Y).U16((ushort)m.Width).U16((ushort)m.Height).U8((byte)(m.Primary ? 1 : 0));
                }
                foreach (var rect in rects) encoder.EncodeRect(w, pixels, cw, rect, video);
                Send(w);
                sentW = cw;
                sentH = ch;
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
        {
            if (!_closed) Log.Info($"{remote}: update stream ended: {ex.Message}");
        }
        catch (Exception ex)
        {
            Log.Info($"{remote}: update error: {ex}");
        }
        finally
        {
            Close();
        }
    }

    private void Send(RfbWriter w)
    {
        lock (_writeLock) w.WriteTo(_ssl!);
    }
}
