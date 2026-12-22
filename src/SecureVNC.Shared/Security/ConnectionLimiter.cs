using System.Net;
using System.Net.Sockets;

namespace SecureVNC.Shared.Security;

/// <summary>
/// Caps connections that have not logged in yet, in total and per address, so that a flood of half-open
/// connections from the network cannot use up threads and memory. Connections over the cap are closed at once.
/// One machine can use any number of IPv6 addresses, so all IPv6 connections together get at most half of the places:
/// the rest stays free for IPv4.
/// </summary>
public sealed class ConnectionLimiter(int maxTotal, int maxPerAddress)
{
    private readonly Dictionary<IPAddress, int> _perAddress = [];
    private int _total, _ipv6;
    private DateTime _lastWarningUtc;

    public bool TryEnter(IPAddress address, Action<string> log)
    {
        lock (_perAddress)
        {
            _perAddress.TryGetValue(address, out int count);
            bool ipv6 = IsIPv6(address);
            if (_total >= maxTotal || count >= maxPerAddress || (ipv6 && _ipv6 >= maxTotal / 2))
            {
                if (DateTime.UtcNow - _lastWarningUtc > TimeSpan.FromMinutes(1))
                {
                    _lastWarningUtc = DateTime.UtcNow;
                    log($"{address}: too many connections that have not logged in (total {_total}, from this address {count}); refusing new ones");
                }
                return false;
            }
            _perAddress[address] = count + 1;
            _total++;
            if (ipv6) _ipv6++;
            return true;
        }
    }

    public void Leave(IPAddress address)
    {
        lock (_perAddress)
        {
            if (!_perAddress.TryGetValue(address, out int count)) return;
            if (count <= 1) _perAddress.Remove(address); else _perAddress[address] = count - 1;
            _total--;
            if (IsIPv6(address)) _ipv6--;
        }
    }

    private static bool IsIPv6(IPAddress address) => address.AddressFamily == AddressFamily.InterNetworkV6 && !address.IsIPv4MappedToIPv6;
}

/// <summary>
/// Closes a connection that has not finished logging in by a fixed time. Read timeouts alone are not enough: sending one
/// byte now and then keeps such a connection alive forever.
/// </summary>
public sealed class LoginDeadline : IDisposable
{
    private readonly TcpClient _tcp;
    private readonly Timer _timer;
    private int _over;

    public LoginDeadline(TcpClient tcp, TimeSpan time)
    {
        _tcp = tcp;
        _timer = new Timer(_ => { if (Interlocked.Exchange(ref _over, 1) == 0) _tcp.Dispose(); }, null, time, Timeout.InfiniteTimeSpan);
    }

    public void Extend(TimeSpan time) => _timer.Change(time, Timeout.InfiniteTimeSpan);

    /// <summary>Logged in: from now on the connection may stay open. False when the time was already up.</summary>
    public bool Finish()
    {
        _timer.Dispose();
        return Interlocked.Exchange(ref _over, 1) == 0;
    }

    public void Dispose() => _timer.Dispose();
}
