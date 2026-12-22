using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace SecureVNC.Shared.Hosting;

public static class NetworkInfo
{
    /// <summary>
    /// IPv4 addresses clients can use: interfaces that are up and have a default gateway (the real LAN),
    /// or every up interface when none has a gateway. Virtual switches (WSL, Hyper-V) usually have no gateway.
    /// </summary>
    public static IReadOnlyList<string> LanAddresses()
    {
        var up = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up
                        && n.NetworkInterfaceType is not (NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel))
            .Select(n => n.GetIPProperties())
            .ToList();
        var withGateway = up.Where(p => p.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork
                                                                    && !g.Address.Equals(IPAddress.Any))).ToList();
        return (withGateway.Count > 0 ? withGateway : up)
            .SelectMany(p => p.UnicastAddresses)
            .Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a.Address))
            .Select(a => a.Address.ToString())
            .Distinct()
            .ToList();
    }

    /// <summary>
    /// Shows ::ffff:192.168.1.5 (dual-mode socket) as 192.168.1.5, and fe80::1%12 without the interface number, which
    /// means something else on every computer.
    /// </summary>
    public static string Display(IPAddress address) =>
        (address.IsIPv4MappedToIPv6 ? address.MapToIPv4()
            : address.AddressFamily == AddressFamily.InterNetworkV6 ? new IPAddress(address.GetAddressBytes()) : address).ToString();

    /// <summary>
    /// Connects by name or address, IPv4 first. A ticket names the viewer's address, so the computer and the auth server
    /// should see the same one; a name often has both an IPv4 and an IPv6 address.
    /// </summary>
    public static TcpClient Connect(string host, int port, TimeSpan timeout)
    {
        var until = DateTime.UtcNow + timeout;
        IPAddress[] addresses;
        if (IPAddress.TryParse(host, out var literal)) addresses = [literal];
        else
        {
            var lookup = Dns.GetHostAddressesAsync(host);
            if (!Wait(lookup, until)) throw new TimeoutException($"The name {host} was not found in time.");
            addresses = lookup.Result.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).ToArray();
        }

        Exception? last = null;
        foreach (var address in addresses)
        {
            var tcp = new TcpClient(address.AddressFamily);
            try
            {
                if (Wait(tcp.ConnectAsync(address, port), until)) return tcp;
                last = new TimeoutException($"No answer from {host}:{port}.");
            }
            catch (SocketException ex)
            {
                last = ex;
            }
            tcp.Dispose();
        }
        throw last ?? new SocketException((int)SocketError.HostNotFound);
    }

    private static bool Wait(Task task, DateTime until)
    {
        var left = until - DateTime.UtcNow;
        if (left < TimeSpan.FromMilliseconds(250)) left = TimeSpan.FromMilliseconds(250);
        if (Task.WhenAny(task, Task.Delay(left)).GetAwaiter().GetResult() != task)
        {
            _ = task.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);   // abandoned
            return false;
        }
        task.GetAwaiter().GetResult();
        return true;
    }
}
