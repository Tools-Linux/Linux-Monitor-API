using System.Net.NetworkInformation;
using System.Net.Sockets;
using Linux_Monitor_API.Models.Network;

namespace Linux_Monitor_API.Services.Network;

public class NetworkServices
{
    private readonly object _lock = new();
    private readonly Dictionary<string, (ulong Rx, ulong Tx, DateTimeOffset Time)> _previous = new();

    public List<NetworkInterfaceInfo> GetSnapshot()
    {
        var interfaces = new List<NetworkInterfaceInfo>();
        var now = DateTimeOffset.UtcNow;

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            try
            {
                var name = nic.Name;
                var rxPath = $"/sys/class/net/{name}/statistics/rx_bytes";
                var txPath = $"/sys/class/net/{name}/statistics/tx_bytes";

                if (!File.Exists(rxPath) || !File.Exists(txPath))
                    continue;

                ulong rxBytes = ulong.Parse(File.ReadAllText(rxPath).Trim());
                ulong txBytes = ulong.Parse(File.ReadAllText(txPath).Trim());

                double rxMbps = 0;
                double txMbps = 0;

                lock (_lock)
                {
                    if (_previous.TryGetValue(name, out var old))
                    {
                        var elapsed = (now - old.Time).TotalSeconds;
                        if (elapsed > 0.05)
                        {
                            var dRx = rxBytes >= old.Rx ? rxBytes - old.Rx : 0;
                            var dTx = txBytes >= old.Tx ? txBytes - old.Tx : 0;
                            rxMbps = (dRx * 8.0) / 1_000_000.0 / elapsed;
                            txMbps = (dTx * 8.0) / 1_000_000.0 / elapsed;
                        }
                    }

                    _previous[name] = (rxBytes, txBytes, now);
                }

                var ip = nic.GetIPProperties()
                    .UnicastAddresses
                    .FirstOrDefault(x => x.Address.AddressFamily == AddressFamily.InterNetwork)
                    ?.Address
                    .ToString() ?? "—";

                var macBytes = nic.GetPhysicalAddress().GetAddressBytes();
                var mac = macBytes.Length > 0
                    ? string.Join(":", macBytes.Select(x => x.ToString("X2")))
                    : "00:00:00:00:00:00";

                long speedMbps = ReadSpeedMbps(name, nic.Speed);
                var status = IsInterfaceUp(name, nic.OperationalStatus) ? "up" : "down";

                interfaces.Add(new NetworkInterfaceInfo
                {
                    Name = name,
                    Ip = ip,
                    Mac = mac,
                    Status = status,
                    SpeedMbps = speedMbps,
                    RxMbps = Math.Round(rxMbps, 2),
                    TxMbps = Math.Round(txMbps, 2),
                    RxBytes = rxBytes,
                    TxBytes = txBytes,
                    RxTotalGB = Math.Round(rxBytes / 1024.0 / 1024.0 / 1024.0, 2),
                    TxTotalGB = Math.Round(txBytes / 1024.0 / 1024.0 / 1024.0, 2)
                });
            }
            catch { }
        }

        // Put non-loopback UP interfaces first so primary NIC is index 0
        return interfaces
            .OrderByDescending(i => i.Name != "lo")
            .ThenByDescending(i => i.Status == "up")
            .ThenBy(i => i.Name, StringComparer.Ordinal)
            .ToList();
    }

    private static bool IsInterfaceUp(string name, OperationalStatus fallback)
    {
        try
        {
            var operPath = $"/sys/class/net/{name}/operstate";
            if (File.Exists(operPath))
            {
                var state = File.ReadAllText(operPath).Trim();
                if (state.Equals("up", StringComparison.OrdinalIgnoreCase)) return true;
                if (state.Equals("down", StringComparison.OrdinalIgnoreCase)) return false;
            }
        }
        catch { }

        return fallback == OperationalStatus.Up;
    }

    private static long ReadSpeedMbps(string name, long nicSpeed)
    {
        try
        {
            var speedPath = $"/sys/class/net/{name}/speed";
            if (File.Exists(speedPath))
            {
                var raw = File.ReadAllText(speedPath).Trim();
                if (long.TryParse(raw, out var mbps) && mbps > 0 && mbps < 1_000_000)
                    return mbps;
            }
        }
        catch { }

        return nicSpeed > 0 ? nicSpeed / 1_000_000 : (name == "lo" ? 10000 : 1000);
    }

    public Task<List<NetworkInterfaceInfo>> GetNetworkAsync() => Task.FromResult(GetSnapshot());
}
