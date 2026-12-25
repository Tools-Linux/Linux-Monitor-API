using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Models.Network;

namespace Linux_Monitor_API.Services.Network;

public class NetworkServices
{
    private static readonly Regex SafeTargetRegex = new(@"^[a-zA-Z0-9][a-zA-Z0-9.:-]{0,126}$", RegexOptions.Compiled);
    private static readonly Regex SsProcessRegex = new(@"\(\(""([^""]+)"",pid=(\d+)", RegexOptions.Compiled);
    private static readonly Regex PingTimeRegex = new(@"time[=<]\s*(\d+(?:\.\d+)?)\s*ms", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private readonly object _lock = new();
    private readonly Dictionary<string, (ulong Rx, ulong Tx, DateTimeOffset Time)> _previous = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _pingRateLimit = new();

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

        return interfaces
            .OrderByDescending(i => i.Name != "lo")
            .ThenByDescending(i => i.Status == "up")
            .ThenBy(i => i.Name, StringComparer.Ordinal)
            .ToList();
    }

    public Task<List<NetworkInterfaceInfo>> GetNetworkAsync() => Task.FromResult(GetSnapshot());

    public DdosStatus GetDdosStatus(double rxThresholdMbps = 1000, int synThreshold = 100)
    {
        rxThresholdMbps = Math.Clamp(rxThresholdMbps, 10, 100000);
        synThreshold = Math.Clamp(synThreshold, 10, 100000);

        var interfaces = GetSnapshot();
        var rxMbps = interfaces
            .Where(i => i.Name != "lo" && i.Status == "up")
            .Sum(i => i.RxMbps);
        var txMbps = interfaces
            .Where(i => i.Name != "lo" && i.Status == "up")
            .Sum(i => i.TxMbps);

        var synRecv = CountTcpState("06");
        var trafficSuspected = rxMbps >= rxThresholdMbps;
        var synSuspected = synRecv >= synThreshold;
        var detected = trafficSuspected && synSuspected
            || synRecv >= synThreshold * 3
            || rxMbps >= rxThresholdMbps * 3;
        var level = detected ? "critical" : trafficSuspected || synSuspected ? "warning" : "normal";

        var summary = detected
            ? "Activité réseau anormale potentiellement distribuée détectée."
            : trafficSuspected || synSuspected
                ? "Anomalie réseau détectée, surveillance renforcée."
                : "Aucune anomalie réseau significative détectée.";

        return new DdosStatus
        {
            Detected = detected,
            Level = level,
            RxMbps = Math.Round(rxMbps, 2),
            TxMbps = Math.Round(txMbps, 2),
            SynRecvConnections = synRecv,
            RxThresholdMbps = rxThresholdMbps,
            SynThreshold = synThreshold,
            Summary = summary
        };
    }

    private static int CountTcpState(string stateHex)
    {
        var count = 0;
        foreach (var path in new[] { "/proc/net/tcp", "/proc/net/tcp6" })
        {
            if (!File.Exists(path)) continue;
            try
            {
                foreach (var line in File.ReadLines(path).Skip(1))
                {
                    var columns = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                    if (columns.Length >= 4 &&
                        columns[3].Equals(stateHex, StringComparison.OrdinalIgnoreCase))
                        count++;
                }
            }
            catch { }
        }
        return count;
    }

    // --------------------------------------------------------------------------
    // Ports ouverts en écoute (ss -tulpn avec repli natif /proc/net + /proc/pid)
    // --------------------------------------------------------------------------
    public async Task<(string Source, List<ListeningPortInfo> Ports)> GetListeningPortsAsync()
    {
        var ssPath = FindExecutable("ss");
        if (ssPath != null)
        {
            var viaSs = await ReadListeningPortsViaSsAsync(ssPath);
            if (viaSs.Count > 0)
                return ("ss", SortAndDeduplicatePorts(viaSs));
        }

        var viaProc = ReadListeningPortsViaProc();
        return ("proc", SortAndDeduplicatePorts(viaProc));
    }

    private static async Task<List<ListeningPortInfo>> ReadListeningPortsViaSsAsync(string ssPath)
    {
        var result = new List<ListeningPortInfo>();
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = ssPath,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            psi.ArgumentList.Add("-tulpnH");

            using var proc = Process.Start(psi);
            if (proc == null) return result;

            var stdout = await proc.StandardOutput.ReadToEndAsync();
            await proc.WaitForExitAsync();
            if (proc.ExitCode != 0 || string.IsNullOrWhiteSpace(stdout)) return result;

            foreach (var raw in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = raw.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 5) continue;

                var proto = parts[0].ToLowerInvariant();
                var state = parts[1].ToUpperInvariant();
                var local = parts[4];
                if (!SplitHostPort(local, out var addr, out var port)) continue;

                string processName = "-";
                int? pid = null;
                if (parts.Length >= 7)
                {
                    var usersCol = string.Join(' ', parts.Skip(6));
                    var m = SsProcessRegex.Match(usersCol);
                    if (m.Success)
                    {
                        processName = m.Groups[1].Value;
                        if (int.TryParse(m.Groups[2].Value, out var parsedPid))
                            pid = parsedPid;
                    }
                }

                result.Add(new ListeningPortInfo
                {
                    Protocol = proto,
                    LocalAddress = addr,
                    Port = port,
                    State = state,
                    Process = processName,
                    Pid = pid
                });
            }
        }
        catch { }

        return result;
    }

    private static List<ListeningPortInfo> ReadListeningPortsViaProc()
    {
        var inodeMap = BuildSocketInodeProcessMap();
        var list = new List<ListeningPortInfo>();

        ParseProcNetFile("/proc/net/tcp", "tcp", isIpv6: false, isTcp: true, inodeMap, list);
        ParseProcNetFile("/proc/net/tcp6", "tcp6", isIpv6: true, isTcp: true, inodeMap, list);
        ParseProcNetFile("/proc/net/udp", "udp", isIpv6: false, isTcp: false, inodeMap, list);
        ParseProcNetFile("/proc/net/udp6", "udp6", isIpv6: true, isTcp: false, inodeMap, list);

        return list;
    }

    private static void ParseProcNetFile(
        string path,
        string proto,
        bool isIpv6,
        bool isTcp,
        Dictionary<string, (string Name, int Pid)> inodeMap,
        List<ListeningPortInfo> output)
    {
        if (!File.Exists(path)) return;
        try
        {
            foreach (var line in File.ReadLines(path).Skip(1))
            {
                var cols = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length < 10) continue;

                var stateHex = cols[3];
                // TCP: 0A = LISTEN ; UDP: 07 = UNCONN (en écoute)
                if (isTcp && !stateHex.Equals("0A", StringComparison.OrdinalIgnoreCase)) continue;
                if (!isTcp && !stateHex.Equals("07", StringComparison.OrdinalIgnoreCase)) continue;

                var localParts = cols[1].Split(':');
                if (localParts.Length != 2) continue;
                if (!int.TryParse(localParts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var port))
                    continue;
                if (port <= 0) continue;

                var addr = isIpv6 ? DecodeProcIpv6(localParts[0]) : DecodeProcIpv4(localParts[0]);
                var inode = cols[9];
                var hasProc = inodeMap.TryGetValue(inode, out var procInfo);

                output.Add(new ListeningPortInfo
                {
                    Protocol = proto,
                    LocalAddress = addr,
                    Port = port,
                    State = isTcp ? "LISTEN" : "UNCONN",
                    Process = hasProc ? procInfo.Name : "-",
                    Pid = hasProc ? procInfo.Pid : null
                });
            }
        }
        catch { }
    }

    private static Dictionary<string, (string Name, int Pid)> BuildSocketInodeProcessMap()
    {
        var map = new Dictionary<string, (string Name, int Pid)>(StringComparer.Ordinal);
        try
        {
            foreach (var dir in Directory.EnumerateDirectories("/proc"))
            {
                var name = Path.GetFileName(dir);
                if (!int.TryParse(name, out var pid)) continue;

                var fdDir = Path.Combine(dir, "fd");
                if (!Directory.Exists(fdDir)) continue;

                string? comm = null;
                try
                {
                    foreach (var fd in Directory.EnumerateFileSystemEntries(fdDir))
                    {
                        try
                        {
                            var target = new FileInfo(fd).LinkTarget;
                            if (target == null || !target.StartsWith("socket:[", StringComparison.Ordinal) || !target.EndsWith(']'))
                                continue;

                            var inode = target[8..^1];
                            if (map.ContainsKey(inode)) continue;

                            comm ??= File.Exists(Path.Combine(dir, "comm"))
                                ? File.ReadAllText(Path.Combine(dir, "comm")).Trim()
                                : $"pid-{pid}";

                            map[inode] = (comm, pid);
                        }
                        catch { }
                    }
                }
                catch { }
            }
        }
        catch { }

        return map;
    }

    private static string DecodeProcIpv4(string hex)
    {
        if (hex.Length != 8 || !uint.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var val))
            return "0.0.0.0";
        return $"{val & 0xFF}.{(val >> 8) & 0xFF}.{(val >> 16) & 0xFF}.{(val >> 24) & 0xFF}";
    }

    private static string DecodeProcIpv6(string hex)
    {
        if (hex.Length != 32) return "::";
        if (hex == "00000000000000000000000000000000") return "::";
        if (hex == "00000000000000000000000001000000") return "::1";
        try
        {
            var bytes = new byte[16];
            for (var word = 0; word < 4; word++)
            {
                var slice = hex.Substring(word * 8, 8);
                if (!uint.TryParse(slice, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var w))
                    return "::";
                bytes[word * 4 + 0] = (byte)(w & 0xFF);
                bytes[word * 4 + 1] = (byte)((w >> 8) & 0xFF);
                bytes[word * 4 + 2] = (byte)((w >> 16) & 0xFF);
                bytes[word * 4 + 3] = (byte)((w >> 24) & 0xFF);
            }
            var ip = new IPAddress(bytes);
            return ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4().ToString() : ip.ToString();
        }
        catch
        {
            return "::";
        }
    }

    private static bool SplitHostPort(string endpoint, out string addr, out int port)
    {
        addr = "0.0.0.0";
        port = 0;
        var lastColon = endpoint.LastIndexOf(':');
        if (lastColon < 0) return false;

        var rawPort = endpoint[(lastColon + 1)..];
        if (!int.TryParse(rawPort, out port) || port <= 0) return false;

        addr = endpoint[..lastColon].Trim('[', ']');
        var pct = addr.IndexOf('%');
        if (pct > 0) addr = addr[..pct];
        if (addr == "*") addr = "0.0.0.0";
        return true;
    }

    private static List<ListeningPortInfo> SortAndDeduplicatePorts(List<ListeningPortInfo> raw)
    {
        return raw
            .GroupBy(p => $"{p.Protocol}|{p.LocalAddress}|{p.Port}|{p.Pid}")
            .Select(g => g.First())
            .OrderBy(p => p.Port)
            .ThenBy(p => p.Protocol, StringComparer.Ordinal)
            .ToList();
    }

    // --------------------------------------------------------------------------
    // Passerelle par défaut (/proc/net/route)
    // --------------------------------------------------------------------------
    public GatewayInfo GetDefaultGateway()
    {
        try
        {
            if (!File.Exists("/proc/net/route"))
                return new GatewayInfo();

            foreach (var line in File.ReadLines("/proc/net/route").Skip(1))
            {
                var cols = line.Split('\t', StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length < 3) continue;
                if (cols[1] != "00000000") continue;

                var gw = DecodeProcIpv4(cols[2]);
                if (gw != "0.0.0.0")
                    return new GatewayInfo { Gateway = gw, Interface = cols[0] };
            }
        }
        catch { }

        return new GatewayInfo();
    }

    // --------------------------------------------------------------------------
    // Test Ping / Latence sécurisé (validation stricte + rate limit + fallback)
    // --------------------------------------------------------------------------
    public async Task<(bool RateLimited, bool BadRequest, PingResult Result)> PingAsync(string rawTarget, string clientIp)
    {
        var now = DateTimeOffset.UtcNow;
        if (_pingRateLimit.TryGetValue(clientIp, out var last) && (now - last) < TimeSpan.FromMilliseconds(350))
        {
            return (true, false, new PingResult
            {
                Target = rawTarget,
                Success = false,
                Timestamp = now.ToString("O"),
                Error = "Trop de requêtes ping rapprochées (patientez un instant)."
            });
        }
        _pingRateLimit[clientIp] = now;

        var target = (rawTarget ?? "").Trim();
        if (target.Equals("gateway", StringComparison.OrdinalIgnoreCase))
        {
            var gw = GetDefaultGateway();
            if (string.IsNullOrWhiteSpace(gw.Gateway))
            {
                return (false, true, new PingResult
                {
                    Target = "gateway",
                    Success = false,
                    Timestamp = now.ToString("O"),
                    Error = "Aucune passerelle par défaut détectée dans /proc/net/route."
                });
            }
            target = gw.Gateway;
        }

        if (!SafeTargetRegex.IsMatch(target) || target.Contains("..", StringComparison.Ordinal))
        {
            return (false, true, new PingResult
            {
                Target = target,
                Success = false,
                Timestamp = now.ToString("O"),
                Error = "Cible ping invalide (IP ou nom d'hôte alphanumérique uniquement)."
            });
        }

        // Résolution DNS sécurisée (timeout court)
        IPAddress? resolvedIp = null;
        if (IPAddress.TryParse(target, out var directIp))
        {
            resolvedIp = directIp;
        }
        else
        {
            try
            {
                using var dnsCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                var addrs = await Dns.GetHostAddressesAsync(target, dnsCts.Token);
                resolvedIp = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addrs.FirstOrDefault();
            }
            catch
            {
                return (false, false, new PingResult
                {
                    Target = target,
                    Success = false,
                    Method = "dns",
                    Timestamp = DateTimeOffset.UtcNow.ToString("O"),
                    Error = $"Impossible de résoudre l'hôte « {target} »."
                });
            }
        }

        if (resolvedIp == null)
        {
            return (false, false, new PingResult
            {
                Target = target,
                Success = false,
                Timestamp = DateTimeOffset.UtcNow.ToString("O"),
                Error = "Aucune adresse IP résolue."
            });
        }

        var ipStr = resolvedIp.ToString();

        // 1) Essayer le binaire système ping s'il est installé (ArgumentList uniquement, aucune injection possible)
        var pingBin = FindExecutable("ping");
        if (pingBin != null)
        {
            var viaBin = await PingViaBinaryAsync(pingBin, target, ipStr);
            if (viaBin != null) return (false, false, viaBin);
        }

        // 2) Essayer ICMP natif .NET (System.Net.NetworkInformation.Ping)
        try
        {
            using var pinger = new Ping();
            var sw = Stopwatch.StartNew();
            var reply = await pinger.SendPingAsync(resolvedIp, 2000);
            sw.Stop();
            if (reply.Status == IPStatus.Success)
            {
                var rtt = reply.RoundtripTime > 0 ? reply.RoundtripTime : Math.Round(sw.Elapsed.TotalMilliseconds, 2);
                return (false, false, new PingResult
                {
                    Target = target,
                    ResolvedIp = ipStr,
                    Success = true,
                    LatencyMs = Math.Round(rtt, 2),
                    Method = "icmp",
                    Timestamp = DateTimeOffset.UtcNow.ToString("O")
                });
            }
        }
        catch { }

        // 3) Repli sonde TCP rapide (ports 53 / 443 / 80) si ICMP est bloqué dans un conteneur
        int[] probePorts = ipStr is "1.1.1.1" or "1.0.0.1" or "8.8.8.8" or "8.8.4.4" or "9.9.9.9"
            ? [53, 443]
            : [443, 80, 53, 22];

        foreach (var port in probePorts)
        {
            var tcpRes = await MeasureTcpConnectAsync(resolvedIp, port, 1500);
            if (tcpRes.HasValue)
            {
                return (false, false, new PingResult
                {
                    Target = target,
                    ResolvedIp = ipStr,
                    Success = true,
                    LatencyMs = Math.Round(tcpRes.Value, 2),
                    Method = $"tcp:{port}",
                    Timestamp = DateTimeOffset.UtcNow.ToString("O")
                });
            }
        }

        return (false, false, new PingResult
        {
            Target = target,
            ResolvedIp = ipStr,
            Success = false,
            Method = "icmp",
            Timestamp = DateTimeOffset.UtcNow.ToString("O"),
            Error = "Délai dépassé ou hôte injoignable."
        });
    }

    private static async Task<PingResult?> PingViaBinaryAsync(string pingBin, string target, string ipStr)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var psi = new ProcessStartInfo
            {
                FileName = pingBin,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            psi.ArgumentList.Add("-c");
            psi.ArgumentList.Add("1");
            psi.ArgumentList.Add("-W");
            psi.ArgumentList.Add("2");
            psi.ArgumentList.Add(ipStr);

            using var proc = Process.Start(psi);
            if (proc == null) return null;

            var stdout = await proc.StandardOutput.ReadToEndAsync(cts.Token);
            await proc.WaitForExitAsync(cts.Token);

            if (proc.ExitCode == 0)
            {
                var m = PingTimeRegex.Match(stdout);
                if (m.Success && double.TryParse(m.Groups[1].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var ms))
                {
                    return new PingResult
                    {
                        Target = target,
                        ResolvedIp = ipStr,
                        Success = true,
                        LatencyMs = Math.Round(ms, 2),
                        Method = "icmp",
                        Timestamp = DateTimeOffset.UtcNow.ToString("O")
                    };
                }
            }
        }
        catch { }

        return null;
    }

    private static async Task<double?> MeasureTcpConnectAsync(IPAddress ip, int port, int timeoutMs)
    {
        try
        {
            using var client = new TcpClient(ip.AddressFamily);
            using var cts = new CancellationTokenSource(timeoutMs);
            var sw = Stopwatch.StartNew();
            await client.ConnectAsync(ip, port, cts.Token);
            sw.Stop();
            return sw.Elapsed.TotalMilliseconds;
        }
        catch
        {
            return null;
        }
    }

    private static string? FindExecutable(string name)
    {
        string[] dirs = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
        foreach (var d in dirs)
        {
            var full = Path.Combine(d, name);
            if (File.Exists(full)) return full;
        }
        return null;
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
}
