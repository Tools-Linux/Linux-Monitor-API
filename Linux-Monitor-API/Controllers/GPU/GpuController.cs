using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.GPU;

public sealed class GpuInfo
{
    public string Name { get; set; } = "";
    public string Vendor { get; set; } = "";
    public string DeviceId { get; set; } = "";
    public string? PciAddress { get; set; }
    public string? Driver { get; set; }
    public double? Usage { get; set; }
    public double? MemoryUsedMb { get; set; }
    public double? MemoryTotalMb { get; set; }
    public double? TempC { get; set; }
    public double? PowerWatts { get; set; }
    public bool IsVirtual { get; set; }
}

[ApiController]
[Route("api/gpu")]
public class GpuController(ILogger<GpuController> logger) : ControllerBase
{
    // Adaptateurs vidéo virtuels / BMC serveur (QEMU/Bochs, VirtIO, QXL, VMware, Cirrus, Hyper-V, ASPEED, Matrox BMC)
    private static readonly HashSet<string> VirtualVendorIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "0x1234", // QEMU / Bochs stdvga
        "0x1af4", // Red Hat VirtIO GPU
        "0x1b36", // Red Hat QXL
        "0x15ad", // VMware SVGA
        "0x1013", // Cirrus Logic (QEMU legacy)
        "0x1414", // Microsoft Hyper-V
        "0x1a03", // ASPEED Server BMC
        "0x102b", // Matrox Server BMC (G200e)
        "0x80ee", // VirtualBox
    };

    private static readonly HashSet<string> VirtualDrivers = new(StringComparer.OrdinalIgnoreCase)
    {
        "bochs",
        "bochs-drm",
        "cirrus",
        "qxl",
        "virtio-pci",
        "virtio_gpu",
        "vmwgfx",
        "ast",
        "mgag200",
        "hyperv_drm",
        "hyperv_fb",
        "simpledrm",
        "vboxvideo",
        "vesafb",
        "efifb",
    };

    private static readonly Regex PciAddrRegex = new(
        @"^(?:[0-9a-fA-F]{4,8}:)?([0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F])$",
        RegexOptions.Compiled);

    [HttpGet]
    public async Task<IActionResult> Get()
    {
        var nvidiaMetrics = await ReadNvidiaMetricsAsync();
        var lspciNames = await ReadLspciGpuNamesAsync();

        var gpusByKey = new Dictionary<string, GpuInfo>(StringComparer.OrdinalIgnoreCase);
        var matchedNvidiaKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 1. Parcours /sys/class/drm/card* (donne accès direct aux métriques sysfs AMD/Intel + pilote)
        try
        {
            if (Directory.Exists("/sys/class/drm"))
            {
                foreach (var cardPath in Directory.EnumerateDirectories("/sys/class/drm", "card*")
                             .OrderBy(p => p, StringComparer.Ordinal))
                {
                    var cardName = Path.GetFileName(cardPath) ?? "";
                    if (!cardName.StartsWith("card", StringComparison.Ordinal) ||
                        cardName.Length <= 4 ||
                        !cardName.AsSpan(4).ToString().All(char.IsDigit))
                        continue;

                    var devicePath = Path.Combine(cardPath, "device");
                    if (!Directory.Exists(devicePath))
                        continue;

                    var vendorId = ReadSysfsValue(Path.Combine(devicePath, "vendor"))?.ToLowerInvariant();
                    var deviceId = ReadSysfsValue(Path.Combine(devicePath, "device"))?.ToLowerInvariant() ?? "unknown";
                    var driver = ReadUeventDriver(Path.Combine(devicePath, "uevent"));
                    var pciAddr = ResolvePciAddress(devicePath);

                    if (IsVirtualAdapter(vendorId, driver, pciAddr != null && lspciNames.TryGetValue(pciAddr, out var ln) ? ln : null))
                        continue;

                    if (vendorId == null && string.IsNullOrWhiteSpace(driver))
                        continue;

                    var vendor = MapVendorName(vendorId, driver);
                    var key = pciAddr ?? $"{vendorId ?? "drm"}:{deviceId}:{cardName}";

                    var info = new GpuInfo
                    {
                        Vendor = vendor,
                        DeviceId = $"{vendorId ?? "unknown"}:{deviceId}:{cardName}",
                        PciAddress = pciAddr,
                        Driver = driver,
                        IsVirtual = false
                    };

                    // Nom commercial depuis lspci
                    if (pciAddr != null && lspciNames.TryGetValue(pciAddr, out var commercialName))
                        info.Name = CleanGpuName(commercialName, vendor);

                    // Télémétrie NVIDIA par adresse PCI exacte (ou 1ère carte non associée en repli)
                    if (vendor == "NVIDIA")
                    {
                        var nv = FindMatchingNvidia(nvidiaMetrics, matchedNvidiaKeys, pciAddr);
                        if (nv != null)
                        {
                            info.Name = nv.Name;
                            info.Usage = nv.Usage;
                            info.MemoryUsedMb = nv.MemoryUsedMb;
                            info.MemoryTotalMb = nv.MemoryTotalMb;
                            info.TempC = nv.TempC;
                            info.PowerWatts = nv.PowerWatts;
                            info.Driver ??= nv.Driver ?? "nvidia";
                        }
                    }
                    else if (vendor == "AMD")
                    {
                        EnrichAmdSysfs(devicePath, info);
                    }
                    else if (vendor == "Intel")
                    {
                        EnrichIntelSysfs(devicePath, info);
                    }

                    if (string.IsNullOrWhiteSpace(info.Name))
                        info.Name = $"{vendor} GPU ({deviceId})";

                    gpusByKey[key] = info;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Unable to enumerate Linux DRM devices.");
        }

        // 2. Repli / complément via /sys/bus/pci/devices (détecte les GPU sans pilote DRM chargé ou en passthrough)
        try
        {
            if (Directory.Exists("/sys/bus/pci/devices"))
            {
                foreach (var devPath in Directory.EnumerateDirectories("/sys/bus/pci/devices")
                             .OrderBy(p => p, StringComparer.Ordinal))
                {
                    var classHex = ReadSysfsValue(Path.Combine(devPath, "class"))?.ToLowerInvariant();
                    // 0x0300xx = VGA compatible controller, 0x0302xx = 3D controller (ex: NVIDIA Tesla/DataCenter)
                    if (classHex == null ||
                        (!classHex.StartsWith("0x0300", StringComparison.Ordinal) &&
                         !classHex.StartsWith("0x0302", StringComparison.Ordinal)))
                        continue;

                    var pciAddr = NormalizePciAddress(Path.GetFileName(devPath));
                    if (pciAddr != null && gpusByKey.ContainsKey(pciAddr))
                        continue;

                    var vendorId = ReadSysfsValue(Path.Combine(devPath, "vendor"))?.ToLowerInvariant();
                    var deviceId = ReadSysfsValue(Path.Combine(devPath, "device"))?.ToLowerInvariant() ?? "unknown";
                    var driver = ReadUeventDriver(Path.Combine(devPath, "uevent"));
                    var lspciName = pciAddr != null && lspciNames.TryGetValue(pciAddr, out var foundName) ? foundName : null;

                    if (IsVirtualAdapter(vendorId, driver, lspciName))
                        continue;

                    var vendor = MapVendorName(vendorId, driver);
                    var key = pciAddr ?? $"{vendorId ?? "pci"}:{deviceId}";

                    var info = new GpuInfo
                    {
                        Name = lspciName != null ? CleanGpuName(lspciName, vendor) : $"{vendor} GPU ({deviceId})",
                        Vendor = vendor,
                        DeviceId = $"{vendorId ?? "unknown"}:{deviceId}",
                        PciAddress = pciAddr,
                        Driver = driver,
                        IsVirtual = false
                    };

                    if (vendor == "NVIDIA")
                    {
                        var nv = FindMatchingNvidia(nvidiaMetrics, matchedNvidiaKeys, pciAddr);
                        if (nv != null)
                        {
                            info.Name = nv.Name;
                            info.Usage = nv.Usage;
                            info.MemoryUsedMb = nv.MemoryUsedMb;
                            info.MemoryTotalMb = nv.MemoryTotalMb;
                            info.TempC = nv.TempC;
                            info.PowerWatts = nv.PowerWatts;
                            info.Driver ??= nv.Driver ?? "nvidia";
                        }
                    }
                    else if (vendor == "AMD")
                    {
                        EnrichAmdSysfs(devPath, info);
                    }
                    else if (vendor == "Intel")
                    {
                        EnrichIntelSysfs(devPath, info);
                    }

                    gpusByKey[key] = info;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Unable to enumerate Linux PCI GPU devices.");
        }

        // 3. Ajouter les GPU détectés uniquement par nvidia-smi (ex: conteneurs Docker/LXC avec GPU passthrough)
        foreach (var nv in nvidiaMetrics)
        {
            var nvKey = nv.PciAddress ?? nv.DeviceId;
            if (matchedNvidiaKeys.Contains(nvKey))
                continue;
            if (nv.PciAddress != null && gpusByKey.ContainsKey(nv.PciAddress))
                continue;

            gpusByKey[nvKey] = nv;
        }

        var gpus = gpusByKey.Values.ToList();
        return Ok(new { available = gpus.Count > 0, gpus });
    }

    private static GpuInfo? FindMatchingNvidia(
        List<GpuInfo> nvidiaMetrics,
        HashSet<string> matchedKeys,
        string? pciAddr)
    {
        if (pciAddr != null)
        {
            var exact = nvidiaMetrics.FirstOrDefault(n =>
                n.PciAddress != null &&
                string.Equals(n.PciAddress, pciAddr, StringComparison.OrdinalIgnoreCase));
            if (exact != null)
            {
                matchedKeys.Add(exact.PciAddress ?? exact.DeviceId);
                return exact;
            }
        }

        var fallback = nvidiaMetrics.FirstOrDefault(n => !matchedKeys.Contains(n.PciAddress ?? n.DeviceId));
        if (fallback != null)
            matchedKeys.Add(fallback.PciAddress ?? fallback.DeviceId);
        return fallback;
    }

    private static void EnrichAmdSysfs(string devicePath, GpuInfo info)
    {
        var busyRaw = ReadSysfsValue(Path.Combine(devicePath, "gpu_busy_percent"));
        if (busyRaw != null && double.TryParse(busyRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out var busy))
            info.Usage = Math.Clamp(Math.Round(busy, 1), 0, 100);

        var vramUsedRaw = ReadSysfsValue(Path.Combine(devicePath, "mem_info_vram_used"));
        var vramTotalRaw = ReadSysfsValue(Path.Combine(devicePath, "mem_info_vram_total"));
        if (vramUsedRaw != null && double.TryParse(vramUsedRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out var usedBytes))
            info.MemoryUsedMb = Math.Round(usedBytes / (1024.0 * 1024.0), 1);
        if (vramTotalRaw != null && double.TryParse(vramTotalRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out var totalBytes) && totalBytes > 0)
            info.MemoryTotalMb = Math.Round(totalBytes / (1024.0 * 1024.0), 1);

        var (tempC, powerW) = ReadHwmonMetrics(devicePath);
        info.TempC ??= tempC;
        info.PowerWatts ??= powerW;
    }

    private static void EnrichIntelSysfs(string devicePath, GpuInfo info)
    {
        var (tempC, powerW) = ReadHwmonMetrics(devicePath);
        info.TempC ??= tempC;
        info.PowerWatts ??= powerW;
    }

    private static (double? TempC, double? PowerWatts) ReadHwmonMetrics(string devicePath)
    {
        double? tempC = null;
        double? powerW = null;

        try
        {
            var hwmonRoot = Path.Combine(devicePath, "hwmon");
            if (!Directory.Exists(hwmonRoot))
                return (null, null);

            foreach (var hwmon in Directory.EnumerateDirectories(hwmonRoot, "hwmon*"))
            {
                if (tempC == null)
                {
                    var tempRaw = ReadSysfsValue(Path.Combine(hwmon, "temp1_input"));
                    if (tempRaw != null && double.TryParse(tempRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out var milliC) && milliC > 0)
                    {
                        var c = milliC > 1000 ? milliC / 1000.0 : milliC;
                        if (c is > 0 and < 150)
                            tempC = Math.Round(c, 1);
                    }
                }

                if (powerW == null)
                {
                    var pwrRaw = ReadSysfsValue(Path.Combine(hwmon, "power1_average"))
                                 ?? ReadSysfsValue(Path.Combine(hwmon, "power1_input"));
                    if (pwrRaw != null && double.TryParse(pwrRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out var microW) && microW > 0)
                    {
                        powerW = Math.Round(microW / 1_000_000.0, 1);
                    }
                }
            }
        }
        catch { }

        return (tempC, powerW);
    }

    private async Task<List<GpuInfo>> ReadNvidiaMetricsAsync()
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var startInfo = new ProcessStartInfo
            {
                FileName = "nvidia-smi",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            startInfo.ArgumentList.Add("--query-gpu=pci.bus_id,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,driver_version");
            startInfo.ArgumentList.Add("--format=csv,noheader,nounits");

            using var process = Process.Start(startInfo);
            if (process == null)
                return [];

            var output = await process.StandardOutput.ReadToEndAsync(cts.Token);
            await process.WaitForExitAsync(cts.Token);
            if (process.ExitCode != 0)
                return [];

            return output.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(line => line.Split(',').Select(value => value.Trim()).ToArray())
                .Where(values => values.Length >= 6)
                .Select((values, index) => new GpuInfo
                {
                    PciAddress = NormalizePciAddress(values[0]),
                    Name = values[1],
                    Vendor = "NVIDIA",
                    DeviceId = $"nvidia-smi-{index}",
                    Usage = ParseMetric(values[2]),
                    MemoryUsedMb = ParseMetric(values[3]),
                    MemoryTotalMb = ParseMetric(values[4]),
                    TempC = ParseMetric(values[5]),
                    PowerWatts = values.Length > 6 ? ParseMetric(values[6]) : null,
                    Driver = values.Length > 7 && !string.IsNullOrWhiteSpace(values[7]) && values[7] != "[N/A]"
                        ? $"nvidia {values[7]}"
                        : "nvidia",
                    IsVirtual = false
                })
                .ToList();
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or OperationCanceledException)
        {
            logger.LogDebug(ex, "NVIDIA GPU metrics are unavailable.");
            return [];
        }
    }

    private async Task<Dictionary<string, string>> ReadLspciGpuNamesAsync()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var psi = new ProcessStartInfo
            {
                FileName = "lspci",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("-D");
            psi.ArgumentList.Add("-mm");

            using var process = Process.Start(psi);
            if (process == null)
                return map;

            var output = await process.StandardOutput.ReadToEndAsync(cts.Token);
            await process.WaitForExitAsync(cts.Token);
            if (process.ExitCode != 0 || string.IsNullOrWhiteSpace(output))
                return map;

            foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                // Format lspci -D -mm : 0000:01:00.0 "VGA compatible controller" "NVIDIA Corporation" "GA102 [GeForce RTX 3080]" ...
                var spaceIdx = line.IndexOf(' ');
                if (spaceIdx <= 0) continue;

                var pciAddr = NormalizePciAddress(line[..spaceIdx]);
                if (pciAddr == null) continue;

                var quoted = Regex.Matches(line[spaceIdx..], @"""([^""]*)""")
                    .Select(m => m.Groups[1].Value)
                    .ToList();
                if (quoted.Count < 3) continue;

                var devClass = quoted[0];
                if (!devClass.Contains("VGA", StringComparison.OrdinalIgnoreCase) &&
                    !devClass.Contains("3D", StringComparison.OrdinalIgnoreCase) &&
                    !devClass.Contains("Display", StringComparison.OrdinalIgnoreCase))
                    continue;

                var vendorStr = quoted[1].Trim();
                var deviceStr = quoted[2].Trim();
                map[pciAddr] = string.IsNullOrWhiteSpace(deviceStr) ? vendorStr : $"{vendorStr} {deviceStr}";
            }
        }
        catch { }

        return map;
    }

    private static bool IsVirtualAdapter(string? vendorId, string? driver, string? lspciName)
    {
        if (vendorId != null && VirtualVendorIds.Contains(vendorId))
            return true;

        if (!string.IsNullOrWhiteSpace(driver) && VirtualDrivers.Contains(driver))
            return true;

        if (!string.IsNullOrWhiteSpace(lspciName))
        {
            var lower = lspciName.ToLowerInvariant();
            if (lower.Contains("bochs") ||
                lower.Contains("virtio") ||
                lower.Contains("qxl") ||
                lower.Contains("vmware") ||
                lower.Contains("cirrus") ||
                lower.Contains("aspeed") ||
                lower.Contains("hyper-v") ||
                lower.Contains("virtualbox") ||
                lower.Contains("qemu"))
                return true;
        }

        return false;
    }

    private static string MapVendorName(string? vendorId, string? driver)
    {
        if (vendorId != null)
        {
            return vendorId switch
            {
                "0x10de" => "NVIDIA",
                "0x1002" => "AMD",
                "0x8086" => "Intel",
                "0x14e4" => "Broadcom",
                "0x13b5" => "ARM",
                _ => $"GPU {vendorId}"
            };
        }

        var d = (driver ?? "").ToLowerInvariant();
        if (d.Contains("nvidia") || d.Contains("nouveau")) return "NVIDIA";
        if (d.Contains("amd") || d.Contains("radeon")) return "AMD";
        if (d.Contains("i915") || d.Contains("xe")) return "Intel";
        if (d.Contains("vc4") || d.Contains("v3d")) return "Broadcom";
        return "GPU";
    }

    private static string CleanGpuName(string raw, string vendor)
    {
        // Si lspci contient un nom marketing entre crochets (ex: "GA102 [GeForce RTX 3080]"), le mettre en valeur
        var bracketMatch = Regex.Match(raw, @"\[([^\]]+)\]");
        if (bracketMatch.Success)
        {
            var marketing = bracketMatch.Groups[1].Value.Trim();
            if (marketing.Length >= 4)
                return marketing.StartsWith(vendor, StringComparison.OrdinalIgnoreCase)
                    ? marketing
                    : $"{vendor} {marketing}";
        }

        return raw
            .Replace("NVIDIA Corporation ", "NVIDIA ", StringComparison.OrdinalIgnoreCase)
            .Replace("Advanced Micro Devices, Inc. [AMD/ATI] ", "AMD ", StringComparison.OrdinalIgnoreCase)
            .Replace("Intel Corporation ", "Intel ", StringComparison.OrdinalIgnoreCase)
            .Trim();
    }

    private static string? ResolvePciAddress(string devicePath)
    {
        try
        {
            var info = new DirectoryInfo(devicePath);
            var target = info.ResolveLinkTarget(returnFinalTarget: true)?.Name ?? info.Name;
            return NormalizePciAddress(target);
        }
        catch
        {
            return null;
        }
    }

    private static string? NormalizePciAddress(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var m = PciAddrRegex.Match(raw.Trim());
        if (!m.Success) return null;
        return m.Groups[1].Value.ToLowerInvariant();
    }

    private static double? ParseMetric(string value) =>
        double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var result)
            ? result
            : null;

    private static string? ReadSysfsValue(string path)
    {
        try
        {
            return System.IO.File.ReadAllText(path).Trim();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static string? ReadUeventDriver(string path)
    {
        var uevent = ReadSysfsValue(path);
        return uevent?
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .FirstOrDefault(line => line.StartsWith("DRIVER=", StringComparison.Ordinal))?
            .Split('=', 2)[1];
    }
}
