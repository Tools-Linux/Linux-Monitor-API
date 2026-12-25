using System.Diagnostics;
using System.Globalization;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.GPU;

public sealed class GpuInfo
{
    public string Name { get; set; } = "";
    public string Vendor { get; set; } = "";
    public string DeviceId { get; set; } = "";
    public string? Driver { get; set; }
    public double? Usage { get; set; }
    public double? MemoryUsedMb { get; set; }
    public double? MemoryTotalMb { get; set; }
    public double? TempC { get; set; }
}

[ApiController]
[Route("api/gpu")]
public class GpuController(ILogger<GpuController> logger) : ControllerBase
{
    [HttpGet]
    public async Task<IActionResult> Get()
    {
        var nvidiaMetrics = await ReadNvidiaMetricsAsync();
        var gpus = new List<GpuInfo>();
        var nvidiaDeviceIndex = 0;

        try
        {
            if (Directory.Exists("/sys/class/drm"))
            {
                foreach (var cardPath in Directory.EnumerateDirectories("/sys/class/drm", "card*"))
                {
                    var cardName = Path.GetFileName(cardPath) ?? "";
                    if (!cardName.StartsWith("card", StringComparison.Ordinal) ||
                        !cardName.AsSpan(4).ToString().All(char.IsDigit))
                        continue;

                    var devicePath = Path.Combine(cardPath, "device");
                    var vendorId = ReadSysfsValue(Path.Combine(devicePath, "vendor"))?.ToLowerInvariant();
                    if (vendorId == null)
                        continue;

                    var deviceId = ReadSysfsValue(Path.Combine(devicePath, "device")) ?? "unknown";
                    var vendor = vendorId switch
                    {
                        "0x10de" => "NVIDIA",
                        "0x1002" => "AMD",
                        "0x8086" => "Intel",
                        _ => $"GPU {vendorId}"
                    };
                    var driver = ReadUeventDriver(Path.Combine(devicePath, "uevent"));
                    GpuInfo? metric = null;
                    if (vendor == "NVIDIA" && nvidiaDeviceIndex < nvidiaMetrics.Count)
                        metric = nvidiaMetrics[nvidiaDeviceIndex++];

                    gpus.Add(new GpuInfo
                    {
                        Name = metric?.Name ?? $"{vendor} GPU ({deviceId})",
                        Vendor = vendor,
                        DeviceId = $"{vendorId}:{deviceId}:{cardName}",
                        Driver = driver,
                        Usage = metric?.Usage,
                        MemoryUsedMb = metric?.MemoryUsedMb,
                        MemoryTotalMb = metric?.MemoryTotalMb,
                        TempC = metric?.TempC
                    });
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Unable to enumerate Linux DRM devices.");
        }

        for (var index = nvidiaDeviceIndex; index < nvidiaMetrics.Count; index++)
            gpus.Add(nvidiaMetrics[index]);

        return Ok(new { available = gpus.Count > 0, gpus });
    }

    private async Task<List<GpuInfo>> ReadNvidiaMetricsAsync()
    {
        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = "nvidia-smi",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            startInfo.ArgumentList.Add("--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu");
            startInfo.ArgumentList.Add("--format=csv,noheader,nounits");

            using var process = Process.Start(startInfo);
            if (process == null)
                return [];

            var output = await process.StandardOutput.ReadToEndAsync();
            await process.WaitForExitAsync();
            if (process.ExitCode != 0)
                return [];

            return output.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(line => line.Split(',').Select(value => value.Trim()).ToArray())
                .Where(values => values.Length >= 5)
                .Select((values, index) => new GpuInfo
                {
                    Name = values[0],
                    Vendor = "NVIDIA",
                    DeviceId = $"nvidia-smi-{index}",
                    Usage = ParseMetric(values[1]),
                    MemoryUsedMb = ParseMetric(values[2]),
                    MemoryTotalMb = ParseMetric(values[3]),
                    TempC = ParseMetric(values[4])
                })
                .ToList();
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException)
        {
            logger.LogDebug(ex, "NVIDIA GPU metrics are unavailable.");
            return [];
        }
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
