using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.GPU;

[ApiController]
[Route("api/gpu")]
public class GpuController : ControllerBase
{
    [HttpGet]
    public async Task<IActionResult> Get()
    {
        var gpus = new List<object>();
        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = "nvidia-smi",
                Arguments = "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu --format=csv,noheader,nounits",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            });

            if (process != null)
            {
                var output = await process.StandardOutput.ReadToEndAsync();
                await process.WaitForExitAsync();

                if (process.ExitCode == 0 && !string.IsNullOrWhiteSpace(output))
                {
                    foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                    {
                        var p = line.Split(',').Select(s => s.Trim()).ToArray();
                        if (p.Length >= 5)
                        {
                            double.TryParse(p[1], out var util);
                            double.TryParse(p[2], out var memUsed);
                            double.TryParse(p[3], out var memTotal);
                            double.TryParse(p[4], out var temp);

                            gpus.Add(new
                            {
                                name = p[0],
                                usage = util,
                                memoryUsedMb = memUsed,
                                memoryTotalMb = memTotal,
                                tempC = temp
                            });
                        }
                    }
                }
            }
        }
        catch { }

        return Ok(new
        {
            available = gpus.Count > 0,
            gpus
        });
    }
}
