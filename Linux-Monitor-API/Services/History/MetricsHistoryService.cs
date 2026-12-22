using Linux_Monitor_API.Services.CPU;
using Linux_Monitor_API.Services.Database;
using Linux_Monitor_API.Services.Disk;
using Linux_Monitor_API.Services.Memory;
using Linux_Monitor_API.Services.Network;

namespace Linux_Monitor_API.Services.History;

public class MetricHistoryPoint
{
    public long Ts { get; set; }
    public string Timestamp { get; set; } = "";
    public double Cpu { get; set; }
    public double Mem { get; set; }
    public double Disk { get; set; }
    public double NetRx { get; set; }
    public double NetTx { get; set; }
    public double Load1 { get; set; }
    public double? Temp { get; set; }
}

public class MetricHistoryStats
{
    public int SampleCount { get; set; }
    public double AvgCpu { get; set; }
    public double MaxCpu { get; set; }
    public double AvgMem { get; set; }
    public double MaxMem { get; set; }
    public double MaxDisk { get; set; }
    public double MaxNetRx { get; set; }
    public double MaxNetTx { get; set; }
    public double? MaxTemp { get; set; }
}

public class MetricHistoryResponse
{
    public string Range { get; set; } = "24h";
    public int BucketSeconds { get; set; }
    public List<MetricHistoryPoint> Points { get; set; } = [];
    public MetricHistoryStats Stats { get; set; } = new();
}

public class DiskPrediction
{
    public string Status { get; set; } = "insufficient_data"; // insufficient_data | stable | filling
    public string Confidence { get; set; } = "low"; // low | medium | high
    public double CurrentUsagePct { get; set; }
    public double FreeGb { get; set; }
    public double TotalGb { get; set; }
    public double DailyGrowthPct { get; set; }
    public double DailyGrowthGb { get; set; }
    public double? DaysUntilFull { get; set; }
    public double? DaysUntil90Pct { get; set; }
    public string? PredictedFullDate { get; set; }
    public double ObservationHours { get; set; }
    public int SampleCount { get; set; }
    public string Summary { get; set; } = "";
}

/// <summary>
/// Collecte et conserve l'historique CPU/RAM/Disque/Réseau dans SQLite (rétention 31 jours).
/// </summary>
public class MetricsHistoryService : BackgroundService
{
    private const long RetentionSeconds = 31L * 24 * 3600;

    private readonly SqliteDb _db;
    private readonly CpuServices _cpu;
    private readonly MemoryServices _memory;
    private readonly DiskServices _disk;
    private readonly NetworkServices _network;
    private DateTimeOffset _lastPrune = DateTimeOffset.MinValue;

    public MetricsHistoryService(
        SqliteDb db,
        CpuServices cpu,
        MemoryServices memory,
        DiskServices disk,
        NetworkServices network)
    {
        _db = db;
        _cpu = cpu;
        _memory = memory;
        _disk = disk;
        _network = network;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Petite attente au démarrage pour obtenir un delta CPU/réseau valide
        try { await Task.Delay(TimeSpan.FromSeconds(4), stoppingToken); }
        catch (OperationCanceledException) { return; }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RecordSampleAsync();

                if ((DateTimeOffset.UtcNow - _lastPrune) >= TimeSpan.FromHours(1))
                {
                    PruneOldSamples();
                    _lastPrune = DateTimeOffset.UtcNow;
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"MetricsHistoryService error: {ex.Message}");
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(60), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    public async Task RecordSampleAsync()
    {
        var cpu = await _cpu.Get();
        var mem = await _memory.GetAsync();
        var disk = await _disk.Get();
        var nets = await _network.GetNetworkAsync();

        var primaryNet = nets.FirstOrDefault(n => n.Name != "lo" && n.Status == "up") ?? nets.FirstOrDefault();
        var rxMbps = primaryNet?.RxMbps ?? 0;
        var txMbps = primaryNet?.TxMbps ?? 0;
        var load1 = cpu.Load.Length > 0 ? cpu.Load[0] : 0;
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
INSERT OR REPLACE INTO metrics_history (ts, cpu, mem, disk, net_rx, net_tx, load1, temp)
VALUES ($ts, $cpu, $mem, $disk, $rx, $tx, $load1, $temp);";
        cmd.Parameters.AddWithValue("$ts", ts);
        cmd.Parameters.AddWithValue("$cpu", Math.Round(cpu.Usage, 2));
        cmd.Parameters.AddWithValue("$mem", Math.Round(mem.Usage, 2));
        cmd.Parameters.AddWithValue("$disk", Math.Round(disk.Usage, 2));
        cmd.Parameters.AddWithValue("$rx", Math.Round(rxMbps, 3));
        cmd.Parameters.AddWithValue("$tx", Math.Round(txMbps, 3));
        cmd.Parameters.AddWithValue("$load1", Math.Round(load1, 2));
        cmd.Parameters.AddWithValue("$temp", cpu.TempCpu.HasValue ? Math.Round(cpu.TempCpu.Value, 1) : DBNull.Value);
        cmd.ExecuteNonQuery();
    }

    public MetricHistoryResponse GetHistory(string? range)
    {
        var normalized = (range ?? "24h").Trim().ToLowerInvariant();
        var (windowSec, bucketSec, canonicalRange) = normalized switch
        {
            "1h" => (3600L, 60, "1h"),
            "24h" => (86400L, 360, "24h"),
            "7d" or "7j" => (7L * 86400L, 2520, "7d"),
            "30d" or "30j" => (30L * 86400L, 10800, "30d"),
            _ => (86400L, 360, "24h")
        };

        var sinceTs = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - windowSec;
        var points = new List<MetricHistoryPoint>();

        using var conn = _db.OpenConnection();

        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = @"
SELECT
    (ts / $bucket) * $bucket AS bts,
    AVG(cpu),
    AVG(mem),
    AVG(disk),
    AVG(net_rx),
    AVG(net_tx),
    AVG(load1),
    AVG(temp)
FROM metrics_history
WHERE ts >= $since
GROUP BY bts
ORDER BY bts ASC;";
            cmd.Parameters.AddWithValue("$bucket", bucketSec);
            cmd.Parameters.AddWithValue("$since", sinceTs);

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var bts = reader.GetInt64(0);
                points.Add(new MetricHistoryPoint
                {
                    Ts = bts,
                    Timestamp = DateTimeOffset.FromUnixTimeSeconds(bts).ToString("O"),
                    Cpu = Math.Round(reader.GetDouble(1), 2),
                    Mem = Math.Round(reader.GetDouble(2), 2),
                    Disk = Math.Round(reader.GetDouble(3), 2),
                    NetRx = Math.Round(reader.GetDouble(4), 3),
                    NetTx = Math.Round(reader.GetDouble(5), 3),
                    Load1 = Math.Round(reader.GetDouble(6), 2),
                    Temp = reader.IsDBNull(7) ? null : Math.Round(reader.GetDouble(7), 1)
                });
            }
        }

        var stats = QueryStatsSince(conn, sinceTs);

        return new MetricHistoryResponse
        {
            Range = canonicalRange,
            BucketSeconds = bucketSec,
            Points = points,
            Stats = stats
        };
    }

    public MetricHistoryStats GetLast24hStats()
    {
        var sinceTs = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 86400L;
        using var conn = _db.OpenConnection();
        return QueryStatsSince(conn, sinceTs);
    }

    /// <summary>
    /// Calcule la tendance d'occupation disque (régression linéaire sur 30j SQLite)
    /// pour estimer dans combien de jours / sera saturé.
    /// </summary>
    public DiskPrediction GetDiskPrediction(double currentUsagePct, double totalGb, double usedGb, double freeGb)
    {
        var sinceTs = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 30L * 86400L;
        var samples = new List<(long Ts, double DiskPct)>();

        using (var conn = _db.OpenConnection())
        using (var cmd = conn.CreateCommand())
        {
            // Regrouper par tranches de 15 min pour une tendance lissée et rapide
            cmd.CommandText = @"
SELECT (ts / 900) * 900 AS bts, AVG(disk)
FROM metrics_history
WHERE ts >= $since
GROUP BY bts
ORDER BY bts ASC;";
            cmd.Parameters.AddWithValue("$since", sinceTs);

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
                samples.Add((reader.GetInt64(0), reader.GetDouble(1)));
        }

        var count = samples.Count;
        var spanSeconds = count >= 2 ? samples[^1].Ts - samples[0].Ts : 0;
        var obsHours = Math.Round(spanSeconds / 3600.0, 1);

        if (count < 2 || spanSeconds < 3600)
        {
            var obsMinutes = Math.Max(0, (int)Math.Round(spanSeconds / 60.0));
            return new DiskPrediction
            {
                Status = "insufficient_data",
                Confidence = "low",
                CurrentUsagePct = Math.Round(currentUsagePct, 1),
                FreeGb = Math.Round(freeGb, 2),
                TotalGb = Math.Round(totalGb, 2),
                ObservationHours = obsHours,
                SampleCount = count,
                Summary = count == 0
                    ? "Collecte SQLite en cours — la prédiction s'affichera après 1h de relevés."
                    : $"Collecte en cours ({obsMinutes} min d'historique SQLite) — prédiction fiable disponible après 1h de relevés."
            };
        }

        // Régression linéaire par moindres carrés : x = jours écoulés depuis le 1er relevé, y = disk %
        var t0 = samples[0].Ts;
        double sumX = 0, sumY = 0, sumXX = 0, sumXY = 0;
        foreach (var s in samples)
        {
            var x = (s.Ts - t0) / 86400.0;
            var y = s.DiskPct;
            sumX += x;
            sumY += y;
            sumXX += x * x;
            sumXY += x * y;
        }

        var denom = count * sumXX - sumX * sumX;
        var slopePctPerDay = Math.Abs(denom) > 1e-12
            ? (count * sumXY - sumX * sumY) / denom
            : 0.0;

        var dailyGrowthGb = totalGb > 0 ? (slopePctPerDay / 100.0) * totalGb : 0.0;
        var confidence = obsHours >= 168 ? "high" : obsHours >= 24 ? "medium" : "low";

        if (slopePctPerDay <= 0.01)
        {
            var trendWord = slopePctPerDay < -0.05 ? "en baisse" : "stable";
            return new DiskPrediction
            {
                Status = "stable",
                Confidence = confidence,
                CurrentUsagePct = Math.Round(currentUsagePct, 1),
                FreeGb = Math.Round(freeGb, 2),
                TotalGb = Math.Round(totalGb, 2),
                DailyGrowthPct = Math.Round(slopePctPerDay, 3),
                DailyGrowthGb = Math.Round(dailyGrowthGb, 2),
                ObservationHours = obsHours,
                SampleCount = count,
                Summary = $"Occupation disque {trendWord} sur les dernières {FormatObsWindow(obsHours)} ({Math.Round(dailyGrowthGb, 2):+0.00;-0.00;0.00} GB/jour). Aucune saturation prévue."
            };
        }

        var remainingPct = Math.Max(0, 100.0 - currentUsagePct);
        var daysUntilFull = Math.Min(3650.0, remainingPct / slopePctPerDay);
        double? daysUntil90 = currentUsagePct < 90.0
            ? Math.Round(Math.Min(3650.0, (90.0 - currentUsagePct) / slopePctPerDay), 1)
            : 0;
        var predictedFullDate = DateTimeOffset.UtcNow.AddDays(daysUntilFull);

        var daysRounded = Math.Round(daysUntilFull, 1);
        var summary = daysUntilFull >= 365
            ? $"Croissance très lente (+{Math.Round(dailyGrowthGb, 2):F2} GB/jour) — plus d'un an d'autonomie estimée."
            : $"À ce rythme (+{Math.Round(dailyGrowthGb, 2):F2} GB/jour, +{Math.Round(slopePctPerDay, 2):F2}%/jour), le disque sera plein dans ~{daysRounded:F0} jour(s) (vers le {predictedFullDate:dd/MM/yyyy}).";

        return new DiskPrediction
        {
            Status = "filling",
            Confidence = confidence,
            CurrentUsagePct = Math.Round(currentUsagePct, 1),
            FreeGb = Math.Round(freeGb, 2),
            TotalGb = Math.Round(totalGb, 2),
            DailyGrowthPct = Math.Round(slopePctPerDay, 3),
            DailyGrowthGb = Math.Round(dailyGrowthGb, 2),
            DaysUntilFull = daysRounded,
            DaysUntil90Pct = daysUntil90,
            PredictedFullDate = predictedFullDate.ToString("O"),
            ObservationHours = obsHours,
            SampleCount = count,
            Summary = summary
        };
    }

    private static string FormatObsWindow(double hours)
    {
        if (hours >= 48) return $"{Math.Round(hours / 24.0, 1):F1} jours";
        return $"{hours:F1}h";
    }

    private static MetricHistoryStats QueryStatsSince(Microsoft.Data.Sqlite.SqliteConnection conn, long sinceTs)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = @"
SELECT
    COUNT(*),
    COALESCE(AVG(cpu), 0),
    COALESCE(MAX(cpu), 0),
    COALESCE(AVG(mem), 0),
    COALESCE(MAX(mem), 0),
    COALESCE(MAX(disk), 0),
    COALESCE(MAX(net_rx), 0),
    COALESCE(MAX(net_tx), 0),
    MAX(temp)
FROM metrics_history
WHERE ts >= $since;";
        cmd.Parameters.AddWithValue("$since", sinceTs);

        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) return new MetricHistoryStats();

        return new MetricHistoryStats
        {
            SampleCount = reader.GetInt32(0),
            AvgCpu = Math.Round(reader.GetDouble(1), 1),
            MaxCpu = Math.Round(reader.GetDouble(2), 1),
            AvgMem = Math.Round(reader.GetDouble(3), 1),
            MaxMem = Math.Round(reader.GetDouble(4), 1),
            MaxDisk = Math.Round(reader.GetDouble(5), 1),
            MaxNetRx = Math.Round(reader.GetDouble(6), 2),
            MaxNetTx = Math.Round(reader.GetDouble(7), 2),
            MaxTemp = reader.IsDBNull(8) ? null : Math.Round(reader.GetDouble(8), 1)
        };
    }

    private void PruneOldSamples()
    {
        var cutoff = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - RetentionSeconds;
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM metrics_history WHERE ts < $cutoff;";
        cmd.Parameters.AddWithValue("$cutoff", cutoff);
        cmd.ExecuteNonQuery();
    }
}
