namespace Linux_Monitor_API.Models.Disk;

public class DiskSnapshot
{
    public double TotalGb { get; set; }
    public double UsedGb { get; set; }
    public double FreeGb { get; set; }
    public double Usage { get; set; }
    public List<DiskInfo> Disks { get; set; } = [];
    public List<PhysicalDiskInfo> PhysicalDisks { get; set; } = new();
}

public class DiskInfo
{
    public string Device { get; set; } = "";
    public string Model { get; set; } = "";
    public string Mount { get; set; } = "-";
    public string FsType { get; set; } = "-";

    public double SizeGB { get; set; }
    public double UsedGB { get; set; }
    public double FreeGB { get; set; }
    public double Usage { get; set; }

    public double? TempC { get; set; }
    public double ReadMBps { get; set; }
    public double WriteMBps { get; set; }

    public string Health { get; set; } = "ok";
    public int HealthPercent { get; set; } = 100;
    public bool HealthReliable { get; set; }
    public string HealthSource { get; set; } = "estimation";
    public string? HealthNote { get; set; }
}

public class DiskFolderEntry
{
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public bool IsDirectory { get; set; }
    public long SizeBytes { get; set; }
    public double SizeMB { get; set; }
    public double SizeGB { get; set; }
    public double Percent { get; set; }
}

public class DiskFoldersSnapshot
{
    public string Path { get; set; } = "/";
    public string? ParentPath { get; set; }
    public long TotalBytes { get; set; }
    public double TotalGB { get; set; }
    public bool Truncated { get; set; }
    public List<DiskFolderEntry> Folders { get; set; } = [];
}
public class PhysicalDiskInfo
{
    public string Device { get; set; } = "";
    public string Model { get; set; } = "";
    public double SizeGB { get; set; }
    public double? TempC { get; set; }
    public double ReadMBps { get; set; }
    public double WriteMBps { get; set; }
    public string Health { get; set; } = "unknown";
    public int? HealthPercent { get; set; }
}
