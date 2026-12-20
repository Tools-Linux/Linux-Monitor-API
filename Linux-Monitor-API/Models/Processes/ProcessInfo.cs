namespace Linux_Monitor_API.Models.Processes;

public class ProcessItem
{
    public int Pid { get; set; }
    public string User { get; set; } = "";
    public string Command { get; set; } = "";
    public double Cpu { get; set; }
    public double MemMB { get; set; }
    public string State { get; set; } = "S";
    public string Started { get; set; } = "";
}

public class ProcessesSnapshot
{
    public int Total { get; set; }
    public int Running { get; set; }
    public List<ProcessItem> Processes { get; set; } = [];
}
