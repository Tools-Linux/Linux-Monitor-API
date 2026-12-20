namespace Linux_Monitor_API.Models.Services;

public class ServiceItem
{
    public string Name { get; set; } = "";
    public string State { get; set; } = "inactive";
    public string Sub { get; set; } = "";
    public string Description { get; set; } = "";
}

public class ServicesSnapshot
{
    public string Source { get; set; } = "systemd";
    public bool CanControl { get; set; }
    public int Total { get; set; }
    public int Active { get; set; }
    public int Inactive { get; set; }
    public int Failed { get; set; }
    public List<ServiceItem> List { get; set; } = [];
}
