namespace Linux_Monitor_API.Models.Network;

public class NetworkInterfaceInfo
{
    public string Name { get; set; } = "";
    public string Ip { get; set; } = "";
    public string Mac { get; set; } = "";
    public string Status { get; set; } = "down";
    public long SpeedMbps { get; set; }
    public double RxMbps { get; set; }
    public double TxMbps { get; set; }
    public ulong RxBytes { get; set; }
    public ulong TxBytes { get; set; }
    public double RxTotalGB { get; set; }
    public double TxTotalGB { get; set; }
}
