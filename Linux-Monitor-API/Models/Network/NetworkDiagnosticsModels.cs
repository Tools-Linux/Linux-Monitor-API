namespace Linux_Monitor_API.Models.Network;

public class ListeningPortInfo
{
    public string Protocol { get; set; } = "tcp";
    public string LocalAddress { get; set; } = "0.0.0.0";
    public int Port { get; set; }
    public string State { get; set; } = "LISTEN";
    public string Process { get; set; } = "-";
    public int? Pid { get; set; }
}

public class GatewayInfo
{
    public string? Gateway { get; set; }
    public string? Interface { get; set; }
}

public class PingResult
{
    public string Target { get; set; } = "";
    public string? ResolvedIp { get; set; }
    public bool Success { get; set; }
    public double? LatencyMs { get; set; }
    public string Method { get; set; } = "icmp";
    public string Timestamp { get; set; } = "";
    public string? Error { get; set; }
}

public class DdosStatus
{
    public bool Detected { get; set; }
    public string Level { get; set; } = "normal";
    public double RxMbps { get; set; }
    public double TxMbps { get; set; }
    public int SynRecvConnections { get; set; }
    public double RxThresholdMbps { get; set; }
    public int SynThreshold { get; set; }
    public string Summary { get; set; } = "Aucune anomalie réseau significative détectée.";
}
