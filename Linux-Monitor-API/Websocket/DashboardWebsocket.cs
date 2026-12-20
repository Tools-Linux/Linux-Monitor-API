using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using Linux_Monitor_API.Services.CPU;
using Linux_Monitor_API.Services.Disk;
using Linux_Monitor_API.Services.Information;
using Linux_Monitor_API.Services.Memory;
using Linux_Monitor_API.Services.Network;
using Linux_Monitor_API.Services.Processes;

namespace Linux_Monitor_API.Websocket;

public class DashboardWebSocket : BackgroundService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly MemoryServices _memoryService;
    private readonly CpuServices _cpuServices;
    private readonly DiskServices _diskServices;
    private readonly InformationServices _informationServices;
    private readonly NetworkServices _networkServices;
    private readonly ProcessesServices _processesServices;

    private readonly ConcurrentDictionary<Guid, ClientConnection> _clients = new();
    private volatile byte[]? _latestPayload;

    public DashboardWebSocket(
        MemoryServices memoryService,
        CpuServices cpuServices,
        DiskServices diskServices,
        InformationServices informationServices,
        NetworkServices networkServices,
        ProcessesServices processesServices)
    {
        _memoryService = memoryService;
        _cpuServices = cpuServices;
        _diskServices = diskServices;
        _informationServices = informationServices;
        _networkServices = networkServices;
        _processesServices = processesServices;
    }

    public async Task HandleAsync(WebSocket socket, CancellationToken cancellationToken)
    {
        var id = Guid.NewGuid();
        var client = new ClientConnection(socket);
        _clients[id] = client;

        try
        {
            // Send latest snapshot immediately on connect
            var payload = _latestPayload ?? await BuildPayloadBytesAsync();
            _latestPayload = payload;
            await SendToClientAsync(client, payload, cancellationToken);

            // Wait for client close frame
            var buffer = new byte[1024];
            while (socket.State == WebSocketState.Open && !cancellationToken.IsCancellationRequested)
            {
                var result = await socket.ReceiveAsync(buffer, cancellationToken);
                if (result.MessageType == WebSocketMessageType.Close)
                {
                    await socket.CloseAsync(
                        WebSocketCloseStatus.NormalClosure,
                        "Closed by client",
                        CancellationToken.None);
                    break;
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (WebSocketException) { }
        finally
        {
            _clients.TryRemove(id, out _);
            client.Dispose();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (!_clients.IsEmpty)
                {
                    var payload = await BuildPayloadBytesAsync();
                    _latestPayload = payload;

                    var tasks = _clients.Values.Select(c => SendToClientAsync(c, payload, stoppingToken));
                    await Task.WhenAll(tasks);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"DashboardWS error: {ex.Message}");
            }

            try
            {
                await Task.Delay(1500, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task<byte[]> BuildPayloadBytesAsync()
    {
        var memoryTask = _memoryService.GetAsync();
        var cpuTask = _cpuServices.Get();
        var diskTask = _diskServices.Get();
        var infoTask = _informationServices.Get();
        var networkTask = _networkServices.GetNetworkAsync();
        var processesTask = _processesServices.GetAsync(40);

        await Task.WhenAll(memoryTask, cpuTask, diskTask, infoTask, networkTask, processesTask);

        var json = JsonSerializer.Serialize(new
        {
            type = "dashboard",
            timestamp = DateTimeOffset.UtcNow.ToString("O"),
            memory = memoryTask.Result,
            cpu = cpuTask.Result,
            disk = diskTask.Result,
            information = infoTask.Result,
            network = networkTask.Result,
            processes = processesTask.Result
        }, JsonOptions);

        return Encoding.UTF8.GetBytes(json);
    }

    private static async Task SendToClientAsync(ClientConnection client, byte[] buffer, CancellationToken ct)
    {
        if (client.Socket.State != WebSocketState.Open) return;

        await client.SendLock.WaitAsync(ct);
        try
        {
            if (client.Socket.State == WebSocketState.Open)
            {
                await client.Socket.SendAsync(buffer, WebSocketMessageType.Text, true, ct);
            }
        }
        catch { }
        finally
        {
            client.SendLock.Release();
        }
    }

    private sealed class ClientConnection(WebSocket socket) : IDisposable
    {
        public WebSocket Socket { get; } = socket;
        public SemaphoreSlim SendLock { get; } = new(1, 1);
        public void Dispose() => SendLock.Dispose();
    }
}
