using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using Linux_Monitor_API.Services.Services;

namespace Linux_Monitor_API.Websocket;

public class ServiceWebsocket : BackgroundService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly ServicesManager _serviceManager;
    private readonly ConcurrentDictionary<Guid, ClientConnection> _clients = new();
    private volatile byte[]? _latestPayload;

    public ServiceWebsocket(ServicesManager serviceManager)
    {
        _serviceManager = serviceManager;
    }

    public async Task HandleAsync(WebSocket socket, CancellationToken cancellationToken)
    {
        var id = Guid.NewGuid();
        var client = new ClientConnection(socket);
        _clients[id] = client;

        try
        {
            var payload = _latestPayload ?? await BuildPayloadBytesAsync();
            _latestPayload = payload;
            await SendToClientAsync(client, payload, cancellationToken);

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
                Console.WriteLine($"ServiceWS error: {ex.Message}");
            }

            try
            {
                await Task.Delay(3000, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task<byte[]> BuildPayloadBytesAsync()
    {
        var snapshot = await _serviceManager.GetServicesSnapshotAsync();
        var json = JsonSerializer.Serialize(new
        {
            type = "services",
            source = snapshot.Source,
            canControl = snapshot.CanControl,
            total = snapshot.Total,
            active = snapshot.Active,
            inactive = snapshot.Inactive,
            failed = snapshot.Failed,
            services = snapshot.List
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
