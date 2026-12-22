using System.Diagnostics;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using Linux_Monitor_API.Services.Accounts;

namespace Linux_Monitor_API.Websocket;

/// <summary>
/// Flux des commandes d'un compte, piloté par les événements (pas de vérification périodique) :
/// - FileSystemWatcher sur les fichiers d'historique du compte et sur /var/log (auth.log, secure) ;
/// - "journalctl -f _COMM=sudo" pour les commandes sudo.
/// Un envoi n'a lieu que si la liste des commandes a réellement changé.
/// </summary>
public class AccountCommandsWebsocket
{
    private const int CommandCount = 200;
    private static readonly TimeSpan Debounce = TimeSpan.FromMilliseconds(400);

    private static readonly string[] HistoryFiles = [".bash_history", ".zsh_history"];
    private static readonly string[] AuthLogFiles = ["auth.log", "secure"];

    private readonly AccountsServices _accounts;

    public AccountCommandsWebsocket(AccountsServices accounts) => _accounts = accounts;

    public async Task HandleAsync(WebSocket socket, AccountInfo account, CancellationToken requestAborted)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(requestAborted);
        var ct = cts.Token;

        var changed = new SemaphoreSlim(0);
        void Notify() { if (changed.CurrentCount == 0) changed.Release(); }

        var watchers = CreateWatchers(account, Notify);
        var journal = StartJournalFollow(Notify, ct);

        try
        {
            var receiveTask = ReceiveUntilClosedAsync(socket, cts);
            string? lastJson = null;

            while (!ct.IsCancellationRequested && socket.State == WebSocketState.Open)
            {
                var payload = await _accounts.GetCommands(account, CommandCount);
                var json = JsonSerializer.Serialize(new { type = "commands", commands = payload });

                if (json != lastJson)
                {
                    lastJson = json;
                    await socket.SendAsync(Encoding.UTF8.GetBytes(json), WebSocketMessageType.Text, true, ct);
                }

                // Attente d'un changement, puis petit délai pour regrouper les écritures successives
                await changed.WaitAsync(ct);
                await Task.Delay(Debounce, ct);
                while (changed.CurrentCount > 0) await changed.WaitAsync(ct);
            }

            await receiveTask;
        }
        catch (OperationCanceledException) { }
        catch (WebSocketException) { }
        finally
        {
            cts.Cancel();
            foreach (var w in watchers) w.Dispose();
            StopProcess(journal);
            changed.Dispose();
        }
    }

    private static async Task ReceiveUntilClosedAsync(WebSocket socket, CancellationTokenSource cts)
    {
        var buffer = new byte[1024];
        try
        {
            while (socket.State == WebSocketState.Open)
            {
                var result = await socket.ReceiveAsync(buffer, cts.Token);
                if (result.MessageType == WebSocketMessageType.Close)
                {
                    await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, "Closed by client", CancellationToken.None);
                    break;
                }
            }
        }
        catch { }
        finally
        {
            cts.Cancel();
        }
    }

    private static List<FileSystemWatcher> CreateWatchers(AccountInfo account, Action notify)
    {
        var watchers = new List<FileSystemWatcher>();

        void Watch(string dir, IEnumerable<string> names)
        {
            if (!Directory.Exists(dir)) return;
            try
            {
                var w = new FileSystemWatcher(dir)
                {
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    IncludeSubdirectories = false
                };
                foreach (var n in names) w.Filters.Add(n);
                w.Changed += (_, _) => notify();
                w.Created += (_, _) => notify();
                w.Deleted += (_, _) => notify();
                w.Renamed += (_, _) => notify();
                w.EnableRaisingEvents = true;
                watchers.Add(w);
            }
            catch { }
        }

        if (!string.IsNullOrWhiteSpace(account.Home))
        {
            Watch(account.Home, HistoryFiles);
            Watch(Path.Combine(account.Home, ".local", "share", "fish"), ["fish_history"]);
        }

        Watch("/var/log", AuthLogFiles);
        return watchers;
    }

    private static Process? StartJournalFollow(Action notify, CancellationToken ct)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "journalctl",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            foreach (var a in new[] { "--follow", "--lines=0", "--no-pager", "--output=cat", "_COMM=sudo" })
                psi.ArgumentList.Add(a);

            var process = Process.Start(psi);
            if (process == null) return null;

            _ = Task.Run(async () =>
            {
                try
                {
                    while (!ct.IsCancellationRequested && await process.StandardOutput.ReadLineAsync(ct) != null)
                        notify();
                }
                catch { }
            }, ct);

            return process;
        }
        catch
        {
            return null;
        }
    }

    private static void StopProcess(Process? process)
    {
        if (process == null) return;
        try
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
        }
        catch { }
        process.Dispose();
    }
}
