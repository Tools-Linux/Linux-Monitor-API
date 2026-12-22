using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Linux_Monitor_API.Models.Alerts;
using Linux_Monitor_API.Services.Accounts;
using Linux_Monitor_API.Services.Audit;

namespace Linux_Monitor_API.Services.Alerts;

/// <summary>
/// Surveille en continu les nouvelles commandes exécutées par les comptes Linux
/// (bash/zsh/fish + sudo), journalise dans l'audit et envoie un embed Discord
/// en cas de correspondance avec une règle sensible (secrets masqués, anti-ReDoS).
/// </summary>
public class SensitiveCommandMonitorService : BackgroundService
{
    private readonly AccountsServices _accounts;
    private readonly DiscordAlertService _alerts;
    private readonly AuditService _audit;

    // Clé = username, Valeur = empreintes déjà connues (pour ne jamais alerter l'historique d'avant démarrage)
    private readonly ConcurrentDictionary<string, HashSet<string>> _seenByAccount = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recentAlertThrottle = new(StringComparer.Ordinal);

    public SensitiveCommandMonitorService(
        AccountsServices accounts,
        DiscordAlertService alerts,
        AuditService audit)
    {
        _accounts = accounts;
        _alerts = alerts;
        _audit = audit;
    }

    public static SensitiveCommandRule? MatchCommand(string command, SensitiveCommandsConfig config)
    {
        if (string.IsNullOrWhiteSpace(command) || config.Rules == null) return null;

        foreach (var rule in config.Rules)
        {
            if (!rule.Enabled || string.IsNullOrWhiteSpace(rule.Pattern)) continue;

            try
            {
                if (rule.IsRegex)
                {
                    if (Regex.IsMatch(command, rule.Pattern, RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))
                        return rule;
                }
                else
                {
                    if (command.Contains(rule.Pattern, StringComparison.OrdinalIgnoreCase))
                        return rule;
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // Protection anti-ReDoS : on ignore la règle lente sans bloquer le serveur
            }
            catch { }
        }

        return null;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Snapshot initial silencieux pour ignorer l'historique préexistant
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
            await ScanAccountsAsync(initialBaseline: true, stoppingToken);
        }
        catch (OperationCanceledException) { return; }
        catch (Exception ex) { Console.WriteLine($"SensitiveCommandMonitorService baseline error: {ex.Message}"); }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
                await ScanAccountsAsync(initialBaseline: false, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"SensitiveCommandMonitorService error: {ex.Message}");
            }
        }
    }

    private async Task ScanAccountsAsync(bool initialBaseline, CancellationToken ct)
    {
        var cfg = _alerts.GetConfig();
        if (!initialBaseline && !cfg.SensitiveCommands.Enabled) return;

        var allAccounts = _accounts.GetAccounts();
        var targets = allAccounts
            .Where(a => !a.IsSystem || a.Uid == 0)
            .Where(a => cfg.SensitiveCommands.MonitorAllAccounts ||
                        cfg.SensitiveCommands.Accounts.Count == 0 ||
                        cfg.SensitiveCommands.Accounts.Contains(a.Username, StringComparer.Ordinal))
            .ToList();

        foreach (var account in targets)
        {
            ct.ThrowIfCancellationRequested();

            var records = await _accounts.GetCommandRecordsAsync(account, 80);
            var seen = _seenByAccount.GetOrAdd(account.Username, _ => new HashSet<string>(StringComparer.Ordinal));

            if (initialBaseline || seen.Count == 0)
            {
                foreach (var rec in records)
                    seen.Add(BuildFingerprint(rec));
                continue;
            }

            foreach (var rec in records)
            {
                var fp = BuildFingerprint(rec);
                if (!seen.Add(fp)) continue;

                // Garde-fou mémoire
                if (seen.Count > 500)
                {
                    seen.Clear();
                    foreach (var r in records) seen.Add(BuildFingerprint(r));
                }

                var matched = MatchCommand(rec.Command, cfg.SensitiveCommands);
                if (matched == null) continue;

                var throttleKey = $"{account.Username}|{matched.Id}|{rec.Command}";
                var now = DateTimeOffset.UtcNow;
                if (_recentAlertThrottle.TryGetValue(throttleKey, out var last) && (now - last) < TimeSpan.FromSeconds(30))
                    continue;
                _recentAlertThrottle[throttleKey] = now;

                var redacted = AuditService.RedactSecrets(rec.Command);

                _audit.Log(
                    "security",
                    matched.Severity.Equals("critical", StringComparison.OrdinalIgnoreCase) ? "critical" : "warn",
                    "sensitive_command",
                    account.Username,
                    "local",
                    $"[{matched.Category}] Règle « {matched.Name} » ({rec.Source}) : {redacted}",
                    success: true);

                if (DiscordAlertService.IsValidDiscordWebhookUrl(cfg.DiscordWebhookUrl))
                {
                    await _alerts.SendSensitiveCommandEmbedAsync(account.Username, rec.Source, redacted, matched, ct);
                }
            }
        }
    }

    private static string BuildFingerprint(AccountCommandRecord rec)
    {
        return $"{rec.Source}|{rec.Time?.ToUnixTimeSeconds() ?? 0}|{rec.Order}|{rec.Command}";
    }
}
