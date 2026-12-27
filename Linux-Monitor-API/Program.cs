using System.Text.Json;
using Linux_Monitor_API.Services.Alerts;
using Linux_Monitor_API.Services.Audit;
using Linux_Monitor_API.Services.Auth;
using Linux_Monitor_API.Services.CPU;
using Linux_Monitor_API.Services.Database;
using Linux_Monitor_API.Services.Disk;
using Linux_Monitor_API.Services.History;
using Linux_Monitor_API.Services.Information;
using Linux_Monitor_API.Services.Maintenance;
using Linux_Monitor_API.Services.Logs;
using Linux_Monitor_API.Services.Accounts;
using Linux_Monitor_API.Services.Memory;
using Linux_Monitor_API.Services.Modules;
using Linux_Monitor_API.Services.Network;
using Linux_Monitor_API.Services.Nodes;
using Linux_Monitor_API.Services.Power;
using Linux_Monitor_API.Services.Processes;
using Linux_Monitor_API.Services.Services;
using Linux_Monitor_API.Services.Setup;
using Linux_Monitor_API.Services.SystemUpdates;
using Linux_Monitor_API.Services.Version;
using Linux_Monitor_API.Websocket;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.FileProviders;

// Support SSH CLI check: dotnet Linux-Monitor-API.dll --version
if (args.Any(a => a is "--version" or "-v" or "version"))
{
    var verSvc = new VersionService();
    var info = await verSvc.GetVersionInfoAsync(forceRefresh: true);
    Console.WriteLine($"Linux-Monitor API       : {info.Api.Current} (dernière: {info.Api.Latest ?? "inconnue"}{(info.Api.UpdateAvailable ? " — MISE À JOUR DISPONIBLE" : " — à jour")})");
    Console.WriteLine($"Linux-Monitor Dashboard : {info.Dashboard.Current} (dernière: {info.Dashboard.Latest ?? "inconnue"}{(info.Dashboard.UpdateAvailable ? " — MISE À JOUR DISPONIBLE" : " — à jour")})");
    return;
}

var builder = WebApplication.CreateBuilder(args);

var port = Environment.GetEnvironmentVariable("PORT") ?? "5000";
builder.WebHost.UseUrls($"http://0.0.0.0:{port}");

builder.Services.AddControllers().AddJsonOptions(options =>
{
    options.JsonSerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
});

builder.Services.AddCors(options =>
{
    options.AddPolicy("Frontend", policy =>
    {
        var originsEnv = Environment.GetEnvironmentVariable("CORS_ORIGINS");
        if (!string.IsNullOrWhiteSpace(originsEnv))
        {
            var origins = originsEnv
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            policy.WithOrigins(origins)
                .AllowAnyHeader()
                .AllowAnyMethod()
                .AllowCredentials();
        }
        else
        {
            // Restrict cross-origin credentialed requests to local dev origins by default
            // (same-origin deployments work without needing wildcard CORS)
            policy.WithOrigins(
                    "http://localhost:5173",
                    "http://127.0.0.1:5173")
                .AllowAnyHeader()
                .AllowAnyMethod()
                .AllowCredentials();
        }
    });
});

builder.Services.AddSingleton<SqliteDb>();
builder.Services.AddSingleton<AuditService>();
builder.Services.AddSingleton<CpuServices>();
builder.Services.AddSingleton<MemoryServices>();
builder.Services.AddSingleton<DiskServices>();
builder.Services.AddSingleton<NetworkServices>();
builder.Services.AddSingleton<InformationServices>();
builder.Services.AddSingleton<LogsServices>();
builder.Services.AddSingleton<AccountsServices>();
builder.Services.AddSingleton<AccountCommandsWebsocket>();
builder.Services.AddSingleton<ServicesManager>();
builder.Services.AddSingleton<ProcessesServices>();
builder.Services.AddSingleton<ModulesService>();
builder.Services.AddSingleton<BackupRestoreService>();
builder.Services.AddSingleton<UpdateSchedulerModuleService>();
builder.Services.AddSingleton<DockerMonitorService>();
builder.Services.AddSingleton<SpeedtestModuleService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<SpeedtestModuleService>());
builder.Services.AddSingleton<VersionService>();
builder.Services.AddSingleton<SelfUpdateService>();
builder.Services.AddSingleton<AuthService>();
builder.Services.AddSingleton<SystemUpdatesService>();
builder.Services.AddSingleton<MaintenanceService>();

builder.Services.AddSingleton<MetricsHistoryService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<MetricsHistoryService>());

builder.Services.AddSingleton<DashboardWebSocket>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<DashboardWebSocket>());

builder.Services.AddSingleton<LogsWebsocket>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<LogsWebsocket>());

builder.Services.AddSingleton<ServiceWebsocket>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ServiceWebsocket>());

builder.Services.AddSingleton<DiscordAlertService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<DiscordAlertService>());

builder.Services.AddSingleton<SetupService>();
builder.Services.AddSingleton<SetupCodeService>();
builder.Services.AddSingleton<PowerService>();
builder.Services.AddSingleton<NodesService>();
builder.Services.AddHostedService<NodeHealthMonitorService>();
builder.Services.AddHostedService<SensitiveCommandMonitorService>();

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();

// Créé avant l'ouverture du port : install.sh peut afficher le code dès que l'API répond
var setupCode = app.Services.GetRequiredService<SetupCodeService>();
if (app.Services.GetRequiredService<AuthService>().IsEnabled)
{
    setupCode.Discard();
}
else
{
    setupCode.GetOrCreate();
    Console.WriteLine($"Aucun mot de passe défini : le panel reste bloqué. Code d'installation : {setupCode.ShowCommand}");
}

var enableSwagger = app.Environment.IsDevelopment() ||
                    string.Equals(Environment.GetEnvironmentVariable("ENABLE_SWAGGER"), "true", StringComparison.OrdinalIgnoreCase);
if (enableSwagger)
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

// Seul un proxy de confiance peut annoncer l'IP du client (X-Forwarded-For). Un proxy installé sur ce
// serveur l'est par défaut ; les autres se déclarent dans TRUSTED_PROXIES.
var forwardedHeaders = new ForwardedHeadersOptions
{
    ForwardedHeaders = ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedFor
};
var trustedProxies = (Environment.GetEnvironmentVariable("TRUSTED_PROXIES") ?? "")
    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
foreach (var entry in trustedProxies)
{
    if (System.Net.IPAddress.TryParse(entry, out var proxyIp))
        forwardedHeaders.KnownProxies.Add(proxyIp);
    else if (System.Net.IPNetwork.TryParse(entry, out var proxyNetwork))
        forwardedHeaders.KnownIPNetworks.Add(proxyNetwork);
    else
        Console.Error.WriteLine($"TRUSTED_PROXIES : entrée ignorée, IP ou réseau CIDR attendu : {entry}");
}
if (trustedProxies.Length > 0)
    forwardedHeaders.ForwardLimit = null; // plusieurs proxys à la suite : chacun doit être de confiance
app.UseForwardedHeaders(forwardedHeaders);

// Security response headers
app.Use(async (context, next) =>
{
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    context.Response.Headers["Referrer-Policy"] = "no-referrer";
    context.Response.Headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
    await next();
});

app.UseRouting();
app.UseCors("Frontend");

app.Use(async (context, next) =>
{
    var maintenance = context.RequestServices.GetRequiredService<MaintenanceService>();
    var path = context.Request.Path;
    var isHealthCheck = path.Equals("/api/health", StringComparison.OrdinalIgnoreCase);
    var isVersionCheck = path.Equals("/api/version", StringComparison.OrdinalIgnoreCase) &&
                         HttpMethods.IsGet(context.Request.Method);
    var isMaintenancePage = path.Equals("/maintenance.html", StringComparison.OrdinalIgnoreCase);

    if (!maintenance.IsEnabled || isHealthCheck || isVersionCheck || isMaintenancePage)
    {
        await next();
        return;
    }

    context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
    context.Response.Headers["Retry-After"] = "120";
    context.Response.Headers["Cache-Control"] = "no-cache, no-store, must-revalidate";

    if (!path.StartsWithSegments("/api") && !path.StartsWithSegments("/ws") &&
        maintenance.PagePath is { } pagePath && File.Exists(pagePath))
    {
        context.Response.ContentType = "text/html; charset=utf-8";
        await context.Response.SendFileAsync(pagePath);
        return;
    }

    context.Response.ContentType = "application/json";
    await context.Response.WriteAsync("{\"ok\":false,\"message\":\"Linux-Monitor est en maintenance. Réessayez dans quelques instants.\"}");
});

// Contrôle d'accès. Sans mot de passe, seul l'assistant est accessible, et uniquement avec le code
// d'installation. Ensuite, /api/* et /ws/* exigent une session valide.
app.Use(async (context, next) =>
{
    var path = context.Request.Path;
    var isProtectedRoute = path.StartsWithSegments("/api") || path.StartsWithSegments("/ws");
    var auth = context.RequestServices.GetRequiredService<AuthService>();
    var hasPassword = auth.IsEnabled;
    var setupUnlocked = !hasPassword && setupCode.IsUnlocked(context);

    if (!isProtectedRoute && !hasPassword && !setupUnlocked)
    {
        var setup = context.RequestServices.GetRequiredService<SetupService>();
        await SetupGatePage.WriteAsync(context, setupCode, createAccount: setup.IsCompleted);
        return;
    }

    if (isProtectedRoute)
    {
        var isPublic =
            path.Equals("/api/health", StringComparison.OrdinalIgnoreCase) ||
            (path.Equals("/api/version", StringComparison.OrdinalIgnoreCase) &&
             HttpMethods.IsGet(context.Request.Method)) ||
            path.Equals("/api/auth/status", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/api/auth/login", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/api/auth/logout", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/api/setup/status", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/api/setup/unlock", StringComparison.OrdinalIgnoreCase);

        if (!isPublic)
        {
            var isSetupActionRoute =
                path.Equals("/api/setup/complete", StringComparison.OrdinalIgnoreCase) ||
                path.Equals("/api/setup/skip", StringComparison.OrdinalIgnoreCase) ||
                path.Equals("/api/setup/test-webhook", StringComparison.OrdinalIgnoreCase);

            // Une fois le mot de passe créé, /api/setup/* n'existe plus (404)
            if (hasPassword && isSetupActionRoute)
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            if (!hasPassword && !(isSetupActionRoute && setupUnlocked))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                context.Response.ContentType = "application/json";
                await context.Response.WriteAsync("{\"ok\":false,\"message\":\"Aucun mot de passe n'est encore défini. Ouvrez le panel dans un navigateur et saisissez le code d'installation.\"}");
                return;
            }

            if (hasPassword && !auth.ValidateRequest(context))
            {
                // Autoriser un serveur Master distant via X-Node-Api-Key (hors /api/auth, /api/setup, /api/nodes)
                var nodesSvc = context.RequestServices.GetRequiredService<NodesService>();
                var clientIp = AuditService.GetClientIp(context);
                var providedKey = context.Request.Headers["X-Node-Api-Key"].FirstOrDefault();
                var (keyStatus, keyPerm) = !NodeProxyHandler.IsMasterOnlyPath(path)
                    ? nodesSvc.ValidateIncomingAgentKey(providedKey, context.Request.Method, path, clientIp)
                    : (NodeKeyValidationResult.NoHeader, "readonly");

                if (keyStatus == NodeKeyValidationResult.RateLimited)
                {
                    context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                    context.Response.ContentType = "application/json";
                    await context.Response.WriteAsync("{\"ok\":false,\"message\":\"Trop de tentatives de clé Node API invalides. IP temporairement bloquée (10 min).\"}");
                    return;
                }

                if (keyStatus == NodeKeyValidationResult.IpNotAllowed)
                {
                    context.RequestServices.GetRequiredService<AuditService>().Log(
                        "security",
                        "critical",
                        "IP Master non autorisée (Node Agent)",
                        "node-agent",
                        clientIp,
                        $"Tentative d'accès Node API refusée : IP {clientIp} absente de la liste blanche Master.",
                        false);
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    context.Response.ContentType = "application/json";
                    await context.Response.WriteAsync("{\"ok\":false,\"message\":\"Votre adresse IP n'est pas autorisée à interroger ce node.\"}");
                    return;
                }

                if (keyStatus == NodeKeyValidationResult.ReadOnlyBlocked)
                {
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    context.Response.ContentType = "application/json";
                    await context.Response.WriteAsync("{\"ok\":false,\"message\":\"Mode lecture seule strict actif sur ce node : cet accès sensible ou cette action est bloqué.\"}");
                    return;
                }

                if (keyStatus == NodeKeyValidationResult.Invalid)
                {
                    context.RequestServices.GetRequiredService<AuditService>().Log(
                        "security",
                        "critical",
                        "Clé Node API invalide",
                        "node-agent",
                        clientIp,
                        $"Clé X-Node-Api-Key rejetée depuis {clientIp} sur {path.Value}.",
                        false);
                }

                if (keyStatus != NodeKeyValidationResult.Allowed)
                {
                    context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    context.Response.ContentType = "application/json";
                    await context.Response.WriteAsync("{\"ok\":false,\"message\":\"Authentification requise.\"}");
                    return;
                }

                // Enregistrer la connexion Master active sur ce Node (alerte visible dans Serveurs / Nodes)
                var masterHost = context.Request.Headers["X-Master-Host"].FirstOrDefault();
                if (nodesSvc.RecordMasterConnection(clientIp, masterHost, path.Value ?? "/api", keyPerm))
                {
                    var auditSvc = context.RequestServices.GetRequiredService<AuditService>();
                    auditSvc.Log(
                        "nodes",
                        "info",
                        "Connexion Master établie",
                        NodesService.SanitizeHostLabel(masterHost, clientIp),
                        clientIp,
                        $"Un serveur Master ({NodesService.SanitizeHostLabel(masterHost, clientIp)}) s'est connecté en mode {(keyPerm == "full" ? "Contrôle complet" : "Lecture seule")}.",
                        true);
                }
            }
        }
    }

    // Proxy transparent Master → Node distant uniquement si l'utilisateur est authentifié sur le Master
    var isMasterAuthenticated = (hasPassword && auth.ValidateRequest(context)) || (!hasPassword && setupUnlocked);
    if (isMasterAuthenticated)
    {
        var proxyNodes = context.RequestServices.GetRequiredService<NodesService>();
        if (await NodeProxyHandler.TryProxyAsync(context, proxyNodes))
        {
            return;
        }
    }

    await next();
});

app.UseAuthorization();

app.UseWebSockets(new WebSocketOptions
{
    KeepAliveInterval = TimeSpan.FromSeconds(30)
});

// Optional static hosting for built Dashboard (wwwroot or FRONTEND_DIST_PATH)
var frontendDist = Environment.GetEnvironmentVariable("FRONTEND_DIST_PATH");
if (string.IsNullOrWhiteSpace(frontendDist))
{
    var defaultWwwRoot = Path.Combine(app.Environment.ContentRootPath, "wwwroot");
    if (Directory.Exists(defaultWwwRoot))
        frontendDist = defaultWwwRoot;
}

if (!string.IsNullOrWhiteSpace(frontendDist) && Directory.Exists(frontendDist))
{
    var fullDistPath = Path.GetFullPath(frontendDist);
    var fileProvider = new PhysicalFileProvider(fullDistPath);

    app.UseDefaultFiles(new DefaultFilesOptions { FileProvider = fileProvider });
    app.UseStaticFiles(new StaticFileOptions
    {
        FileProvider = fileProvider,
        OnPrepareResponse = ctx =>
        {
            if (ctx.File.Name.Equals("index.html", StringComparison.OrdinalIgnoreCase))
            {
                ctx.Context.Response.Headers["Cache-Control"] = "no-cache, no-store, must-revalidate";
                ctx.Context.Response.Headers["Pragma"] = "no-cache";
                ctx.Context.Response.Headers["Expires"] = "0";
            }
        }
    });
}

app.Map("/ws/dashboard", async context =>
{
    if (!context.WebSockets.IsWebSocketRequest)
    {
        context.Response.StatusCode = 400;
        return;
    }

    var socket = await context.WebSockets.AcceptWebSocketAsync();
    var dashboard = context.RequestServices.GetRequiredService<DashboardWebSocket>();
    await dashboard.HandleAsync(socket, context.RequestAborted);
});

app.Map("/ws/accounts/{username}/commands", async context =>
{
    if (!context.WebSockets.IsWebSocketRequest)
    {
        context.Response.StatusCode = 400;
        return;
    }

    var username = context.Request.RouteValues["username"]?.ToString() ?? "";
    var account = context.RequestServices.GetRequiredService<AccountsServices>().FindAccount(username);
    if (account == null)
    {
        context.Response.StatusCode = 404;
        return;
    }

    var socket = await context.WebSockets.AcceptWebSocketAsync();
    var commands = context.RequestServices.GetRequiredService<AccountCommandsWebsocket>();
    await commands.HandleAsync(socket, account, context.RequestAborted);
});

app.Map("/ws/logs", async context =>
{
    if (!context.WebSockets.IsWebSocketRequest)
    {
        context.Response.StatusCode = 400;
        return;
    }

    var socket = await context.WebSockets.AcceptWebSocketAsync();
    var logs = context.RequestServices.GetRequiredService<LogsWebsocket>();
    await logs.HandleAsync(socket, context.RequestAborted);
});

app.Map("/ws/services", async context =>
{
    if (!context.WebSockets.IsWebSocketRequest)
    {
        context.Response.StatusCode = 400;
        return;
    }

    var socket = await context.WebSockets.AcceptWebSocketAsync();
    var serviceWs = context.RequestServices.GetRequiredService<ServiceWebsocket>();
    await serviceWs.HandleAsync(socket, context.RequestAborted);
});

app.MapControllers();

// SPA fallback if serving frontend
if (!string.IsNullOrWhiteSpace(frontendDist) && Directory.Exists(frontendDist))
{
    var indexFile = Path.Combine(Path.GetFullPath(frontendDist), "index.html");
    if (File.Exists(indexFile))
    {
        app.MapFallback(async context =>
        {
            if (context.Request.Path.StartsWithSegments("/api") ||
                context.Request.Path.StartsWithSegments("/ws"))
            {
                context.Response.StatusCode = 404;
                return;
            }

            context.Response.Headers["Cache-Control"] = "no-cache, no-store, must-revalidate";
            context.Response.ContentType = "text/html; charset=utf-8";
            await context.Response.SendFileAsync(indexFile);
        });
    }
}

app.Run();
