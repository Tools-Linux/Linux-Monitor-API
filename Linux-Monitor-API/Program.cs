using System.Text.Json;
using Linux_Monitor_API.Services.Alerts;
using Linux_Monitor_API.Services.CPU;
using Linux_Monitor_API.Services.Disk;
using Linux_Monitor_API.Services.Information;
using Linux_Monitor_API.Services.Logs;
using Linux_Monitor_API.Services.Memory;
using Linux_Monitor_API.Services.Network;
using Linux_Monitor_API.Services.Processes;
using Linux_Monitor_API.Services.Services;
using Linux_Monitor_API.Websocket;
using Microsoft.Extensions.FileProviders;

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
            policy.SetIsOriginAllowed(_ => true)
                .AllowAnyHeader()
                .AllowAnyMethod()
                .AllowCredentials();
        }
    });
});

builder.Services.AddSingleton<CpuServices>();
builder.Services.AddSingleton<MemoryServices>();
builder.Services.AddSingleton<DiskServices>();
builder.Services.AddSingleton<NetworkServices>();
builder.Services.AddSingleton<InformationServices>();
builder.Services.AddSingleton<LogsServices>();
builder.Services.AddSingleton<ServicesManager>();
builder.Services.AddSingleton<ProcessesServices>();

builder.Services.AddSingleton<DashboardWebSocket>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<DashboardWebSocket>());

builder.Services.AddSingleton<LogsWebsocket>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<LogsWebsocket>());

builder.Services.AddSingleton<ServiceWebsocket>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ServiceWebsocket>());

builder.Services.AddSingleton<DiscordAlertService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<DiscordAlertService>());

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();

app.UseSwagger();
app.UseSwaggerUI();

app.UseRouting();
app.UseCors("Frontend");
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
    app.UseStaticFiles(new StaticFileOptions { FileProvider = fileProvider });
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

            context.Response.ContentType = "text/html; charset=utf-8";
            await context.Response.SendFileAsync(indexFile);
        });
    }
}

app.Run();
