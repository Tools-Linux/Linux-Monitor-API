using System.Net;
using System.Text;

namespace Linux_Monitor_API.Services.Setup;

/// <summary>
/// Page autonome affichée à la place du Dashboard tant qu'aucun mot de passe n'existe.
/// Elle demande le code d'installation, sans JavaScript ni fichier externe,
/// alignée sur le design AccessCard du Dashboard.
/// </summary>
public static class SetupGatePage
{
    /// <param name="createAccount">
    /// Vrai pour un panel déjà configuré mais sans mot de passe : la page crée alors directement
    /// le compte, car repasser par l'assistant écraserait la configuration Discord existante.
    /// </param>
    public static Task WriteAsync(
        HttpContext context,
        SetupCodeService setupCode,
        bool createAccount,
        int statusCode = StatusCodes.Status403Forbidden,
        string? error = null,
        string? username = null)
    {
        setupCode.GetOrCreate(); // la page demande de lire ce fichier : il doit exister

        var response = context.Response;
        response.StatusCode = statusCode;
        response.ContentType = "text/html; charset=utf-8";
        response.Headers.CacheControl = "no-store";
        response.Headers.ContentSecurityPolicy =
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
        return response.WriteAsync(Render(setupCode.ShowCommand, createAccount, error, username));
    }

    private static string BuildSkylineBars()
    {
        var sb = new StringBuilder();
        for (var i = 0; i < 48; i++)
        {
            var h = (int)Math.Round(44 + 24 * Math.Sin(i * 0.31 + 0.6) + 15 * Math.Sin(i * 0.83 + 2) + 9 * Math.Sin(i * 2.1));
            sb.Append($"<div class=\"bar\" style=\"height:{h}%\"></div>");
        }
        return sb.ToString();
    }

    private static string Render(string showCommand, bool createAccount, string? error, string? username)
    {
        var title = createAccount ? "Créez votre mot de passe" : "Code d'installation";
        var intro = createAccount
            ? "La connexion au panel est maintenant obligatoire. Vos réglages sont conservés."
            : "Ce panel n'a pas encore de mot de passe.";
        var errorBlock = error == null ? "" : $"<p class=\"error\" role=\"alert\">{WebUtility.HtmlEncode(error)}</p>";
        var accountFields = !createAccount ? "" : $"""
                  <label>Nom d'utilisateur
                    <input name="username" value="{WebUtility.HtmlEncode(username ?? "admin")}" minlength="2" maxlength="64" autocomplete="username" required>
                  </label>
                  <label>Mot de passe
                    <span class="hint">8 caractères au minimum</span>
                    <input name="password" type="password" minlength="8" autocomplete="new-password" required>
                  </label>
                  <label>Confirmez le mot de passe
                    <input name="passwordConfirm" type="password" minlength="8" autocomplete="new-password" required>
                  </label>
            """;

        var skyline = BuildSkylineBars();

        return $$"""
            <!doctype html>
            <html lang="fr">
            <head>
              <meta charset="utf-8">
              <meta name="viewport" content="width=device-width, initial-scale=1">
              <meta name="robots" content="noindex, nofollow">
              <title>{{title}} — Linux-Monitor</title>
              <style>
                :root {
                  color-scheme: dark;
                  --plane: #0b0c0e;
                  --well: #0d0e10;
                  --sheet: #131417;
                  --line: #24262b;
                  --line-strong: #383b42;
                  --fg: #f2f3f5;
                  --fg-2: #abafb9;
                  --fg-3: #888d98;
                  --crit-bg: rgba(242, 84, 91, .14);
                  --crit-bd: rgba(242, 84, 91, .4);
                  --crit-ink: #ff9ea2;
                }
                * { box-sizing: border-box; }
                html, body { height: 100%; margin: 0; }
                body {
                  position: relative;
                  isolation: isolate;
                  min-height: 100dvh;
                  display: flex;
                  flex-direction: column;
                  align-items: center;
                  justify-content: center;
                  padding: 40px 16px;
                  background: var(--plane);
                  color: var(--fg);
                  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
                  -webkit-font-smoothing: antialiased;
                  overflow-x: hidden;
                }
                .skyline {
                  position: fixed;
                  inset: auto 0 0 0;
                  z-index: -1;
                  height: 44vh;
                  display: flex;
                  align-items: flex-end;
                  gap: 6px;
                  padding: 0 6px;
                  pointer-events: none;
                  opacity: .75;
                }
                .bar {
                  flex: 1;
                  min-width: 0;
                  background: repeating-linear-gradient(to top, var(--line) 0 4px, transparent 4px 7px);
                }
                main {
                  width: 100%;
                  max-width: 25rem;
                  border: 1px solid var(--line-strong);
                  border-radius: 16px;
                  background: var(--sheet);
                  box-shadow: 0 24px 60px rgba(0, 0, 0, .55);
                  overflow: hidden;
                }
                .body { padding: 28px 30px 26px; }
                .brand {
                  display: inline-flex;
                  align-items: center;
                  gap: 10px;
                  font-weight: 600;
                  font-size: 14px;
                  color: var(--fg);
                  letter-spacing: -.01em;
                }
                .badge {
                  width: 34px;
                  height: 34px;
                  border-radius: 10px;
                  border: 1px solid var(--line-strong);
                  background: var(--well);
                  display: grid;
                  place-items: center;
                  color: #ff8c00;
                  font-weight: 700;
                  font-size: 15px;
                  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
                }
                h1 {
                  margin: 18px 0 6px;
                  font-size: 24px;
                  font-weight: 600;
                  letter-spacing: -.02em;
                  line-height: 1.2;
                }
                .sub {
                  margin: 0 0 22px;
                  color: var(--fg-2);
                  font-size: 15px;
                  line-height: 1.5;
                }
                .desc {
                  margin: 0 0 10px;
                  color: var(--fg-2);
                  font-size: 14px;
                  line-height: 1.5;
                }
                code {
                  display: block;
                  margin: 0 0 22px;
                  padding: 12px 14px;
                  border: 1px solid var(--line);
                  border-radius: 10px;
                  background: var(--well);
                  color: var(--fg);
                  font: 13px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
                  overflow-wrap: anywhere;
                  user-select: all;
                }
                form { display: flex; flex-direction: column; gap: 16px; }
                label {
                  display: block;
                  color: var(--fg);
                  font-size: 14px;
                  font-weight: 500;
                }
                .hint {
                  display: block;
                  margin-top: 2px;
                  color: var(--fg-3);
                  font-size: 12px;
                  font-weight: 400;
                }
                input {
                  display: block;
                  width: 100%;
                  height: 38px;
                  margin-top: 6px;
                  padding: 0 12px;
                  border: 1px solid var(--line-strong);
                  border-radius: 8px;
                  background: var(--well);
                  color: var(--fg);
                  font: 15px/1.4 inherit;
                  transition: border-color .15s ease;
                }
                input[name="code"] {
                  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
                  letter-spacing: .04em;
                }
                input:hover { border-color: rgba(136, 141, 152, .65); }
                input:focus-visible {
                  outline: none;
                  border-color: var(--fg-2);
                  box-shadow: 0 0 0 2px rgba(242, 243, 245, .15);
                }
                button {
                  width: 100%;
                  height: 40px;
                  margin-top: 4px;
                  border: 0;
                  border-radius: 8px;
                  background: var(--fg);
                  color: var(--plane);
                  font: 600 14px/1 inherit;
                  cursor: pointer;
                  transition: opacity .15s ease;
                }
                button:hover { opacity: .9; }
                button:focus-visible { outline: 2px solid var(--fg); outline-offset: 2px; }
                .error {
                  margin: 0 0 16px;
                  padding: 10px 12px;
                  border: 1px solid var(--crit-bd);
                  border-radius: 8px;
                  background: var(--crit-bg);
                  color: var(--crit-ink);
                  font-size: 13px;
                  line-height: 1.45;
                }
                footer {
                  border-top: 1px solid var(--line);
                  padding: 12px 30px;
                  color: var(--fg-3);
                  font-size: 12px;
                }
                footer a { color: inherit; text-decoration: none; }
                footer a:hover { color: var(--fg-2); text-decoration: underline; }
              </style>
            </head>
            <body>
              <div class="skyline" aria-hidden="true">{{skyline}}</div>
              <main>
                <div class="body">
                  <div class="brand">
                    <span class="badge">TL</span>
                    <span>Linux-Monitor</span>
                  </div>
                  <h1>{{title}}</h1>
                  <p class="sub">{{intro}}</p>
                  <p class="desc">Lancez cette commande sur le serveur, puis recopiez le code affiché :</p>
                  <code>{{WebUtility.HtmlEncode(showCommand)}}</code>
                  {{errorBlock}}
                  <form method="post" action="/api/setup/unlock">
                    <label>Code d'installation
                      <input name="code" placeholder="XXXX-XXXX-XXXX" autocomplete="off" autocapitalize="characters" spellcheck="false" required autofocus>
                    </label>
            {{accountFields}}
                    <button type="submit">{{(createAccount ? "Créer le mot de passe" : "Ouvrir l'assistant")}}</button>
                  </form>
                </div>
                <footer><a href="https://github.com/Tools-Linux" target="_blank" rel="noreferrer">© 2026 Tools-Linux</a> · Licence MIT · Accès protégé par code d'installation</footer>
              </main>
            </body>
            </html>
            """;
    }
}
