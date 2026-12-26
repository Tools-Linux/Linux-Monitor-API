using System.Net;

namespace Linux_Monitor_API.Services.Setup;

/// <summary>
/// Page autonome affichée à la place du Dashboard tant qu'aucun mot de passe n'existe.
/// Elle demande le code d'installation, sans JavaScript ni fichier externe.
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
                  <label>Mot de passe (8 caractères minimum)
                    <input name="password" type="password" minlength="8" autocomplete="new-password" required>
                  </label>
                  <label>Confirmez le mot de passe
                    <input name="passwordConfirm" type="password" minlength="8" autocomplete="new-password" required>
                  </label>
            """;

        return $$"""
            <!doctype html>
            <html lang="fr">
            <head>
              <meta charset="utf-8">
              <meta name="viewport" content="width=device-width, initial-scale=1">
              <meta name="robots" content="noindex, nofollow">
              <title>{{title}} — Linux-Monitor</title>
              <style>
                :root { color-scheme: dark; font-family: Inter, ui-sans-serif, system-ui, sans-serif; background: #070b14; color: #e5e7eb; }
                * { box-sizing: border-box; }
                body { min-height: 100vh; margin: 0; display: grid; place-items: center; padding: 24px; }
                main { width: min(100%, 460px); padding: 36px; border: 1px solid #1c2740; border-radius: 20px; background: #0b1220; }
                h1 { margin: 0 0 12px; color: #fff; font-size: 26px; letter-spacing: -.02em; }
                p { margin: 0 0 14px; color: #a3adc4; font-size: 15px; line-height: 1.6; }
                code { display: block; margin-bottom: 24px; padding: 12px 14px; border: 1px solid #27334f; border-radius: 10px; background: #070b14; color: #e5e7eb; font: 13px/1.5 ui-monospace, monospace; overflow-wrap: anywhere; user-select: all; }
                label { display: block; margin-bottom: 16px; color: #cbd5e1; font-size: 14px; }
                input { display: block; width: 100%; margin-top: 6px; padding: 11px 12px; border: 1px solid #3a4866; border-radius: 10px; background: #070b14; color: #fff; font: 16px/1.4 inherit; font-family: inherit; }
                button { width: 100%; margin-top: 4px; padding: 12px; border: 0; border-radius: 10px; background: #34d399; color: #052e1f; font: 600 15px/1.4 inherit; font-family: inherit; cursor: pointer; }
                input:focus-visible, button:focus-visible { outline: 2px solid #6ee7b7; outline-offset: 2px; }
                .error { padding: 10px 12px; border-radius: 10px; background: #7f1d1d; color: #fee2e2; }
              </style>
            </head>
            <body>
              <main>
                <h1>{{title}}</h1>
                <p>{{intro}}</p>
                <p>Pour prouver que vous avez accès au serveur, lancez-y cette commande et recopiez le code affiché :</p>
                <code>{{WebUtility.HtmlEncode(showCommand)}}</code>
                {{errorBlock}}
                <form method="post" action="/api/setup/unlock">
                  <label>Code d'installation
                    <input name="code" placeholder="XXXX-XXXX-XXXX" autocomplete="off" autocapitalize="characters" spellcheck="false" required autofocus>
                  </label>
            {{accountFields}}
                  <button type="submit">{{(createAccount ? "Créer le mot de passe" : "Ouvrir l'assistant")}}</button>
                </form>
              </main>
            </body>
            </html>
            """;
    }
}
