using Linux_Monitor_API.Services.Accounts;
using Microsoft.AspNetCore.Mvc;

namespace Linux_Monitor_API.Controllers.Accounts;

[ApiController]
[Route("api/accounts")]
public class AccountsController : ControllerBase
{
    private readonly AccountsServices _accountsServices;

    public AccountsController(AccountsServices accountsServices) => _accountsServices = accountsServices;

    [HttpGet]
    public IActionResult Get()
    {
        var accounts = _accountsServices.GetAccounts().Select(a => new
        {
            username = a.Username,
            uid = a.Uid,
            home = a.Home,
            shell = a.Shell,
            isSystem = a.IsSystem
        });

        return Ok(new { accounts });
    }

    [HttpGet("{username}/logs")]
    [HttpGet("{username}/commands")]
    public async Task<IActionResult> GetLogs(string username, [FromQuery] int count = 200)
    {
        var account = _accountsServices.FindAccount(username);
        if (account == null)
            return NotFound(new { ok = false, message = "Compte introuvable." });

        return Ok(await _accountsServices.GetCommands(account, count));
    }
}
