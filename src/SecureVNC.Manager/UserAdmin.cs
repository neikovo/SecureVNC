using SecureVNC.Shared.Central;
using SecureVNC.Shared.Hosting;
using SecureVNC.Shared.Security;

namespace SecureVNC.Manager;

/// <summary>Where the user list of the window lives: this computer's file, or the auth server.</summary>
internal interface IUserAdmin
{
    IReadOnlyList<AuthUserInfo> List();
    void Add(string name, string password, byte[] secret, long step);
    void SetPassword(string name, string password);
    void SetSecret(string name, byte[] secret, long step);
    void Remove(string name);
}

/// <summary>Users of this computer. Every change re-reads the file under its lock, so nothing saved meanwhile is undone.</summary>
internal sealed class LocalUserAdmin : IUserAdmin
{
    public IReadOnlyList<AuthUserInfo> List() => UserStore.Load().Users.Select(u => new AuthUserInfo(u.Name, u.CreatedUtc)).ToList();

    private static UserRecord Find(UserStore store, string name) =>
        store.Find(name) ?? throw new InvalidOperationException($"User '{name}' no longer exists.");

    public void Add(string name, string password, byte[] secret, long step)
    {
        var record = UserStore.CreateRecord(name, password, secret, step);
        UserStore.Update(s =>
        {
            if (s.Find(name) is not null) throw new InvalidOperationException($"User '{name}' already exists.");
            s.Users.Add(record);
        });
    }

    public void SetPassword(string name, string password)
    {
        var hash = PasswordHasher.Hash(password);
        UserStore.Update(s => Find(s, name).PasswordHash = hash);
    }

    public void SetSecret(string name, byte[] secret, long step)
    {
        var stored = Convert.ToBase64String(Dpapi.Protect(secret));
        UserStore.Update(s =>
        {
            var u = Find(s, name);
            (u.TotpSecret, u.LastTotpStep) = (stored, step);
        });
    }

    public void Remove(string name) => UserStore.Update(s => s.Users.Remove(Find(s, name)));
}

/// <summary>
/// The Auth Console's logged-in connection to the auth service. The console never opens the data file itself: the
/// service checks and makes every change.
/// </summary>
internal sealed class AuthConnection(string session) : IUserAdmin
{
    public AuthPipeResponse Send(string op, Action<AuthPipeRequest>? fill = null)
    {
        var request = new AuthPipeRequest { Op = op, Session = session };
        fill?.Invoke(request);
        var response = AuthPipe.Send(request, 10_000);
        return response.Ok ? response : throw new InvalidOperationException(response.Error ?? "The auth server refused.");
    }

    public IReadOnlyList<AuthUserInfo> List() => Send("list").Users ?? [];

    public void Add(string name, string password, byte[] secret, long step) => Send("adduser", r =>
        (r.User, r.Password, r.Secret, r.Step) = (name, password, Convert.ToBase64String(secret), step));

    public void SetPassword(string name, string password) => Send("setpassword", r => (r.User, r.Password) = (name, password));

    public void SetSecret(string name, byte[] secret, long step) => Send("setsecret", r =>
        (r.User, r.Secret, r.Step) = (name, Convert.ToBase64String(secret), step));

    public void Remove(string name) => Send("removeuser", r => r.User = name);
}
