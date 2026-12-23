using System.Diagnostics;
using SecureVNC.Shared.Central;
using SecureVNC.Shared.Hosting;

namespace SecureVNC.Manager;

/// <summary>SecureVNC Auth Console (Manager --auth): administrators, joined computers, audit, join key.</summary>
internal sealed class AuthMainForm : ManagerForm
{
    private readonly AuthPaths _paths;
    private readonly AuthConnection _server;
    private readonly Label _connect = new() { AutoSize = true, MaximumSize = new Size(ContentWidth, 0) };
    private readonly TextBox _fingerprint = ReadOnlyBox(2);
    private readonly TextBox _joinKey = ReadOnlyBox(1);
    private readonly UsersPanel _admins;
    private readonly ListView _computers = new() { View = View.Details, FullRowSelect = true, MultiSelect = false, Width = 615, Height = 200, HideSelection = false };
    private readonly ListBox _audit = new() { Width = 615, Height = 220, Font = new Font("Consolas", 8.5f), HorizontalScrollbar = true };
    private readonly CheckBox _approval = new() { Text = "New computers need my approval before they can log anyone in", AutoSize = true };
    private bool _keyShown, _refreshing;
    private readonly Label _vault = new() { AutoSize = true, MaximumSize = new Size(ContentWidth, 0) };

    public AuthMainForm(AuthPaths paths, AuthConnection connection, bool firstRun, string? user)
        : base(user is null ? "SecureVNC Auth Console" : $"SecureVNC Auth Console - {user}", "SecureVNCAuth")
    {
        _paths = paths;
        _server = connection;
        _admins = new UsersPanel(connection);

        var server = Group("Auth server");
        server.Controls.Add(ServiceLabel);
        server.Controls.Add(_vault);
        server.Controls.Add(_connect);
        server.Controls.Add(new Label
        {
            Text = "To add computers: Create installation package... and run it on them - nothing to type. (By hand: SecureVNC Manager on the computer > " +
                   "Join auth server... with this server's address, the CA fingerprint and the join key.)",
            AutoSize = true, MaximumSize = new Size(ContentWidth, 0), Margin = new Padding(3, 8, 3, 2),
        });
        server.Controls.Add(Buttons(("Create installation package...", CreatePackage)));
        server.Controls.Add(new Label { Text = "CA fingerprint:", AutoSize = true, Margin = new Padding(3, 6, 3, 2) });
        server.Controls.Add(_fingerprint);
        server.Controls.Add(new Label { Text = "Join key (secret - anyone with it can join a computer):", AutoSize = true, Margin = new Padding(3, 6, 3, 2) });
        server.Controls.Add(_joinKey);
        server.Controls.Add(Buttons(
            ("Copy fingerprint", () => Clipboard.SetText(_fingerprint.Text)),
            ("Show / hide join key", ToggleKey),
            ("Copy join key", () => Clipboard.SetText(ReadJoinKey())),
            ("New join key...", NewJoinKey)));
        server.Controls.Add(Buttons(
            ("Export CA for clients...", () => ExportCa(_paths.CaCertFile, "SecureVNC-Organization-CA.cer",
                "Import this file once in SecureVNC Client (\"Import...\"): it then trusts every computer joined to this auth server.")),
            ("Lock now", LockNow),
            ("Change master password...", ChangeMasterPassword)));
        server.Controls.Add(Buttons(
            ("Restart service", RestartService),
            ("Open logs", () => Process.Start(new ProcessStartInfo(_paths.LogDir) { UseShellExecute = true }))));

        var tabs = new TabControl { Width = ContentWidth + 10, Height = 370 };
        TabPage Page(string title, params Control[] content)
        {
            var page = new TabPage(title) { Padding = new Padding(8) };
            var flow = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, Dock = DockStyle.Fill, WrapContents = false };
            flow.Controls.AddRange(content);
            page.Controls.Add(flow);
            tabs.TabPages.Add(page);
            return page;
        }
        Page("Administrators", new Label
        {
            Text = "Password + Google Authenticator. Administrators can log in to every joined computer.",
            AutoSize = true, MaximumSize = new Size(ContentWidth, 0),
        }, _admins);

        _computers.Columns.Add("Name", 150);
        _computers.Columns.Add("Address", 115);
        _computers.Columns.Add("Last seen", 130);
        _computers.Columns.Add("Joined", 90);
        _computers.Columns.Add("Status", 110);
        Page("Computers", _approval, _computers, Buttons(
            ("Block", () => SetBlocked(true)),
            ("Approve / allow", () => SetBlocked(false)),
            ("Approve all waiting", ApproveAll),
            ("Allow re-join", AllowRejoin),
            ("Delete", DeleteComputer),
            ("Refresh", RefreshAll)));

        Page("Audit", _audit, Buttons(("Refresh", RefreshAll)));
        Group("Manage").Controls.Add(tabs);

        _approval.CheckedChanged += (_, _) =>
        {
            if (!_refreshing) _server.Send("approval", r => r.Flag = _approval.Checked);
        };
        RefreshAll();
        if (firstRun && _admins.Count == 0)
            Shown += (_, _) => _admins.Dialog(UserDialogMode.Add, null,
                "SecureVNC Auth Server is installed. Add the first administrator: name, password and phone (Google Authenticator). " +
                "Administrators can log in to every computer joined to this server.");
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        ActiveControl = null;
        _fingerprint.SelectionLength = 0;
    }

    private void RefreshAll()
    {
        var config = AuthConfig.Load(_paths);
        _connect.Text = $"Computers connect to: {Environment.MachineName} or {string.Join(", ", NetworkInfo.LanAddresses())}   port {config.Port}";
        _fingerprint.Text = AuthData.CaFingerprint(_paths);
        _joinKey.Text = _keyShown ? ReadJoinKey() : "•••• - •••• - •••• - •••• - •••• - ••••";
        var state = AuthPipe.Status()?.State;
        _vault.Text = state switch
        {
            "unlocked" => "Master password: entered - the auth server is unlocked and serving the network.",
            "locked" => "Master password: NOT entered - the auth server is locked; nobody can log in anywhere.",
            null => "The auth server service is not running.",
            _ => "No master password set.",
        };
        _vault.ForeColor = state == "unlocked" ? Color.DarkGreen : Color.Firebrick;

        _computers.Items.Clear();
        if (state == "unlocked")
        {
            _admins.Reload();
            var list = _server.Send("list");
            _refreshing = true;
            _approval.Checked = list.RequireApproval;
            _refreshing = false;
            foreach (var c in (list.Computers ?? []).OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase))
            {
                bool asks = c.RejoinRequestedUtc > DateTime.UtcNow.AddDays(-7);
                _computers.Items.Add(new ListViewItem([
                    c.Name, c.LastAddress, c.LastSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm"),
                    c.JoinedUtc.ToLocalTime().ToString("yyyy-MM-dd"),
                    c.Revoked ? "BLOCKED" : c.Pending ? "WAITING" : asks ? "RE-JOIN?" : "allowed",
                ]) { Tag = c, ForeColor = c.Revoked ? Color.Firebrick : c.Pending || asks ? Color.DarkOrange : SystemColors.WindowText });
            }
        }

        _audit.Items.Clear();
        foreach (var line in AuthData.RecentAudit(_paths, 300)) _audit.Items.Add(line);
    }

    private string ReadJoinKey() => _server.Send("joinkey").JoinKey!;

    private void LockNow()
    {
        if (MessageBox.Show(this, "Lock the auth server now? Nobody can log in to any computer until the master password is entered again.",
                "SecureVNC", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
        AuthPipe.Send(new AuthPipeRequest { Op = "lock" });
        Application.Exit();   // the console itself needed the unlocked server for its login
    }

    private void ChangeMasterPassword()
    {
        using var dlg = new MasterPasswordDialog(MasterPasswordMode.Change, (oldPassword, newPassword) =>
        {
            _server.Send("changemaster", r => (r.Password, r.NewPassword) = (oldPassword, newPassword));
            return null;
        });
        if (dlg.ShowDialog(this) == DialogResult.OK)
            MessageBox.Show(this, "Master password changed and the data encrypted with a new key. Keep the new password in a safe place.\n\n" +
                                  "Backups made before still open with the OLD password: delete them.", "SecureVNC", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void ToggleKey()
    {
        _keyShown = !_keyShown;
        RefreshAll();
    }

    private void NewJoinKey()
    {
        if (MessageBox.Show(this,
                "Create a new join key? The old one stops working at once: computers already joined keep working, but new " +
                "computers and clones made from an image with the old key cannot join until they get the new one. " +
                "All installation packages stop working too.",
                "SecureVNC", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
        _server.Send("newjoinkey");
        _keyShown = true;
        RefreshAll();
    }

    private ComputerRecord? SelectedComputer()
    {
        if (_computers.SelectedItems.Count == 0)
        {
            MessageBox.Show(this, "Select a computer first.", "SecureVNC", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return null;
        }
        return (ComputerRecord)_computers.SelectedItems[0].Tag!;
    }

    private void SetBlocked(bool blocked)
    {
        if (SelectedComputer() is not { } c) return;
        _server.Send(blocked ? "block" : "allow", r => r.Computer = c.Name);
        RefreshAll();
    }

    private void CreatePackage()
    {
        using var dlg = new DeployDialog(_paths, _server);
        dlg.ShowDialog(this);
        RefreshAll();
    }

    /// <summary>Approves exactly the computers named in the question, not ones that arrive meanwhile.</summary>
    private void ApproveAll()
    {
        RefreshAll();
        var waiting = _computers.Items.Cast<ListViewItem>().Select(i => (ComputerRecord)i.Tag!).Where(c => c.Pending && !c.Revoked).ToList();
        if (waiting.Count == 0)
        {
            MessageBox.Show(this, "No computer waits for approval.", "SecureVNC", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        var names = string.Join("\n", waiting.Take(40).Select(c => $"{c.Name}  ({c.LastAddress})")) + (waiting.Count > 40 ? $"\n... and {waiting.Count - 40} more" : "");
        if (MessageBox.Show(this, $"Approve these {waiting.Count} computers? Do you know all of them?\n\n{names}", "SecureVNC",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        foreach (var c in waiting) _server.Send("allow", r => r.Computer = c.Name);
        RefreshAll();
    }

    private void AllowRejoin()
    {
        if (SelectedComputer() is not { } c) return;
        var asked = c.RejoinRequestedUtc == default
            ? "Nobody has asked to re-join under this name yet."
            : $"Asked {c.RejoinRequestedUtc.ToLocalTime():yyyy-MM-dd HH:mm} from {c.RejoinRequestedFrom}.";
        if (MessageBox.Show(this,
                $"Let a computer join again as {c.Name} within the next 15 minutes?\n\n{asked}\n\n" +
                $"Do this only when {c.Name} was really reinstalled. Whoever joins under this name replaces it, and administrators will trust that computer.",
                "SecureVNC", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        _server.Send("allowrejoin", r => r.Computer = c.Name);
        RefreshAll();
    }

    private void DeleteComputer()
    {
        if (SelectedComputer() is not { } c) return;
        if (MessageBox.Show(this,
                $"Delete {c.Name}? It can no longer log anyone in, and the name is free: any computer with the join key can then join as {c.Name}. " +
                "Use Block to keep it out.", "SecureVNC", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
        _server.Send("delete", r => r.Computer = c.Name);
        RefreshAll();
    }
}
