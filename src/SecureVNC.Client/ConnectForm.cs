using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SecureVNC.Shared.Central;
using SecureVNC.Shared.Help;
using SecureVNC.Shared.Protocol;

namespace SecureVNC.Client;

internal sealed class ConnectForm : Form
{
    private static readonly string SettingsFile = Path.Combine(ClientPaths.DataDir, "client.json");

    private readonly TextBox _host = new() { Width = 240 };
    private readonly NumericUpDown _port = new() { Minimum = 1, Maximum = 65535, Value = Rfb.DefaultPort, Width = 90 };
    private readonly TextBox _user = new() { Width = 240 };
    private readonly TextBox _password = new() { Width = 240, UseSystemPasswordChar = true };
    private readonly TextBox _code = new() { Width = 120, MaxLength = 6, Font = new Font(FontFamily.GenericMonospace, 14f) };
    private readonly Button _connect = new() { Text = "Connect", AutoSize = true };
    private readonly Button _import = new() { Text = "Import...", AutoSize = true };
    private readonly Label _status = new() { AutoSize = true, ForeColor = Color.DimGray };
    private readonly CheckBox _emergency = new() { Text = "Emergency login (local account on that computer, not the auth server)", AutoSize = true };

    // ----- computers to choose from (list of the auth server, and computers used before) -----
    private readonly TextBox _filter = new() { Width = 330, PlaceholderText = "Search" };
    private readonly ListView _computers = new() { View = View.Details, FullRowSelect = true, MultiSelect = false, HideSelection = false, Width = 330, Height = 420 };
    private readonly Button _refresh = new() { Text = "Update list", AutoSize = true };
    private readonly Label _listStatus = new() { AutoSize = true, ForeColor = Color.DimGray, MaximumSize = new Size(330, 0) };
    private ComputerList _list = new();
    private OrganizationProfile? _organization;

    private sealed record Settings(string Host, int Port, string User, bool StayInTray = true);

    // ----- help requests from colleagues (signed UDP broadcast, see HelpRequests) -----
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private readonly ListView _requests = new() { View = View.Details, FullRowSelect = true, MultiSelect = false, Width = 520, Height = 110, HideSelection = false };
    private readonly CheckBox _stayInTray = new() { Text = "Keep running in the tray to receive help requests", AutoSize = true, Checked = true };
    private readonly CheckBox _startWithWindows = new() { Text = "Start with Windows", AutoSize = true };
    private readonly NotifyIcon _tray = new() { Icon = SystemIcons.Shield, Text = "SecureVNC Client", Visible = true };
    private readonly Label _helpStatus = new() { AutoSize = true, ForeColor = Color.DimGray, MaximumSize = new Size(520, 0) };
    private HelpListener? _listener;
    private VerifiedHelpRequest? _balloonRequest;
    private bool _exiting;

    public ConnectForm() : this(false, true) { }

    public ConnectForm(bool startHidden, bool listenForHelp)
    {
        Text = ClientPaths.IsPortable ? "SecureVNC (portable)" : "SecureVNC";
        Icon = SystemIcons.Shield;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Padding = new Padding(12);

        var grid = new TableLayoutPanel { ColumnCount = 2, AutoSize = true, Dock = DockStyle.Fill };
        void Row(string label, Control c)
        {
            grid.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(3, 8, 12, 3) });
            grid.Controls.Add(c);
        }
        Row("Computer (name or IP):", _host);
        Row("Port:", _port);
        Row("User:", _user);
        Row("Password:", _password);
        Row("Google Authenticator code:", _code);
        grid.Controls.Add(_emergency);
        grid.SetColumnSpan(_emergency, 2);

        var buttons = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.RightToLeft, Dock = DockStyle.Fill };
        buttons.Controls.Add(_connect);
        buttons.Controls.Add(_import);
        grid.Controls.Add(buttons);
        grid.SetColumnSpan(buttons, 2);
        grid.Controls.Add(_status);
        grid.SetColumnSpan(_status, 2);

        var helpBox = new GroupBox { Text = "Help requests from colleagues", AutoSize = true, Padding = new Padding(8, 4, 8, 8), Margin = new Padding(3, 10, 3, 3) };
        var helpFlow = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, Dock = DockStyle.Fill };
        _requests.Columns.Add("Time", 60);
        _requests.Columns.Add("Computer", 120);
        _requests.Columns.Add("User", 110);
        _requests.Columns.Add("Problem", 210);
        _requests.DoubleClick += (_, _) => UseSelectedRequest();
        var useRequest = new Button { Text = "Connect to selected", AutoSize = true };
        useRequest.Click += (_, _) => UseSelectedRequest();
        helpFlow.Controls.Add(_requests);
        helpFlow.Controls.Add(useRequest);
        helpFlow.Controls.Add(_stayInTray);
        helpFlow.Controls.Add(_startWithWindows);
        helpFlow.Controls.Add(_helpStatus);
        helpBox.Controls.Add(helpFlow);
        grid.Controls.Add(helpBox);
        grid.SetColumnSpan(helpBox, 2);

        var listBox = new GroupBox { Text = "Computers", AutoSize = true, Padding = new Padding(8, 4, 8, 8), Margin = new Padding(3, 3, 12, 3) };
        var listFlow = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, Dock = DockStyle.Fill };
        _computers.Columns.Add("Name", 180);
        _computers.Columns.Add("Address", 125);
        listFlow.Controls.AddRange([_filter, _computers, _refresh, _listStatus]);
        listBox.Controls.Add(listFlow);
        _filter.TextChanged += (_, _) => ShowComputers();
        _filter.KeyDown += (_, e) =>
        {
            if (e.KeyCode != Keys.Enter || _computers.Items.Count == 0) return;
            e.SuppressKeyPress = true;   // Enter in the search: take the first match, do not press Connect
            ChooseComputer(_computers.Items[0].Text);
        };
        _computers.SelectedIndexChanged += (_, _) =>
        {
            if (_computers.SelectedItems.Count > 0) _host.Text = _computers.SelectedItems[0].Text;
        };
        _computers.DoubleClick += (_, _) =>
        {
            if (_computers.SelectedItems.Count > 0) ChooseComputer(_computers.SelectedItems[0].Text);
        };
        _refresh.Click += async (_, _) => await UpdateListAsync();

        var columns = new TableLayoutPanel { ColumnCount = 2, AutoSize = true, Dock = DockStyle.Fill };
        columns.Controls.Add(listBox);
        columns.Controls.Add(grid);
        Controls.Add(columns);

        AcceptButton = _connect;
        _connect.Click += async (_, _) => await ConnectAsync();
        _import.Click += (_, _) => ImportCa();
        _code.KeyPress += (_, e) => e.Handled = !char.IsDigit(e.KeyChar) && !char.IsControl(e.KeyChar);

        LoadSettings();
        LoadComputers();
        Shown += (_, _) => (_host.Text.Length == 0 ? _host : _password).Focus();

        _startWithWindows.Checked = IsStartWithWindows();
        _startWithWindows.CheckedChanged += (_, _) => SetStartWithWindows(_startWithWindows.Checked);
        _stayInTray.CheckedChanged += (_, _) => SaveTrayChoice();
        var trayMenu = new ContextMenuStrip();
        trayMenu.Items.Add("Open SecureVNC", null, (_, _) => ShowFromTray());
        trayMenu.Items.Add(new ToolStripSeparator());
        trayMenu.Items.Add("Exit", null, (_, _) => ExitApp());
        _tray.ContextMenuStrip = trayMenu;
        _tray.DoubleClick += (_, _) => ShowFromTray();
        _tray.BalloonTipClicked += (_, _) =>
        {
            ShowFromTray();
            if (_balloonRequest is { } r) FillFromRequest(r);
        };

        if (listenForHelp) StartHelpListener();
        else _helpStatus.Text = "Another SecureVNC Client window already receives help requests.";
        if (startHidden) CreateHandle();
    }

    private void StartHelpListener()
    {
        try
        {
            _listener = new HelpListener(() => TrustStore.Load().AllTrusted());
            _listener.Received += r => BeginInvoke(() => OnHelpRequest(r));
            _helpStatus.Text = "Listening for help requests on the local network (UDP 5904). Only computers with a certificate you trust are shown.";
        }
        catch (System.Net.Sockets.SocketException ex)
        {
            _helpStatus.Text = $"Cannot receive help requests: {ex.Message}";
        }
    }

    private void OnHelpRequest(VerifiedHelpRequest r)
    {
        var item = new ListViewItem([r.ReceivedLocal.ToString("HH:mm"), r.Request.Computer, r.Request.User, r.Request.Text]) { Tag = r };
        _requests.Items.Insert(0, item);
        while (_requests.Items.Count > 50) _requests.Items.RemoveAt(_requests.Items.Count - 1);
        _balloonRequest = r;
        var problem = r.Request.Text.Length > 0 ? $": {r.Request.Text}" : "";
        _tray.ShowBalloonTip(15000, "SecureVNC - help requested",
            $"{r.Request.Computer} ({r.Request.User}) asks for help{problem}\nClick to connect.", ToolTipIcon.Info);
    }

    private void UseSelectedRequest()
    {
        if (_requests.SelectedItems.Count == 0) return;
        FillFromRequest((VerifiedHelpRequest)_requests.SelectedItems[0].Tag!);
    }

    /// <summary>Fills in the computer from the request's certificate; logging in stays password + code.</summary>
    private void FillFromRequest(VerifiedHelpRequest r)
    {
        _host.Text = r.ConnectTo;
        _port.Value = Rfb.DefaultPort;
        _status.Text = $"Help request from {r.Request.Computer} ({r.Request.User}). Enter your password and code, then Connect.";
        (_user.Text.Length == 0 ? _user : _password).Focus();
    }

    private void ShowFromTray()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    private void ExitApp()
    {
        _exiting = true;
        _listener?.Dispose();
        _tray.Visible = false;
        _tray.Dispose();
        Application.Exit();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_exiting && _stayInTray.Checked && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            return;
        }
        _listener?.Dispose();
        _tray.Visible = false;
        base.OnFormClosing(e);
    }

    private static bool IsStartWithWindows()
    {
        using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(RunKey);
        return key?.GetValue("SecureVNC Client") is string;
    }

    private static void SetStartWithWindows(bool on)
    {
        using var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(RunKey);
        if (on) key.SetValue("SecureVNC Client", $"\"{Environment.ProcessPath}\" --tray");
        else key.DeleteValue("SecureVNC Client", throwOnMissingValue: false);
    }

    private void LoadComputers()
    {
        try { _organization = ComputerList.UseOrganization(); }
        catch (Exception ex) { _status.Text = $"The organization file was not used: {ex.Message}"; }
        _list = ComputerList.Load();
        ShowComputers();
    }

    private void ShowComputers()
    {
        // Computers with local users are not on any auth server: show the ones used before.
        var names = _list.Computers.Select(c => c.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var addresses = _list.Computers.Select(c => c.Address).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var used = TrustStore.Load().Hosts.Keys.Where(h => !names.Contains(h) && !names.Contains(h.Split('.')[0]) && !addresses.Contains(h))
            .Select(h => new ComputerEntry(h, ""));
        var search = _filter.Text.Trim();
        var items = _list.Computers.Concat(used)
            .Where(c => c.Name.Contains(search, StringComparison.OrdinalIgnoreCase) || c.Address.Contains(search, StringComparison.OrdinalIgnoreCase))
            .OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
            .Select(c => new ListViewItem([c.Name, c.Address])).ToArray();
        _computers.BeginUpdate();
        _computers.Items.Clear();
        _computers.Items.AddRange(items);
        _computers.EndUpdate();
        _refresh.Enabled = _organization is not null;
        _listStatus.Text = _organization is null
            ? "Computers you connected to. With an auth server, all its computers appear here after the first connection."
            : _list.UpdatedUtc == default
                ? $"Auth server {_organization.AuthServer}. Enter user, password and code, then Update list."
                : $"{_list.Computers.Count} computers from {_organization.AuthServer}, {_list.UpdatedUtc.ToLocalTime():yyyy-MM-dd HH:mm}. Updated at every login.";
    }

    /// <summary>Double-click: connect when password and code are there already, otherwise ask for them.</summary>
    private void ChooseComputer(string name)
    {
        _host.Text = name;
        if (_user.Text.Length == 0) _user.Focus();
        else if (_password.Text.Length == 0) _password.Focus();
        else if (_code.Text.Length != 6) _code.Focus();
        else _connect.PerformClick();
    }

    private async Task UpdateListAsync()
    {
        if (_organization is not { } organization) return;
        var (user, password, code) = (_user.Text.Trim(), _password.Text, _code.Text.Trim());
        if (user.Length == 0 || password.Length == 0 || code.Length != 6)
        {
            _status.Text = "Enter user, password and the 6-digit code, then Update list.";
            return;
        }
        SetBusy(true, $"Asking {organization.AuthServer} for the computers...");
        try
        {
            var response = await Task.Run(() =>
            {
                using var ca = organization.Ca();
                return Tickets.RequestComputers(organization.AuthServer, ca, user, password, code);
            });
            if (!response.Ok) throw new AuthenticationException(response.Error ?? "The auth server refused.");
            _list = ComputerList.Save(response.Computers ?? []);
            ShowComputers();
            _status.Text = "List updated. The code is used up: wait for the next one to connect.";
        }
        catch (Exception ex)
        {
            _status.Text = "";
            MessageBox.Show(this, $"The list was not updated:\n{ex.Message}", "SecureVNC", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            _code.Clear();
            SetBusy(false, null);
            _code.Focus();
        }
    }

    /// <summary>The auth server sent its computers along with the ticket.</summary>
    private void RememberOrganization(RfbClient client)
    {
        if (client is not { AuthServer: { } server, OrganizationCa: { } ca, Computers: { } computers }) return;
        try
        {
            ComputerList.Remember(server, ca);
            _list = ComputerList.Save(computers);
            _organization = ComputerList.Organization();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* the list is a convenience */ }
    }

    private async Task ConnectAsync()
    {
        var options = new ConnectOptions(_host.Text.Trim(), (int)_port.Value, _user.Text.Trim(), _password.Text, _code.Text.Trim(), _emergency.Checked,
            _list.AddressOf(_host.Text.Trim()));
        if (options.Host.Length == 0 || options.User.Length == 0)
        {
            _status.Text = "Enter the computer and the user name.";
            return;
        }
        if (options.Code.Length != 6)
        {
            _status.Text = "Enter the 6-digit code from Google Authenticator.";
            _code.Focus();
            return;
        }

        SetBusy(true, $"Connecting to {options.Host}...");
        try
        {
            var trust = TrustStore.Load();
            var client = await Task.Run(() => RfbClient.Connect(options, trust, AskTrust));
            SaveSettings(options, _stayInTray.Checked);
            RememberOrganization(client);
            ShowComputers();
            _password.Clear();
            _code.Clear();
            _status.Text = "";
            var viewer = new ViewerForm(client, options.User, options.Host);
            viewer.FormClosed += (_, _) =>
            {
                Show();
                _code.Focus();
            };
            Hide();
            viewer.Show();
        }
        catch (OperationCanceledException ex)
        {
            _status.Text = ex.Message;
        }
        catch (Exception ex)
        {
            var inner = ex is AggregateException { InnerException: { } i } ? i : ex;
            _code.Clear();
            _status.Text = "";
            MessageBox.Show(this, inner is AuthenticationException
                    ? $"Login failed:\n{inner.Message}"
                    : $"Cannot connect:\n{inner.Message}",
                "SecureVNC", MessageBoxButtons.OK, MessageBoxIcon.Error);
            _code.Focus();
        }
        finally
        {
            SetBusy(false, null);
        }
    }

    /// <summary>Runs on the connect thread; asks the user on the UI thread.</summary>
    private bool AskTrust(X509Certificate2 ca, bool caChanged)
    {
        string fp = TrustStore.Fingerprint(ca);
        string text = caChanged
            ? $"WARNING: the certificate authority of this server has CHANGED.\n\n" +
              $"This happens if SecureVNC was re-initialized on that computer - or if someone is impersonating it.\n\n" +
              $"New CA: {ca.Subject}\nSHA-256:\n{fp}\n\n" +
              "Trust the new certificate only if you re-initialized the server and the fingerprint matches " +
              "'SecureVNC.Admin cert show' on it."
            : $"First connection to this server.\n\nCA: {ca.Subject}\nSHA-256:\n{fp}\n\n" +
              "Compare the fingerprint with 'SecureVNC.Admin cert show' on the server.\nTrust this server?";
        return (bool)Invoke(() => MessageBox.Show(this, text, "SecureVNC - server certificate",
            MessageBoxButtons.YesNo, caChanged ? MessageBoxIcon.Warning : MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button2) == DialogResult.Yes);
    }

    private void ImportCa()
    {
        using var dlg = new OpenFileDialog { Filter = "CA certificate or organization file|*.cer;*.crt;*.json|All files|*.*", Title = "Import a computer's CA, or organization.json from the Auth Console" };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        try
        {
            _status.Text = Path.GetExtension(dlg.FileName).Equals(".json", StringComparison.OrdinalIgnoreCase)
                ? ComputerList.Import(dlg.FileName) : TrustStore.Load().Import(dlg.FileName);
            LoadComputers();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "SecureVNC", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void SetBusy(bool busy, string? status)
    {
        foreach (Control c in new Control[] { _host, _port, _user, _password, _code, _emergency, _connect, _import, _computers, _filter }) c.Enabled = !busy;
        _refresh.Enabled = !busy && _organization is not null;
        if (status is not null) _status.Text = status;
        UseWaitCursor = busy;
    }

    private void LoadSettings()
    {
        try
        {
            if (!File.Exists(SettingsFile)) return;
            var s = JsonSerializer.Deserialize<Settings>(File.ReadAllText(SettingsFile));
            if (s is null) return;
            _host.Text = s.Host;
            _port.Value = Math.Clamp(s.Port, 1, 65535);
            _user.Text = s.User;
            _stayInTray.Checked = s.StayInTray;
        }
        catch { /* ignore broken settings */ }
    }

    private static void SaveSettings(ConnectOptions o, bool stayInTray)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(SettingsFile)!);
        File.WriteAllText(SettingsFile, JsonSerializer.Serialize(new Settings(o.Host, o.Port, o.User, stayInTray)));
    }

    private void SaveTrayChoice()
    {
        try { SaveSettings(new ConnectOptions(_host.Text.Trim(), (int)_port.Value, _user.Text.Trim(), "", ""), _stayInTray.Checked); }
        catch { /* settings are a convenience */ }
    }
}
