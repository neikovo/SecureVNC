using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using SecureVNC.Shared.Central;

namespace SecureVNC.Manager;

/// <summary>Auth Console > "Create installation package...": computers then install and join without typing anything.</summary>
internal sealed class DeployDialog : Form
{
    private readonly ComboBox _address = new() { Width = 300, DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly ComboBox _validity = new() { Width = 300, DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly TextBox _folder = new() { Width = 360, ReadOnly = true };
    private readonly Button _create = new() { Text = "Create", AutoSize = true, Padding = new Padding(8, 2, 8, 2) };
    private readonly Label _status = new() { AutoSize = true, ForeColor = Color.Firebrick, MaximumSize = new Size(560, 0) };
    private static readonly (string Text, int Days)[] Validities =
    [
        ("1 day", 1), ("7 days", 7), ("30 days", 30), ("No end (for images that are cloned later)", 0),
    ];

    public DeployDialog(AuthPaths paths, AuthConnection server)
    {
        Text = "Installation package";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Font = new Font("Segoe UI", 9.5f);

        var layout = new TableLayoutPanel { ColumnCount = 2, AutoSize = true, Padding = new Padding(14), Dock = DockStyle.Fill };
        void Row(string label, Control c)
        {
            layout.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(3, 8, 10, 3) });
            layout.Controls.Add(c);
        }
        void Wide(Control c)
        {
            layout.Controls.Add(c);
            layout.SetColumnSpan(c, 2);
        }
        Wide(new Label
        {
            Text = "Creates two folders:\n" +
                   $"•  {DeploymentPackage.ComputersFolder}: installs SecureVNC on a computer and joins it, without questions " +
                   "(double-click, or a startup script for the whole domain).\n" +
                   $"•  {DeploymentPackage.ClientFolder}: ready viewer for administrators, no installation, no certificate to import.",
            AutoSize = true, MaximumSize = new Size(560, 0), Margin = new Padding(3, 0, 3, 10),
        });
        Row("Computers reach this server as:", _address);
        Row("The package works for:", _validity);
        var browse = new Button { Text = "...", AutoSize = true };
        var folderRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = Padding.Empty };
        folderRow.Controls.Add(_folder);
        folderRow.Controls.Add(browse);
        Row("Save in folder:", folderRow);
        Wide(_status);

        _address.Items.AddRange(DeploymentPackage.ServerAddresses(AuthConfig.Load(paths).Port).ToArray<object>());
        _address.SelectedIndex = 0;
        _validity.Items.AddRange(Validities.Select(v => v.Text).ToArray<object>());
        _validity.SelectedIndex = 1;
        browse.Click += (_, _) =>
        {
            using var dlg = new FolderBrowserDialog { Description = "Where to create the package", UseDescriptionForTitle = true };
            if (dlg.ShowDialog(this) == DialogResult.OK) _folder.Text = dlg.SelectedPath;
        };

        var cancel = new Button { Text = "Cancel", AutoSize = true, DialogResult = DialogResult.Cancel };
        _create.Click += async (_, _) => await CreateAsync(paths, server);
        var buttons = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, AutoSize = true, Dock = DockStyle.Fill, Margin = new Padding(0, 10, 0, 0) };
        buttons.Controls.Add(cancel);
        buttons.Controls.Add(_create);
        Wide(buttons);
        AcceptButton = _create;
        CancelButton = cancel;
        Controls.Add(layout);
    }

    private async Task CreateAsync(AuthPaths paths, AuthConnection server)
    {
        if (_folder.Text.Length == 0)
        {
            _status.Text = "Choose a folder.";
            return;
        }
        var (address, target) = ((string)_address.SelectedItem!, _folder.Text);
        int days = Validities[_validity.SelectedIndex].Days;
        _create.Enabled = false;
        UseWaitCursor = true;
        _status.Text = "";
        try
        {
            await Task.Run(() =>
            {
                using var ca = new X509Certificate2(File.ReadAllBytes(paths.CaCertFile));
                var key = (days == 0 ? server.Send("joinkey") : server.Send("deploykey", r => r.Days = days)).JoinKey!;
                var version = typeof(DeployDialog).Assembly.GetName().Version!.ToString(3);
                DeploymentPackage.Create(target, Path.Combine(AppContext.BaseDirectory, "Deploy"),
                    new DeployFile(address, AuthData.CaFingerprint(paths), key, version), ca,
                    days == 0 ? "no end date (it carries the permanent join key)" : $"works until {DateTime.Now.AddDays(days):yyyy-MM-dd HH:mm}");
            });
            MessageBox.Show(this,
                $"Package created in {target}.\n\n" +
                $"One computer: copy {DeploymentPackage.ComputersFolder} to it and double-click {DeploymentPackage.InstallScript}.\n" +
                "All computers of a domain at once: see READ-ME.txt in the folder.\n\n" +
                $"Keep {DeploymentPackage.ComputersFolder} secret: whoever has it can register a computer. Delete it when you are done.",
                "SecureVNC", MessageBoxButtons.OK, MessageBoxIcon.Information);
            Process.Start(new ProcessStartInfo(target) { UseShellExecute = true });
            DialogResult = DialogResult.OK;
        }
        catch (Exception ex)
        {
            _status.Text = ex.Message;
        }
        finally
        {
            _create.Enabled = true;
            UseWaitCursor = false;
        }
    }
}
