// Fixed script sent to Windows PowerShell. Only the private pipes carry per-request data.
export const windowsPasswordDialogScript = String.raw`
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$request = [Console]::ReadLine() | ConvertFrom-Json
$owner = [System.Diagnostics.Process]::GetProcessById([int]$request.parentPid)
if ($owner.HasExited -or -not [Environment]::UserInteractive) { exit 1 }
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class DialogVisibility {
    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr window, int command);
    public const int Show = 5;
}
'@
[System.Windows.Forms.Application]::EnableVisualStyles()

function Send-PrivateMessage($message) {
    [Console]::WriteLine(($message | ConvertTo-Json -Compress))
    [Console]::Out.Flush()
}

$form = [System.Windows.Forms.Form]::new()
$form.Text = 'SSH-MCP 安全连接'
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.MinimizeBox = $false
$form.AutoScaleMode = 'Dpi'
$confirmOnly = $request.mode -eq 'host_confirm_only'
$form.ClientSize = [System.Drawing.Size]::new(570, 472)

function Add-Label($text, $y, $height) {
    $label = [System.Windows.Forms.Label]::new()
    $label.UseMnemonic = $false
    $label.Location = [System.Drawing.Point]::new(20, $y)
    $label.Size = [System.Drawing.Size]::new(530, $height)
    $label.Text = $text
    $form.Controls.Add($label)
    return $label
}

function Add-Input($y) {
    $inputBox = [System.Windows.Forms.TextBox]::new()
    $inputBox.Location = [System.Drawing.Point]::new(20, $y)
    $inputBox.Width = 530
    $form.Controls.Add($inputBox)
    return $inputBox
}

$target = '{0}:{1}' -f $request.host, $request.port
if ($request.host.Contains(':')) { $target = '[{0}]:{1}' -f $request.host, $request.port }
$null = Add-Label '主机和端口' 17 21
$hostInput = Add-Input 40
$hostInput.ReadOnly = $true
$hostInput.TabStop = $false
$hostInput.Text = $target
$null = Add-Label 'SSH 账号' 70 21
$account = Add-Input 93
$account.ReadOnly = $true
$account.TabStop = $false
$account.Text = $request.username
$null = Add-Label '连接后，Agent 可以使用该账号在目标上执行 SSH 命令和 SFTP 操作。' 129 34
$fingerprintLabel = Add-Label '服务器出示的主机密钥指纹' 165 21
$offered = Add-Input 188
$offered.ReadOnly = $true
$offered.TabStop = $false
$offered.Text = $request.fingerprint
$null = Add-Label '记住主机时写入的 known_hosts 文件' 221 22
$knownHostsPath = Add-Input 244
$knownHostsPath.ReadOnly = $true
$knownHostsPath.Text = $request.knownHostsPath
$stage = Add-Label '' 276 40
$field = $null
if (-not $confirmOnly) {
    $field = Add-Input 315
    $field.AccessibleName = '核验指纹'
    $field.MaxLength = 256
}
$status = Add-Label '' 376 25
$status.ForeColor = [System.Drawing.Color]::Firebrick

$remember = [System.Windows.Forms.CheckBox]::new()
$remember.Text = '记住此主机（将公钥保存到上方 known_hosts）'
$remember.Location = [System.Drawing.Point]::new(20, 347)
$remember.Size = [System.Drawing.Size]::new(530, 25)
$form.Controls.Add($remember)

$continue = [System.Windows.Forms.Button]::new()
$continue.Location = [System.Drawing.Point]::new(352, 423)
$continue.Size = [System.Drawing.Size]::new(95, 30)
$form.Controls.Add($continue)
$cancel = [System.Windows.Forms.Button]::new()
$cancel.Text = '取消'
$cancel.Location = [System.Drawing.Point]::new(455, 423)
$cancel.Size = [System.Drawing.Size]::new(95, 30)
$cancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
$form.Controls.Add($cancel)
$form.AcceptButton = $continue
$form.CancelButton = $cancel

$script:verified = [bool]$request.known
$remember.Visible = $false
function Show-PasswordInput {
    $stage.Text = '输入 SSH 密码。密码将直接交给 SSH-MCP。'
    $field.Clear()
    $field.UseSystemPasswordChar = $true
    $field.AccessibleName = 'SSH 密码'
    $field.MaxLength = 4096
    $remember.Visible = -not [bool]$request.known
    $continue.Text = '连接'
    $status.Text = ''
    $field.Focus() | Out-Null
}

if ($confirmOnly) {
    $stage.Text = '首次连接此主机。请用云控制台或管理员提供的指纹核对上方信息，再选择信任并连接。'
    $continue.Text = '信任并连接'
    $remember.Visible = $true
} elseif ($script:verified) {
    $fingerprintLabel.Text = '已匹配 known_hosts 的主机密钥指纹'
    Show-PasswordInput
} else {
    $stage.Text = '从云控制台或管理员等独立可信渠道取得指纹，然后填入下方。'
    $continue.Text = '核验'
}

$continue.Add_Click({
    if ($confirmOnly) {
        Send-PrivateMessage @{type = 'confirm_host'; fingerprint = $request.fingerprint; remember = [bool]$remember.Checked}
        $form.Close()
        return
    }
    if (-not $script:verified) {
        $expected = $field.Text.Trim()
        if (-not [string]::Equals($expected, $request.fingerprint, [StringComparison]::Ordinal)) {
            $status.Text = '指纹不匹配，请从可信渠道重新确认。'
            return
        }
        Send-PrivateMessage @{type = 'verified'; fingerprint = $expected}
        $script:verified = $true
        Show-PasswordInput
        return
    }
    if ($field.Text.Length -eq 0) {
        $status.Text = '请输入 SSH 密码。'
        return
    }
    Send-PrivateMessage @{type = 'submit'; password = $field.Text; remember = [bool]$remember.Checked}
    $field.Clear()
    $form.Close()
})

$watch = [System.Windows.Forms.Timer]::new()
$watch.Interval = 1000
$watch.Add_Tick({ if ($owner.HasExited) { $form.Close() } })
$form.Add_Shown({
    # Startup hides the console. Explicitly show the dialog after its initial show event.
    $null = $form.BeginInvoke([Action]{
        [DialogVisibility]::ShowWindow($form.Handle, [DialogVisibility]::Show) | Out-Null
        $form.Activate()
        if ($field) { $field.Focus() | Out-Null }
        else { $cancel.Focus() | Out-Null }
    })
})
$watch.Start()
try { $null = $form.ShowDialog() }
finally {
    if ($field) { $field.Clear() }
    $watch.Dispose()
    $form.Dispose()
    $owner.Dispose()
}
`;
