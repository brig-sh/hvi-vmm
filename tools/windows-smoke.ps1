# Boots a Linux guest under hvi on Windows, one stage at a time, and prints one
# PASS, FAIL or SKIP line per stage.
#
# It walks five questions in order, and each needs the one before it. A failed
# stage does not hide the next one, and every stage leaves its stdout, stderr
# and exact command line in the output folder for the report.
#
#   1  The guest boots to a shell and prints what the hypervisor told it
#      (dmesg lines for hypervisor, clocksource, tsc, virtio, fuse, vsock).
#   2  Two vCPUs come up (--cpus 2).
#   3  The gateway: gvproxy serves DHCP over --net-gateway and the guest pings
#      192.168.127.1.
#   4  The shared folder: --fs, a file written each way carrying a nonce.
#   5  The agent socket: --agent-sock accepts a host client, and the guest
#      vsock stack answers it.
#
# The script does not type into the console. hvi's Windows console reader waits
# on a console handle, and a pipe has not been tried. Instead it appends one
# newc cpio entry, /hvi-smoke.sh, to a copy of the initramfs and boots with
# rdinit=/hvi-smoke.sh. The kernel unpacks concatenated cpio archives. Alpine's
# initramfs-virt ships /bin/busybox and /bin/sh only, so the guest script
# installs the applets first.
#
# Windows PowerShell 5.1 has no AF_UNIX client. Stage 5 therefore compiles a
# small Winsock client with Add-Type. The prerequisite check calls
# WHvGetCapability through Add-Type for the same reason: there is no cmdlet.
#
# All five stages pass on Windows Server 2025 (build 26100) in a nested KVM
# guest, under Windows PowerShell 5.1. docs/windows-whp.md describes the run.
#
# usage: windows-smoke.ps1 -Hvi <hvi.exe> -Kernel <bzImage> -Initramfs <cpio> `
#          [-Out <dir>] [-Gvproxy <gvproxy.exe>] [-Share <dir>] `
#          [-Marker <regex>] [-TimeoutSec <n>] [-AgentClient <exe>] `
#          [-Cmdline <extra>] (-All | -Stage1 .. -Stage5)
#
# exit: 0 no stage failed, 1 a stage failed, 2 a prerequisite failed.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Hvi,
    [Parameter(Mandatory = $true)][string]$Kernel,
    [Parameter(Mandatory = $true)][string]$Initramfs,
    [string]$Out = '',
    [string]$Gvproxy = '',
    [string]$Share = '',
    [string]$Marker = 'HVI-SMOKE boot ok',
    [int]$TimeoutSec = 120,
    [switch]$Stage1,
    [switch]$Stage2,
    [switch]$Stage3,
    [switch]$Stage4,
    [switch]$Stage5,
    [switch]$All,
    [string]$AgentClient = '',
    [string]$Cmdline = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ($Out -eq '') {
    $Out = Join-Path (Get-Location).Path ('hvi-smoke-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path $Out).Path
if ($Share -eq '') { $Share = Join-Path $Out 'share' }

$stages = @()
if ($All) { $stages = @(1, 2, 3, 4, 5) }
else {
    if ($Stage1) { $stages += 1 }
    if ($Stage2) { $stages += 2 }
    if ($Stage3) { $stages += 3 }
    if ($Stage4) { $stages += 4 }
    if ($Stage5) { $stages += 5 }
}
if ($stages.Count -eq 0) {
    throw 'Name a stage: -Stage1 .. -Stage5, or -All.'
}

$commandsFile = Join-Path $Out 'commands.txt'
$prereqFile = Join-Path $Out 'prereqs.txt'
$script:failed = $false
$script:results = @()

function Add-Line([string]$file, [string]$text) {
    Add-Content -Path $file -Value $text -Encoding ASCII
}

function Write-Prereq([string]$text) {
    Write-Host $text
    Add-Line $prereqFile $text
}

# WHvGetCapability(WHvCapabilityCodeHypervisorPresent = 0, buffer, size, written).
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class HviWhp {
    [DllImport("WinHvPlatform.dll")]
    private static extern int WHvGetCapability(int code, out int buffer, uint size, out uint written);
    public static string Present() {
        int value; uint written;
        int hr = WHvGetCapability(0, out value, 4, out written);
        return "hresult=0x" + hr.ToString("x8") + " HypervisorPresent=" + value;
    }
}
'@

function Test-Prerequisites {
    Set-Content -Path $prereqFile -Value ('hvi smoke prerequisites ' + (Get-Date -Format 'o')) -Encoding ASCII
    $ok = $true

    $build = [int](Get-WmiObject Win32_OperatingSystem).BuildNumber
    if ($build -ge 17134) { Write-Prereq "OK   OS build $build (>= 17134, AF_UNIX)" }
    else { Write-Prereq "FAIL OS build $build is older than 17134 (Windows 10 1803)"; $ok = $false }

    # Get-WindowsOptionalFeature needs an elevated shell and hvi does not, so a
    # failure to ask is a note, not a failed prerequisite. WHvGetCapability
    # below is the check that counts.
    try {
        $feature = Get-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform
        if ($feature.State -eq 'Enabled') { Write-Prereq 'OK   HypervisorPlatform feature Enabled' }
        else { Write-Prereq ('FAIL HypervisorPlatform feature is ' + $feature.State); $ok = $false }
    } catch {
        Write-Prereq ('NOTE could not query the HypervisorPlatform feature (run elevated to see it): ' + $_.Exception.Message)
    }

    try {
        $present = [HviWhp]::Present()
        Write-Prereq "     WHvGetCapability $present"
        if ($present -notmatch 'HypervisorPresent=1') { Write-Prereq 'FAIL the hypervisor is not present'; $ok = $false }
    } catch {
        Write-Prereq ('FAIL WHvGetCapability: ' + $_.Exception.Message)
        $ok = $false
    }

    if (Get-Command tar.exe -ErrorAction SilentlyContinue) { Write-Prereq 'OK   tar.exe present' }
    else { Write-Prereq 'FAIL tar.exe is missing'; $ok = $false }

    foreach ($pair in @(@('-Hvi', $Hvi), @('-Kernel', $Kernel), @('-Initramfs', $Initramfs))) {
        if (Test-Path -LiteralPath $pair[1]) { Write-Prereq ('OK   ' + $pair[0] + ' ' + $pair[1]) }
        else { Write-Prereq ('FAIL ' + $pair[0] + ' not found: ' + $pair[1]); $ok = $false }
    }
    return $ok
}

# One uncompressed newc entry plus TRAILER!!!: a 110-byte ASCII header of
# "070701" and thirteen 8-hex fields, then the NUL-terminated name padded so
# header+name is a multiple of 4, then the data padded to 4.
function New-CpioEntry([string]$name, [byte[]]$data, [int]$mode, [int]$nlink) {
    $nameBytes = [System.Text.Encoding]::ASCII.GetBytes($name + [char]0)
    $fields = @(0, $mode, 0, 0, $nlink, 0, $data.Length, 0, 0, 0, 0, $nameBytes.Length, 0)
    $header = '070701'
    foreach ($f in $fields) { $header += ('{0:X8}' -f [int]$f) }
    $stream = New-Object System.IO.MemoryStream
    $headerBytes = [System.Text.Encoding]::ASCII.GetBytes($header)
    $stream.Write($headerBytes, 0, $headerBytes.Length)
    $stream.Write($nameBytes, 0, $nameBytes.Length)
    while (($stream.Length % 4) -ne 0) { $stream.WriteByte(0) }
    $stream.Write($data, 0, $data.Length)
    while (($stream.Length % 4) -ne 0) { $stream.WriteByte(0) }
    return , $stream.ToArray()
}

$GuestScript = @'
#!/bin/sh
/bin/busybox mkdir -p /sbin /usr/bin /usr/sbin; /bin/busybox --install -s
mkdir -p /proc /sys /dev /mnt /tmp
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null
stage=$(sed -n 's/.*hvi\.stage=\([0-9]*\).*/\1/p' /proc/cmdline)
nonce=$(sed -n 's/.*hvi\.nonce=\([A-Za-z0-9]*\).*/\1/p' /proc/cmdline)
echo "HVI-SMOKE boot ok"
echo "HVI-SMOKE cpus $(grep -c '^processor' /proc/cpuinfo)"
dmesg | grep -i -E 'Hypervisor detected|Hyper-V|clocksource|tsc|virtio|fuse|vsock' | while read -r line; do
  echo "HVI-SMOKE dmesg $line"
done
case "$stage" in
3)
  # The initramfs has no udhcpc script and leaves eth0 down, so the guest
  # brings the link up and hands udhcpc a script that sets the address.
  printf '#!/bin/sh\ncase "$1" in bound|renew) ip addr add "$ip/${mask:-24}" dev "$interface" ;; esac\n' > /tmp/dhcp.sh
  chmod +x /tmp/dhcp.sh
  ip link set eth0 up
  i=0
  while [ "$i" -lt 5 ]; do
    ip -4 addr show eth0 2>/dev/null | grep -q 'inet ' && break
    sleep 1; i=$((i + 1))
  done
  ip -4 addr show eth0 2>/dev/null | grep -q 'inet ' || udhcpc -i eth0 -n -q -s /tmp/dhcp.sh
  echo "HVI-SMOKE net $(ip -4 addr show eth0 2>&1 | grep 'inet ')"
  ping -c 3 -W 3 192.168.127.1 && echo "HVI-SMOKE ping ok" || echo "HVI-SMOKE ping failed"
  ;;
4)
  modprobe virtiofs 2>/dev/null
  mount -t virtiofs work /mnt && echo "HVI-SMOKE fs mounted" || echo "HVI-SMOKE fs mount failed"
  echo "$nonce" > /mnt/from-guest.txt
  sync
  echo "HVI-SMOKE fs read $(cat /mnt/from-host.txt 2>&1)"
  ;;
5)
  modprobe vmw_vsock_virtio_transport 2>/dev/null
  echo "HVI-SMOKE virtio drivers: $(ls /sys/bus/virtio/drivers 2>/dev/null | tr '\n' ' ')"
  # The transport registers under its module name, and a bound device shows
  # as a virtioN link in its directory.
  if ls /sys/bus/virtio/drivers/vmw_vsock_virtio_transport 2>/dev/null | grep -q '^virtio'; then
    echo "HVI-SMOKE vsock present"
  else
    echo "HVI-SMOKE vsock absent"
  fi
  sleep 20
  ;;
esac
echo "HVI-SMOKE done"
poweroff -f
'@

function New-SmokeInitramfs([string]$dest) {
    $script = $GuestScript -replace "`r`n", "`n"
    $data = [System.Text.Encoding]::ASCII.GetBytes($script)
    $entry = New-CpioEntry '/hvi-smoke.sh' $data 0x81ED 1
    $trailer = New-CpioEntry 'TRAILER!!!' (New-Object byte[] 0) 0 1
    $base = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Initramfs).Path)
    $stream = New-Object System.IO.MemoryStream
    $stream.Write($base, 0, $base.Length)
    # Pad the first archive to 4 bytes so the kernel finds the next segment.
    while (($stream.Length % 4) -ne 0) { $stream.WriteByte(0) }
    $stream.Write($entry, 0, $entry.Length)
    $stream.Write($trailer, 0, $trailer.Length)
    [System.IO.File]::WriteAllBytes($dest, $stream.ToArray())
}

function Wait-ForText([string]$file, [string]$pattern, [int]$seconds, $proc) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $file) {
            $text = Get-Content -LiteralPath $file -Raw -ErrorAction SilentlyContinue
            if ($text -and ($text -match $pattern)) { return $true }
        }
        if ($proc.HasExited) { break }
        Start-Sleep -Milliseconds 500
    }
    if (Test-Path -LiteralPath $file) {
        $text = Get-Content -LiteralPath $file -Raw -ErrorAction SilentlyContinue
        if ($text -and ($text -match $pattern)) { return $true }
    }
    return $false
}

function Read-Text([string]$file) {
    if (Test-Path -LiteralPath $file) {
        $text = Get-Content -LiteralPath $file -Raw -ErrorAction SilentlyContinue
        if ($text) { return $text }
    }
    return ''
}

function Add-Result([int]$n, [string]$verdict, [string]$reason) {
    $line = "STAGE $n $verdict $reason"
    Write-Host $line
    $script:results += $line
    if ($verdict -eq 'FAIL') { $script:failed = $true }
}

function Show-Stderr([int]$n) {
    $err = Join-Path $Out "hvi-stage$n.stderr"
    Write-Host "--- hvi stderr (stage $n) ---"
    Write-Host (Read-Text $err)
    Write-Host '--- end ---'
}

# Starts hvi with stdout and stderr in files, returns the process.
function Start-Hvi([int]$n, [string[]]$extra) {
    $nonce = [guid]::NewGuid().ToString('N').Substring(0, 12)
    $script:nonce = $nonce
    $initrd = Join-Path $Out "initramfs-stage$n.cpio"
    New-SmokeInitramfs $initrd
    $cmd = "console=ttyS0 rdinit=/hvi-smoke.sh hvi.stage=$n hvi.nonce=$nonce $Cmdline".Trim()
    $argList = @('boot', '--kernel', $Kernel, '--initramfs', $initrd, '--cmdline', $cmd) + $extra
    $quoted = ($argList | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
    Add-Line $commandsFile "stage ${n}: $Hvi $quoted"
    $stdout = Join-Path $Out "hvi-stage$n.stdout"
    $stderr = Join-Path $Out "hvi-stage$n.stderr"
    return Start-Process -FilePath $Hvi -ArgumentList $quoted -PassThru -NoNewWindow `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr
}

# Ends a stage's hvi. hvi shares this script's console and process group, so
# no console event can reach it alone, and it is ended outright. When the run
# was in an AppContainer, that is the outer hvi: the job it holds ends the
# copy, and the grants and the profile stay until the next run of hvi revokes
# them (see the summary at the end).
function Stop-Hvi($proc) {
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}

function Invoke-Boot([int]$n, [string]$wait, [string[]]$extra) {
    $proc = Start-Hvi $n $extra
    $stdout = Join-Path $Out "hvi-stage$n.stdout"
    $seen = Wait-ForText $stdout $wait $TimeoutSec $proc
    if ($seen) { [void](Wait-ForText $stdout 'HVI-SMOKE done' 30 $proc) }
    Stop-Hvi $proc
    return $seen
}

function Show-Dmesg([int]$n) {
    $text = Read-Text (Join-Path $Out "hvi-stage$n.stdout")
    foreach ($line in ($text -split "`r?`n")) {
        if ($line -match 'HVI-SMOKE dmesg') { Write-Host $line }
    }
}

function Invoke-Stage1 {
    if (Invoke-Boot 1 $Marker @()) {
        Show-Dmesg 1
        Add-Result 1 'PASS' 'guest reached its shell; read the dmesg lines above for the CPUID answer'
    } else {
        Show-Stderr 1
        Add-Result 1 'FAIL' "no '$Marker' within $TimeoutSec s"
    }
}

function Invoke-Stage2 {
    if (Invoke-Boot 2 'HVI-SMOKE cpus 2' @('--cpus', '2')) {
        Add-Result 2 'PASS' 'guest sees 2 CPUs'
    } else {
        Show-Stderr 2
        Add-Result 2 'FAIL' "no 'HVI-SMOKE cpus 2' within $TimeoutSec s"
    }
}

function Wait-ForFile([string]$path, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $path) { return $true }
        Start-Sleep -Milliseconds 200
    }
    return $false
}

function Invoke-Stage3 {
    $sock = Join-Path $Out 'gw.sock'
    $fwd = $sock -replace '\\', '/'
    $spellings = @("unix:///$fwd", "unix://$fwd", ('unix:' + $sock))
    $gvout = Join-Path $Out 'gvproxy.out'
    $gverr = Join-Path $Out 'gvproxy.err'
    # gvproxy holds gvproxy.out and gvproxy.err open while it runs, so the
    # script's own notes go to a third file.
    $notes = Join-Path $Out 'gvproxy.notes'
    $gv = $null
    $working = ''
    try {
        foreach ($spelling in $spellings) {
            if (Test-Path -LiteralPath $sock) { Remove-Item -LiteralPath $sock -Force }
            Add-Line $commandsFile "stage 3: $Gvproxy -listen-qemu $spelling"
            $gv = Start-Process -FilePath $Gvproxy -ArgumentList @('-listen-qemu', $spelling) -PassThru -NoNewWindow `
                -RedirectStandardOutput $gvout -RedirectStandardError $gverr
            if (Wait-ForFile $sock 2) { $working = $spelling; break }
            Add-Line $notes "spelling did not produce a socket in 2 s: $spelling"
            if (-not $gv.HasExited) { Stop-Process -Id $gv.Id -Force; $gv.WaitForExit() }
            $gv = $null
        }
        if ($working -eq '') {
            Add-Line $notes (Read-Text $gverr)
            Add-Result 3 'FAIL' 'gvproxy produced no socket with any of the three unix:// spellings (a gvproxy finding)'
            return
        }
        Add-Line $notes "working spelling: $working"
        Add-Line $prereqFile "gvproxy spelling: $working"
        $ok = Invoke-Boot 3 'HVI-SMOKE ping ok' @('--net-gateway', $sock)
        if ($ok) { Add-Result 3 'PASS' "guest got an address and pinged 192.168.127.1 (gvproxy spelling $working)" }
        else {
            Show-Stderr 3
            Add-Result 3 'FAIL' "no 'HVI-SMOKE ping ok' within $TimeoutSec s"
        }
    } finally {
        # gvproxy inherits this script's output pipe, so one left running
        # keeps whatever reads the script waiting after the script exits.
        if ($gv -and -not $gv.HasExited) { Stop-Process -Id $gv.Id -Force; $gv.WaitForExit() }
    }
}

function Invoke-Stage4 {
    New-Item -ItemType Directory -Force -Path $Share | Out-Null
    $hostNonce = [guid]::NewGuid().ToString('N').Substring(0, 12)
    Set-Content -Path (Join-Path $Share 'from-host.txt') -Value $hostNonce -Encoding ASCII
    $guestFile = Join-Path $Share 'from-guest.txt'
    if (Test-Path -LiteralPath $guestFile) { Remove-Item -LiteralPath $guestFile -Force }
    $seen = Invoke-Boot 4 'HVI-SMOKE fs read' @('--fs', "tag=work,path=$Share")
    $drive = (Split-Path -Qualifier (Resolve-Path $Share).Path) + '\'
    $vol = & fsutil.exe fsinfo volumeinfo $drive 2>&1
    Set-Content -Path (Join-Path $Out 'fsutil-volumeinfo.txt') -Value $vol -Encoding ASCII
    $text = Read-Text (Join-Path $Out 'hvi-stage4.stdout')
    $readOk = $text -match ('HVI-SMOKE fs read ' + [regex]::Escape($hostNonce))
    $wroteOk = $false
    if (Test-Path -LiteralPath $guestFile) {
        $wroteOk = ((Get-Content -LiteralPath $guestFile -Raw).Trim() -eq $script:nonce)
    }
    if ($seen -and $readOk -and $wroteOk) {
        Add-Result 4 'PASS' 'the guest read the host nonce and the host read the guest nonce'
    } else {
        Show-Stderr 4
        Add-Result 4 'FAIL' "mounted/read=$readOk written=$wroteOk (see hvi-stage4.stdout and fsutil-volumeinfo.txt)"
    }
}

Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
public static class HviAfUnix {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    private struct SockAddrUn {
        public ushort family;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 108)] public byte[] path;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct WsaData {
        public ushort version; public ushort highVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string description;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 129)] public string systemStatus;
        public ushort maxSockets; public ushort maxUdpDg; public IntPtr vendorInfo;
    }
    [DllImport("ws2_32.dll")] private static extern int WSAStartup(ushort version, out WsaData data);
    [DllImport("ws2_32.dll")] private static extern IntPtr socket(int af, int type, int proto);
    [DllImport("ws2_32.dll")] private static extern int connect(IntPtr s, ref SockAddrUn addr, int len);
    [DllImport("ws2_32.dll")] private static extern int recv(IntPtr s, byte[] buf, int len, int flags);
    [DllImport("ws2_32.dll")] private static extern int setsockopt(IntPtr s, int level, int name, ref int val, int len);
    [DllImport("ws2_32.dll")] private static extern int closesocket(IntPtr s);
    [DllImport("ws2_32.dll")] private static extern int WSAGetLastError();
    // Connects to an AF_UNIX stream socket and reads once. Returns "connected,
    // recv=<n>" or an error naming the Winsock code.
    public static string ConnectAndRead(string path, int timeoutMs) {
        WsaData data;
        int rc = WSAStartup(0x0202, out data);
        if (rc != 0) return "WSAStartup failed " + rc;
        IntPtr s = socket(1, 1, 0);
        if (s == (IntPtr)(-1)) return "socket failed " + WSAGetLastError();
        SockAddrUn addr = new SockAddrUn();
        addr.family = 1;
        addr.path = new byte[108];
        byte[] p = Encoding.ASCII.GetBytes(path);
        if (p.Length >= 108) { closesocket(s); return "path too long"; }
        Array.Copy(p, addr.path, p.Length);
        if (connect(s, ref addr, 110) != 0) { int e = WSAGetLastError(); closesocket(s); return "connect failed " + e; }
        int tmo = timeoutMs;
        setsockopt(s, 0xffff, 0x1006, ref tmo, 4);
        byte[] buf = new byte[16];
        int n = recv(s, buf, buf.Length, 0);
        int err = (n < 0) ? WSAGetLastError() : 0;
        closesocket(s);
        if (n < 0) return "connected, recv failed " + err;
        return "connected, recv=" + n;
    }
}
'@

function Invoke-Stage5 {
    $sock = Join-Path $Out 'agent.sock'
    if (Test-Path -LiteralPath $sock) { Remove-Item -LiteralPath $sock -Force }
    $proc = Start-Hvi 5 @('--agent-sock', $sock)
    $stdout = Join-Path $Out 'hvi-stage5.stdout'
    try {
        $present = Wait-ForText $stdout 'HVI-SMOKE vsock (present|absent)' $TimeoutSec $proc
        $text = Read-Text $stdout
        if (-not $present) {
            Show-Stderr 5
            Add-Result 5 'FAIL' "the guest printed no vsock line within $TimeoutSec s"
            return
        }
        if ($text -match 'HVI-SMOKE vsock absent') {
            Show-Stderr 5
            Add-Result 5 'FAIL' 'the guest has no vsock transport bound to a device'
            return
        }
        if (-not (Wait-ForFile $sock 10)) {
            Show-Stderr 5
            Add-Result 5 'FAIL' 'hvi did not create the agent socket file'
            return
        }
        if ($AgentClient -ne '') {
            Add-Line $commandsFile "stage 5: $AgentClient $sock"
            $p = Start-Process -FilePath $AgentClient -ArgumentList ('"' + $sock + '"') -PassThru -NoNewWindow `
                -RedirectStandardOutput (Join-Path $Out 'agent-client.stdout') `
                -RedirectStandardError (Join-Path $Out 'agent-client.stderr')
            if (-not $p.WaitForExit(30000)) { Stop-Process -Id $p.Id -Force; Add-Result 5 'FAIL' 'the agent client timed out'; return }
            if ($p.ExitCode -eq 0) { Add-Result 5 'PASS' 'the agent client exited 0' }
            else { Add-Result 5 'FAIL' ('the agent client exited ' + $p.ExitCode) }
            return
        }
        $r = [HviAfUnix]::ConnectAndRead($sock, 10000)
        Add-Line $commandsFile "stage 5: connect $sock -> $r"
        Write-Host "     $r"
        # Nothing listens on guest vsock port 1024, so the device answers RST
        # and hvi closes the host side: connect succeeds, then recv returns 0.
        if ($r -eq 'connected, recv=0') {
            Add-Result 5 'PASS' 'connected, then closed by the bridge: bridge, device and guest vsock took part'
        } else {
            Show-Stderr 5
            Add-Result 5 'FAIL' $r
        }
    } finally {
        Stop-Hvi $proc
    }
}

function Save-HostInfo {
    $build = (Get-WmiObject Win32_OperatingSystem).BuildNumber
    $ver = & cmd.exe /c ver 2>&1
    Set-Content -Path (Join-Path $Out 'winver.txt') -Value (@($ver, "BuildNumber $build")) -Encoding ASCII
    $si = & systeminfo.exe 2>&1 | Select-String 'Hyper-V'
    Set-Content -Path (Join-Path $Out 'systeminfo-hyperv.txt') -Value $si -Encoding ASCII
}

Set-Content -Path $commandsFile -Value ('hvi smoke commands ' + (Get-Date -Format 'o')) -Encoding ASCII
Save-HostInfo

if (-not (Test-Prerequisites)) {
    Write-Host "Prerequisites failed; see $prereqFile"
    exit 2
}

foreach ($n in 1..5) {
    if ($stages -notcontains $n) {
        Add-Result $n 'SKIP' 'not selected'
        continue
    }
    if (($n -eq 3) -and (($Gvproxy -eq '') -or -not (Test-Path -LiteralPath $Gvproxy))) {
        Add-Result $n 'SKIP' 'needs -Gvproxy <gvproxy.exe>'
        continue
    }
    try {
        switch ($n) {
            1 { Invoke-Stage1 }
            2 { Invoke-Stage2 }
            3 { Invoke-Stage3 }
            4 { Invoke-Stage4 }
            5 { Invoke-Stage5 }
        }
    } catch {
        Write-Host ('stage ' + $n + ' raised: ' + $_.Exception.Message)
        Add-Result $n 'FAIL' ('script error: ' + $_.Exception.Message)
    }
}

Write-Host ''
# A stage ended outright leaves the record of its AppContainer grants, which
# the next hvi run revokes; say so rather than leave them unnoticed.
$records = @(Get-ChildItem (Join-Path $env:LOCALAPPDATA 'hvi\appcontainer') -Filter 'hvi.run.*.json' -ErrorAction SilentlyContinue)
if ($records.Count -gt 0) {
    Write-Host ("Note: " + $records.Count + " AppContainer grant record(s) left by stopped stages; the next hvi run revokes them.")
}
Write-Host ("Done: " + $script:results.Count + " stage line(s); folder: $Out")
if ($script:failed) { exit 1 }
exit 0
