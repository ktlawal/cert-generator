<#
.SYNOPSIS
    Proves one certificate can go from the lab machine to SharePoint through
    the Power Automate flow: stored page -> PDF with Edge -> the flow.

.DESCRIPTION
    The proof before the upload task is built. Run it as SYSTEM (see HANDOFF,
    "SharePoint upload: proof"), because that is how the task will run: with
    nobody signed in, no browser profile and SYSTEM's own network settings.

    1. Reads the stored page of one certificate (as issued) and its serial
       from the register.
    2. Renders it to a one-page PDF with Edge, headless, in a private
       profile under the data folder.
    3. Sends the PDF to the flow as JSON, with the shared key in the
       x-applecert-key header, and prints the flow's answer.

    The flow's address and the shared key come from the config file
    (SharePointFlowUrl, SharePointFlowKey). Both are secrets: only their
    lengths are printed, never their values.

    Nothing in the register changes. The PDF is kept under
    <DataPath>\upload-work so it can be opened and checked.

.EXAMPLE
    .\Test-SharePointUpload.ps1 -Id AC-2026-000001

.EXAMPLE
    .\Test-SharePointUpload.ps1 -Id AC-2026-000001 -PdfPath C:\ProgramData\AppleCert\upload-work\from-user.pdf

    Skips Edge and sends a PDF made earlier: checks only the flow.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Id,
    [string]$ConfigPath = 'C:\ProgramData\AppleCert\config.json',
    # Found in the usual places when not given.
    [string]$EdgePath,
    # Send this PDF instead of making one with Edge: proves the account the
    # script runs as can reach the flow, whatever Edge does.
    [string]$PdfPath
)

Import-Module (Join-Path $PSScriptRoot 'AppleCert.psm1') -Force -ErrorAction Stop

function Show-Step([string]$Label, [string]$Value, [string]$Color = 'Gray') {
    Write-Host ("  {0,-22} {1}" -f $Label, $Value) -ForegroundColor $Color
}
function Stop-Test([string]$Message) {
    Write-Host ""
    Write-Host "  FAILED: $Message" -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "SharePoint upload test" -ForegroundColor Cyan
Show-Step 'Runtime'    "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"
Show-Step 'Running as' ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)

# --- Config: the usual values, plus the flow's address and key ------------
try { $config = Import-AppleCertConfig -Path $ConfigPath }
catch { Stop-Test $_.Exception.Message }
$raw = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
$flowUrl = ([string](Get-DataProperty $raw 'SharePointFlowUrl')).Trim()
$flowKey = ([string](Get-DataProperty $raw 'SharePointFlowKey')).Trim()
if ($flowUrl -notmatch '^https://[^\s/]+/') { Stop-Test 'SharePointFlowUrl in the config must be the flow''s https address.' }
if ($flowKey.Length -lt 32)               { Stop-Test 'SharePointFlowKey in the config must be the shared key (at least 32 characters).' }
Show-Step 'Flow address' "$($flowUrl.Length) characters (host $(([uri]$flowUrl).Host))"
Show-Step 'Shared key'   "$($flowKey.Length) characters"

# --- The certificate, as issued ----------------------------------------
if (-not (Test-CertificateId $Id)) { Stop-Test "Not a certificate ID: $Id" }
$bytes = Get-IssuedCertificate -DataPath $config.DataPath -Id $Id
if ($null -eq $bytes) { Stop-Test "No stored certificate $Id." }
$row = @(Get-CertificateRegister -DataPath $config.DataPath | Where-Object { $_.CertificateID -ceq $Id })[0]
if ($null -eq $row) { Stop-Test "$Id is not in the register." }
# The same name Save as PDF suggests, so a copy saved by hand is the same file.
$fileName = (Get-CertificateTitle -Id $Id -Serial $row.SerialNumber) + '.pdf'
Show-Step 'Certificate' "$Id, serial $($row.SerialNumber)"

if ($PdfPath) {
    # --- An existing PDF: Edge is skipped -----------------------------------
    if (-not (Test-Path -LiteralPath $PdfPath -PathType Leaf)) { Stop-Test "No PDF at $PdfPath." }
    $pdf = $PdfPath
    $run = [pscustomobject]@{ Seconds = 0 }
    $usedNoSandbox = $false
    $how = 'existing file, Edge skipped'
}
else {
    # --- PDF with Edge --------------------------------------------------------
    if (-not $EdgePath) {
        $EdgePath = @(
            (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'),
            (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe')
        ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
    }
    if (-not $EdgePath -or -not (Test-Path -LiteralPath $EdgePath)) { Stop-Test 'Microsoft Edge was not found. Pass -EdgePath.' }

    $work = Join-Path $config.DataPath 'upload-work'
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $html    = Join-Path $work "$Id.html"
    # Rendered under the ID alone: no spaces, so no quoting to get wrong. The
    # name with the serial is only the name it is uploaded under.
    $pdf     = Join-Path $work "$Id.pdf"
    [IO.File]::WriteAllBytes($html, $bytes)

    # Start-Process joins its arguments with spaces, so a path is quoted only
    # when it has a space in it (a DataPath somewhere other than the default).
    function Format-PathArg([string]$Path) {
        if ($Path -match '\s') { return "`"$Path`"" }
        $Path
    }
    $pageUri = (New-Object System.UriBuilder -ArgumentList 'file', '', -1, $html.Replace('\', '/')).Uri.AbsoluteUri
    if ($pageUri -notmatch '^file:///') { Stop-Test "Could not build a file address for $html." }

    function Invoke-EdgePdf {
        <#
            One headless Edge run: the page to $pdf, within 60 s. Edge's own log
            (stderr) goes to a file beside it, so a failure can say why.
            Returns Ok, TimedOut, ExitCode, Seconds, LogTail and LogPath.
        #>
        param([string[]]$ExtraArgs = @(), [string]$Label)
        if (Test-Path -LiteralPath $pdf) { Remove-Item -LiteralPath $pdf -Force }
        # A fresh profile every run. With a shared one, a copy of Edge left behind
        # by an earlier run takes the page instead, and prints its own blank tab.
        $edgeProfile = Join-Path $work ('edge-' + [Guid]::NewGuid().ToString('n'))
        $logOut = Join-Path $work "edge-$Label-out.log"
        $logErr = Join-Path $work "edge-$Label-err.log"
        $logKeep = Join-Path $work "edge-$Label.log"
        # --do-not-de-elevate: started from an elevated window, Edge otherwise
        # hands itself to a non-elevated copy and exits at once (code 0), and that
        # copy may not write to the locked data folder, so no PDF ever appears.
        $edgeArgs = @('--headless', '--do-not-de-elevate', '--disable-gpu', '--no-first-run', '--no-pdf-header-footer',
                      '--enable-logging', '--v=1') + $ExtraArgs +
                    @("--user-data-dir=$(Format-PathArg $edgeProfile)", "--print-to-pdf=$(Format-PathArg $pdf)", $pageUri)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            $proc = Start-Process -FilePath $EdgePath -ArgumentList $edgeArgs -PassThru -NoNewWindow `
                        -RedirectStandardOutput $logOut -RedirectStandardError $logErr -ErrorAction Stop
        }
        catch { Stop-Test "Edge could not be started: $($_.Exception.Message)" }
        # Windows PowerShell 5.1 reports no exit code for a redirected process
        # unless its handle is taken while it runs.
        $null = $proc.Handle
        $finished = $proc.WaitForExit(60000)
        if (-not $finished) {
            # Edge runs as several processes: stop them all, not just the first.
            & taskkill.exe /PID $proc.Id /T /F 2>&1 | Out-Null
            try { $proc.Kill() } catch { }
        }
        else {
            # A PDF can land a moment after the first process exits: give it 10 s.
            $graceUntil = (Get-Date).AddSeconds(10)
            while (-not (Test-Path -LiteralPath $pdf) -and (Get-Date) -lt $graceUntil) { Start-Sleep -Milliseconds 250 }
        }
        $sw.Stop()
        # On Windows Edge writes its log to chrome_debug.log in the profile, not
        # to the console. Keep it (and anything it did print) before the profile
        # goes, as edge-<label>.log.
        $lines = @()
        $debugLog = Join-Path $edgeProfile 'chrome_debug.log'
        foreach ($f in @($debugLog, $logErr, $logOut)) {
            if (Test-Path -LiteralPath $f) { $lines += @(Get-Content -LiteralPath $f -ErrorAction SilentlyContinue | Where-Object { $_.Trim() }) }
        }
        if ($lines.Count -eq 0 -and (Test-Path -LiteralPath $edgeProfile)) {
            $lines += "(no log; the profile folder holds: $((@(Get-ChildItem -LiteralPath $edgeProfile -Name) | Select-Object -First 12) -join ', '))"
        }
        elseif ($lines.Count -eq 0) {
            $lines += '(no log, and Edge did not create its profile folder at all)'
        }
        $lines | Set-Content -LiteralPath $logKeep -Encoding UTF8
        Remove-Item -LiteralPath $edgeProfile -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $logOut, $logErr -Force -ErrorAction SilentlyContinue
        $code = $null
        if ($finished) { try { $code = $proc.ExitCode } catch { } }
        # The lines most likely to say why: errors first, else the last few.
        $tail = @($lines | Where-Object { $_ -match 'ERROR|FATAL|denied|cannot|failed' } | Select-Object -Last 8)
        if ($tail.Count -eq 0) { $tail = @($lines | Select-Object -Last 8) }
        [pscustomobject]@{
            Ok = (Test-Path -LiteralPath $pdf); TimedOut = (-not $finished); ExitCode = $code
            Seconds = $sw.Elapsed.TotalSeconds; LogTail = $tail; LogPath = $logKeep
        }
    }

    function Show-EdgeFailure($Run, [string]$Label) {
        $why = "exited (code $($Run.ExitCode)) without writing a PDF"
        if ($Run.TimedOut) { $why = 'did not finish within 60 seconds' }
        Show-Step "Edge ($Label)" $why 'Yellow'
        foreach ($line in $Run.LogTail) {
            $l = [string]$line
            if ($l.Length -gt 200) { $l = $l.Substring(0, 200) + '...' }
            Write-Host "      $l" -ForegroundColor DarkGray
        }
        Write-Host "      (full log: $($Run.LogPath))" -ForegroundColor DarkGray
    }

    # First as the upload task would want it; if that fails, once more with
    # Edge's sandbox off, which is what most often stops Edge running as SYSTEM.
    # The page is our own stored certificate, nothing from the web.
    $run = Invoke-EdgePdf -Label 'normal'
    $usedNoSandbox = $false
    if (-not $run.Ok) {
        Show-EdgeFailure $run 'normal'
        $run = Invoke-EdgePdf -Label 'no-sandbox' -ExtraArgs @('--no-sandbox')
        if (-not $run.Ok) {
            Show-EdgeFailure $run 'no sandbox'
            Remove-Item -LiteralPath $html -Force -ErrorAction SilentlyContinue
            Stop-Test "Edge made no PDF, with or without its sandbox. Its logs are in $work."
        }
        $usedNoSandbox = $true
    }
    Remove-Item -LiteralPath $html -Force -ErrorAction SilentlyContinue
    $how = 'Edge'
    if ($usedNoSandbox) { $how = 'Edge, sandbox off' }
}

$pdfBytes = [IO.File]::ReadAllBytes($pdf)
$head = [Text.Encoding]::ASCII.GetString($pdfBytes, 0, [Math]::Min(5, $pdfBytes.Length))
if ($head -ne '%PDF-') { Stop-Test "$pdf is not a PDF." }
# The PDF's title is the page's <title>, which starts with the certificate ID.
# Anything else (a blank "New Tab", an error page) is not this certificate.
$pdfText = [Text.Encoding]::ASCII.GetString($pdfBytes)
$utf16Id = -join ([Text.Encoding]::BigEndianUnicode.GetBytes($Id) | ForEach-Object { $_.ToString('X2') })
if (-not ($pdfText.Contains("/Title ($Id ") -or $pdfText.Contains("FEFF$utf16Id"))) {
    $shownTitle = '(none)'
    if ($pdfText -match '/Title \(([^)]{0,60})') { $shownTitle = $Matches[1] }
    Stop-Test "The PDF is of something else, titled '$shownTitle', not certificate $Id."
}
$pages = ([regex]::Matches($pdfText, '/Type\s*/Page[^s]')).Count
$pageColor = 'Green'
if ($pages -ne 1) { $pageColor = 'Yellow' }
Show-Step 'PDF' ("{0:N0} KB, {1} page(s), {2:N1} s ({3}) - {4}" -f ($pdfBytes.Length / 1KB), $pages, $run.Seconds, $how, $pdf) $pageColor

# --- Send it to the flow ------------------------------------------------
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$body = @{ fileName = $fileName; contentBase64 = [Convert]::ToBase64String($pdfBytes) } | ConvertTo-Json -Compress
try {
    $resp = Invoke-WebRequest -Uri $flowUrl -Method Post -Body $body -ContentType 'application/json' `
                -Headers @{ 'x-applecert-key' = $flowKey } -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
    $status = [int]$resp.StatusCode
    $answer = [string]$resp.Content
}
catch {
    $status = 0
    if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
    $answer = $_.Exception.Message
    if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $answer = $_.ErrorDetails.Message }
}
if ($answer.Length -gt 200) { $answer = $answer.Substring(0, 200) + '...' }

Write-Host ""
switch ($status) {
    200     { Write-Host "  SENT: the flow saved $fileName. Check the SharePoint repository." -ForegroundColor Green; exit 0 }
    403     { Write-Host "  REFUSED by the flow (403): the shared key or the file name did not pass its check." -ForegroundColor Yellow }
    0       { Write-Host "  NO ANSWER from the flow: $answer" -ForegroundColor Red }
    default { Write-Host "  The flow answered HTTP ${status}: $answer" -ForegroundColor Yellow }
}
exit 2
