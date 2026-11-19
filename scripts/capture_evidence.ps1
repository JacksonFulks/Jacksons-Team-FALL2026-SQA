# Render the actual local execution reports using an installed browser.
$ErrorActionPreference = 'Stop'
$sqaRoot = Split-Path -Parent $PSScriptRoot
$sqaBrowsers = @(
    'C:\Program Files\Google\Chrome\Application\chrome.exe',
    'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
)
$sqaBrowser = $sqaBrowsers | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $sqaBrowser) { throw 'Install Chrome or Edge, or capture the HTML reports manually.' }
$sqaScreenshots = Join-Path $sqaRoot 'evidence\screenshots'
New-Item -ItemType Directory -Path $sqaScreenshots -Force | Out-Null
$sqaProfile = Join-Path $sqaRoot '.qa-browser'
$sqaPages = @(
    @{ Source = 'report.html'; Image = 'local-checks.png'; Size = '1280,1450' },
    @{ Source = 'forensics.html'; Image = 'local-forensics.png'; Size = '1280,1900' }
)
foreach ($sqaPage in $sqaPages) {
    $sqaSource = Join-Path $sqaRoot ('evidence\local\' + $sqaPage.Source)
    if (-not (Test-Path -LiteralPath $sqaSource)) { throw 'Run scripts/run_checks.py first.' }
    $sqaUri = [System.Uri]::new($sqaSource).AbsoluteUri
    $sqaImage = Join-Path $sqaScreenshots $sqaPage.Image
    $sqaArguments = @(
        '--headless', '--disable-gpu', '--disable-background-networking',
        '--no-first-run', '--no-default-browser-check',
        ('--user-data-dir="' + $sqaProfile + '"'),
        ('--screenshot="' + $sqaImage + '"'),
        ('--window-size=' + $sqaPage.Size), $sqaUri
    )
    $sqaProcess = Start-Process -FilePath $sqaBrowser -ArgumentList $sqaArguments -WindowStyle Hidden -Wait -PassThru
    if ($sqaProcess.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $sqaImage)) {
        throw ('Screenshot capture failed: ' + $sqaPage.Source)
    }
    Write-Output $sqaImage
}
