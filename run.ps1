$ErrorActionPreference = 'Stop'

$venvDirectory = Join-Path $PSScriptRoot '.venv'
$venvPython = Join-Path $venvDirectory 'Scripts\python.exe'
if (-not (Test-Path -LiteralPath $venvPython)) {
    $launcher = Get-Command py -ErrorAction SilentlyContinue
    if ($launcher) {
        & $launcher.Source -3 -m venv $venvDirectory
    } else {
        $python = Get-Command python -ErrorAction SilentlyContinue
        if (-not $python) {
            throw '未找到 Python 3.11 或更高版本。请先安装 Python 后重新运行。'
        }
        & $python.Source -m venv $venvDirectory
    }
    if ($LASTEXITCODE -ne 0) {
        throw '创建 Python 虚拟环境失败。请确认 Python 3.11 或更高版本已正确安装。'
    }
}

& $venvPython -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>$null
if ($LASTEXITCODE -ne 0) {
    throw '需要 Python 3.11 或更高版本。若 .venv 使用了较旧版本，请删除 .venv 后重新运行。'
}

$requirements = Join-Path $PSScriptRoot 'requirements.txt'
$requirementsHash = (& $venvPython -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' $requirements).Trim()
if ($LASTEXITCODE -ne 0) {
    throw '读取依赖清单失败。'
}
$requirementsMarker = Join-Path $venvDirectory '.requirements.sha256'
$installedHash = if (Test-Path -LiteralPath $requirementsMarker) { (Get-Content -LiteralPath $requirementsMarker -Raw).Trim() } else { '' }
& $venvPython -c 'import dns' 2>$null
if ($LASTEXITCODE -ne 0) {
    $installedHash = ''
}
if ($installedHash -ne $requirementsHash) {
    Write-Host '正在安装或更新 DNS Alternative 依赖…'
    & $venvPython -m pip install --disable-pip-version-check -r $requirements
    if ($LASTEXITCODE -ne 0) {
        throw '依赖安装失败。请检查网络或 pip 配置后重新运行。'
    }
    Set-Content -LiteralPath $requirementsMarker -Value $requirementsHash -NoNewline -Encoding ascii
}

& $venvPython (Join-Path $PSScriptRoot 'server.py')
