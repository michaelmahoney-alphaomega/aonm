param(
    [string]$DatabaseName = "aonm_integration_test",
    [string]$AdminUser = "postgres",
    [string]$HostName = "localhost",
    [ValidateRange(1, 65535)]
    [int]$Port = 5432
)

$ErrorActionPreference = "Stop"

if ($DatabaseName -notmatch '^[a-zA-Z_][a-zA-Z0-9_]{0,62}$') {
    throw "DatabaseName must be a simple PostgreSQL identifier (letters, digits, underscores)."
}
if ($AdminUser -notmatch '^[a-zA-Z_][a-zA-Z0-9_]{0,62}$') {
    throw "AdminUser must be a simple PostgreSQL identifier (letters, digits, underscores)."
}

$psqlCommand = Get-Command psql -ErrorAction SilentlyContinue
if ($psqlCommand) {
    $psqlPath = $psqlCommand.Source
} else {
    $postgresRoot = Join-Path $env:ProgramFiles "PostgreSQL"
    $psqlPath = Get-ChildItem $postgresRoot -Directory -ErrorAction SilentlyContinue |
        Sort-Object {
            $versionName = $_.Name
            if ($versionName -match '^\d+$') {
                $versionName = "$versionName.0"
            }
            [version]$versionName
        } -Descending |
        ForEach-Object { Join-Path $_.FullName "bin\psql.exe" } |
        Where-Object { Test-Path $_ } |
        Select-Object -First 1
}
if (-not $psqlPath) {
    throw "Could not find psql. Add PostgreSQL's bin directory to PATH or install PostgreSQL."
}

$createdbPath = Join-Path (Split-Path $psqlPath) "createdb.exe"
if (-not (Test-Path $createdbPath)) {
    throw "Could not find createdb.exe beside psql.exe."
}

$connectionArgs = @(
    "-X", "-w", "-v", "ON_ERROR_STOP=1",
    "-h", $HostName, "-p", "$Port", "-U", $AdminUser
)
$databaseExists = & $psqlPath @connectionArgs -d postgres -A -t -c `
    "SELECT 1 FROM pg_database WHERE datname = '$DatabaseName'"
if ($LASTEXITCODE -ne 0) {
    throw "Could not connect to PostgreSQL. Configure credentials in pgpass.conf or PGPASSWORD."
}

$databaseExists = (@($databaseExists) -join "").Trim()
if ($databaseExists -ne "1") {
    & $createdbPath -w -h $HostName -p "$Port" -U $AdminUser -O $AdminUser $DatabaseName
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to create database '$DatabaseName'."
    }
}

$migrationPath = Join-Path $PSScriptRoot "..\migrations\001_postgres_fencing.sql"
& $psqlPath @connectionArgs -d $DatabaseName -f $migrationPath
if ($LASTEXITCODE -ne 0) {
    throw "Failed to apply migrations/001_postgres_fencing.sql to '$DatabaseName'."
}

$env:AONM_POSTGRES_TEST_DSN = "host=$HostName port=$Port dbname=$DatabaseName user=$AdminUser"
python -m unittest discover -s tests -p test_postgres_integration.py -v
if ($LASTEXITCODE -ne 0) {
    throw "PostgreSQL integration tests failed."
}
