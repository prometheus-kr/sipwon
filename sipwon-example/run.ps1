# Builds the SIPWON libraries, installs them into the local Maven repository,
# then builds and runs the example Spring Boot application.
#
# Prerequisites:
#   - JDK 25 and Maven on PATH
#   - A working HSM whose PKCS#11 library (cryptoki.dll) is reachable,
#     with a token/key matching src/main/resources/application.yml

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot

function Install-Module($pomPath) {
    Write-Host "Installing $pomPath ..." -ForegroundColor Cyan
    mvn -f $pomPath clean install -DskipTests
    if ($LASTEXITCODE -ne 0) {
        throw "Build failed: $pomPath"
    }
}

# 1) Install sipwon core + starter into the local repository
Install-Module "$repoRoot\sipwon\pom.xml"
Install-Module "$repoRoot\sipwon-starter\pom.xml"

# 2) Build and run the example
Write-Host "Starting example application..." -ForegroundColor Cyan
mvn -f "$PSScriptRoot\ex-sipwon\pom.xml" clean spring-boot:run
