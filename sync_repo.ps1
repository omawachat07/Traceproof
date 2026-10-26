<#
.SYNOPSIS
    TraceProof Git Synchronization Helper Script

.DESCRIPTION
    Provides automated and safe repository status checks, hook configuration,
    deliberate commit creation, and push retry helpers for TraceProof.

.EXAMPLE
    .\sync_repo.ps1 -Status
    .\sync_repo.ps1 -SetupHooks
    .\sync_repo.ps1 -Commit -Message "docs: update investigation playbooks"
    .\sync_repo.ps1 -Push
#>

[CmdletBinding()]
param (
    [Switch]$Status,
    [Switch]$SetupHooks,
    [Switch]$Commit,
    [String]$Message,
    [Switch]$Push,
    [Switch]$RetryPush
)

$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot

Set-Location $ProjectRoot

function Show-Header {
    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host "  TraceProof Git Synchronization Utility" -ForegroundColor Cyan
    Write-Host "==================================================================" -ForegroundColor Cyan
}

function Get-GitBranch {
    $branch = (git branch --show-current 2>&1).ToString().Trim()
    if (-not $branch) { $branch = "main" }
    return $branch
}

function Show-Status {
    Show-Header
    $currentBranch = Get-GitBranch
    Write-Host "Current Branch : " -NoNewline
    Write-Host "$currentBranch" -ForegroundColor Yellow

    $remotes = (git remote 2>&1)
    Write-Host "Remote 'origin': " -NoNewline
    if ($remotes -contains "origin") {
        $remoteUrl = (git remote get-url origin 2>&1).ToString().Trim()
        Write-Host "$remoteUrl" -ForegroundColor Green
    } else {
        Write-Host "Not configured" -ForegroundColor Red
        Write-Host "  [i] To publish to a private GitHub repository, run:" -ForegroundColor Yellow
        Write-Host "      gh repo create traceproof --private --source=. --remote=origin --push" -ForegroundColor White
    }

    $hooksPath = (git config --get core.hooksPath 2>&1).ToString().Trim()
    Write-Host "Git Hooks Path : " -NoNewline
    if ($hooksPath -eq ".githooks") {
        Write-Host ".githooks (Active)" -ForegroundColor Green
    } else {
        Write-Host "Not configured ($hooksPath)" -ForegroundColor Yellow
        Write-Host "  [i] Run .\sync_repo.ps1 -SetupHooks to activate automatic push on commit." -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "Repository Status:" -ForegroundColor Cyan
    git status -sb
    Write-Host ""
}

function Setup-Hooks {
    Show-Header
    Write-Host "[*] Configuring Git core.hooksPath to '.githooks'..." -ForegroundColor Cyan
    git config core.hooksPath .githooks
    $configured = git config --get core.hooksPath
    if ($configured -eq ".githooks") {
        Write-Host "[+] Local Git post-commit hook successfully activated (.githooks)." -ForegroundColor Green
        Write-Host "    Every subsequent local git commit will automatically attempt an upstream push." -ForegroundColor Gray
    } else {
        Write-Host "[-] Failed to set core.hooksPath." -ForegroundColor Red
    }
}

function Do-Push {
    Show-Header
    $currentBranch = Get-GitBranch
    $remotes = (git remote 2>&1)
    if ($remotes -notcontains "origin") {
        Write-Host "[-] Error: No 'origin' remote is currently configured." -ForegroundColor Red
        Write-Host "    To create and link your private repository, run:" -ForegroundColor Yellow
        Write-Host "    gh repo create traceproof --private --source=. --remote=origin --push" -ForegroundColor White
        return
    }

    Write-Host "[*] Pushing current branch '$currentBranch' to origin..." -ForegroundColor Cyan
    $upstream = (git rev-parse --abbrev-ref --symbolic-full-name "@{u}" 2>&1)
    if ($LASTEXITCODE -ne 0 -or -not $upstream) {
        git push -u origin $currentBranch
    } else {
        git push origin $currentBranch
    }

    if ($LASTEXITCODE -eq 0) {
        Write-Host "[+] Successfully pushed to origin/$currentBranch." -ForegroundColor Green
    } else {
        Write-Host "[-] Push failed. Please check network connectivity or GitHub CLI authentication." -ForegroundColor Red
        Write-Host "    To authenticate GitHub CLI: gh auth login" -ForegroundColor Yellow
    }
}

function Do-Commit {
    if (-not $Message) {
        Write-Host "[-] Error: A commit message is required. Example: .\sync_repo.ps1 -Commit -Message 'feat: add rule'" -ForegroundColor Red
        return
    }

    Show-Header
    Write-Host "[*] Checking staged changes..." -ForegroundColor Cyan
    $staged = git diff --cached --name-only
    if (-not $staged) {
        Write-Host "[!] Notice: No files are currently staged for commit." -ForegroundColor Yellow
        Write-Host "    Stage specific files with: git add <path>" -ForegroundColor Gray
        Write-Host "    Or stage all modified source files with: git add ." -ForegroundColor Gray
        return
    }

    Write-Host "[*] Committing staged changes..." -ForegroundColor Cyan
    git commit -m $Message
    # The post-commit hook will automatically run and attempt push
}

# Command dispatch
if ($SetupHooks) {
    Setup-Hooks
} elseif ($Commit) {
    Do-Commit
} elseif ($Push -or $RetryPush) {
    Do-Push
} else {
    Show-Status
}
