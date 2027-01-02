#Requires -Version 7.2
<#
.SYNOPSIS
Compare the saved XCA review queue with public GitHub data.
.DESCRIPTION
Uses anonymous HTTPS GET requests. Does not update the queue, change Git refs,
submit reviews, start workflows or open pull requests.
#>
[CmdletBinding()]
param([uri]$Proxy)

$ErrorActionPreference = 'Stop'
$queue = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'queue.json') -Raw | ConvertFrom-Json
$fork = 'compsec-se/xca'
$upstream = 'chris2511/xca'
if ($queue.fork -ne $fork -or $queue.upstream -ne $upstream -or $queue.target -ne 'main') {
    throw 'Unexpected repository or target.'
}

function Read-GitHub([string]$Path) {
    $request = @{
        Uri = "https://api.github.com/repos/$Path"
        Headers = @{ Accept = 'application/vnd.github+json'; 'Cache-Control' = 'no-cache' }
        Method = 'Get'
        TimeoutSec = 30
        MaximumRedirection = 0
    }
    if ($Proxy) { $request.Proxy = $Proxy }
    # Emit one record per entry for endpoints that return an array.
    $result = Invoke-RestMethod @request
    return $result
}

function Read-Pull([int]$Number) {
    $pr = Read-GitHub "$upstream/pulls/$Number"
    if ($pr.number -ne $Number) { throw "Unexpected response for PR #$Number" }
    $state = if ($pr.merged) { 'merged' } else { $pr.state }
    [pscustomobject]@{ Number = $Number; State = $state; Head = $pr.head.sha; Target = $pr.base.ref }
}

$main = (Read-GitHub "$upstream/branches/main").commit.sha
if ($main -notmatch '^[0-9a-f]{40}$') { throw 'Cannot identify upstream main.' }
$branches = @(Read-GitHub "$fork/branches?per_page=100")
if (!$branches.Count -or $branches.Count -ge 100) { throw 'Check fork branch pagination.' }
$open = @(Read-GitHub "$upstream/pulls?state=open&per_page=100")
if ($open.Count -ge 100) { throw 'Check upstream pull request pagination.' }
$byRunId = @{}
# Fetch recent runs together to stay within the anonymous request budget.
$recent = Read-GitHub "$fork/actions/runs?per_page=100"
foreach ($entry in $recent.workflow_runs) {
    $byRunId[[long]$entry.id] = $entry
}
$known = @{}
foreach ($item in $queue.changes) {
    if ($item.upstreamPr) { $known[$item.id] = Read-Pull $item.upstreamPr }
}
$watch = foreach ($link in $queue.watch) {
    $pr = Read-Pull $link.pr
    [pscustomobject]@{
        Number = $pr.Number
        State = $pr.State
        HeadChanged = $pr.Head -ne $link.head
        Affected = $link.affected
    }
}
$changes = foreach ($item in $queue.changes) {
    $head = ($branches | Where-Object { $_.name -ceq $item.branch }).commit.sha
    $state = if (!$head) { 'missing' } elseif ($head -ceq $item.commit) { 'pinned' } else { 'changed' }
    $notes = @()
    if ($state -ne 'pinned') { $notes += 'Review the fork branch.' }
    $pr = $known[$item.id]
    $openPRs = @($open | Where-Object {
        $_.head.repo.full_name -eq $fork -and $_.head.ref -ceq $item.branch
    } | ForEach-Object { $_.number })
    if ($pr -and ($pr.Head -ne $item.commit -or $pr.Target -ne $queue.target)) {
        $notes += 'The tracked PR has changed.'
    }
    if ($openPRs.Count -and !$pr) { $notes += 'An upstream PR exists. Update the queue.' }
    $pending = @()
    foreach ($dependency in $item.dependsOn) {
        if ($dependency -notin $queue.changes.id -or $dependency -eq $item.id) {
            throw "Invalid prerequisite $dependency for $($item.id)"
        }
        $parent = $known[$dependency]
        if (!$parent -or $parent.State -ne 'merged') {
            $pending += $dependency
            $notes += "Check prerequisite $dependency."
        }
    }
    if ($item.dependsOn -and !$pending.Count) {
        $notes += 'Check integration and the three-dot diff before preparing a new branch.'
    }
    foreach ($w in $watch) {
        if ($item.id -in $w.Affected) { $notes += "Review overlap with #$($w.Number) ($($w.State))." }
    }
    if ($item.ciOnly) { $notes += 'Integration for CI only. Do not submit the branch.' }
    $ci = 'untracked'
    $runBranch = if ($item.runBranch) { $item.runBranch } else { $item.branch }
    if ($item.run) {
        $run = $byRunId[[long]$item.run]
        if (!$run) { $run = Read-GitHub "$fork/actions/runs/$([long]$item.run)" }
        if ($run.id -ne $item.run -or $run.head_sha -cne $item.commit -or
            $run.head_branch -cne $runBranch -or $run.name -cne 'CMake' -or
            $run.event -cne 'push' -or $run.repository.full_name -ne $fork) {
            throw "Unexpected workflow revision for $($item.id)"
        }
        $ci = if ($run.conclusion) { $run.conclusion } else { $run.status }
    }
    [pscustomobject]@{
        Id = $item.id
        Branch = $state
        OpenPRs = $openPRs
        TrackedPR = $pr
        PendingPrerequisites = $pending
        RunId = $item.run
        RunBranch = $runBranch
        PinnedRun = $ci
        Notes = $notes
    }
}
[pscustomobject]@{
    CheckedUtc = [DateTime]::UtcNow.ToString('o')
    Main = $main
    MainChanged = $main -ne $queue.reviewedMain
    ForkMain = ($branches | Where-Object name -CEQ 'main').commit.sha
    Watch = @($watch)
    Changes = $changes
}
