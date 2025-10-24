
# BAsedate for task
$now = Get-Date "2024-10-14"


#rotmap (runs the script from the folder "Network_configs" )
$root = Join-Path (Get-Location) "network_configs"


#get all .conf, .rules and .log files
$files = Get-ChildItem -Path $root -Recurse -File |
Where-Object { $_.Extension -in ".conf", ".rules", ".log" }


#Show name of files by size and last changed
Write-Host "LISTA KONFIGURATIONSFILER (.conf, .rules, .log)"
Write-Host $("-" * 60)
$files | ForEach-Object {
    $rel = $_.FullName.Split('network_configs')[1].TrimStart('\', '/')
    Write-Host "$rel`t$($_.Length) bytes`t$($_.LastWriteTime)"
}


#Summary per file type 
Write-Host ""
Write-Host "FILTYPER OCH ANTAL"
Write-Host $("-" * 40)
$byType = $files | Group-Object -Property Extension
foreach ($t in $byType) {
    Write-Host "Filändelse: $($t.Name), $($t.Count) st"
}


#recently changed last 7 days
$weekAgo = $now.AddDays(-7)

Write-Host ""
Write-Host "NYLIGEN ÄNDRADE FILER (senaste 7 dagarna, sorterat på ändringstid)"
Write-Host $("-" * 70)
Get-ChildItem -Path $root -Recurse -File |
Where-Object { $_.LastWriteTime -gt $weekAgo } |
Sort-Object -Property LastWriteTime -Descending |
ForEach-Object {
    $rel = $_.FullName.Split('network_configs')[1].TrimStart('\', '/')
    Write-Host "$rel`t$($_.LastWriteTime)"
}

#sort files after type, amount + total size
Write-Host ""
Write-Host "FILTYPER – ANTAL OCH TOTAL STORLEK (MB)"
Write-Host $("-" * 60)
$allFiles = Get-ChildItem -Path $root -Recurse -File
$grouped = $allFiles | Group-Object -Property Extension
foreach ($g in $grouped) {
    ##Loop all file types and show anount + size
    $totalBytes = ($g.Group | Measure-Object -Property Length -Sum).Sum
    $totalMB = [math]::Round(($totalBytes / 1MB), 2)
    Write-Host "Ext: $($g.Name)  Antal: $($g.Count)  Totalt: $totalMB MB"
}


#5 Biggest loggfiles in MB
Write-Host ""
Write-Host "5 STÖRSTA LOGGFILERNA"
Write-Host $("-" * 40)
Get-ChildItem -Path $root -Recurse -File -Filter *.log |
Sort-Object -Property Length -Descending | ## sort logfiles after size
Select-Object -First 5 |                  ## pick 5 biggest
ForEach-Object { ## Write name and size in GB in terminal
    $rel = $_.FullName.Split('network_configs')[1].TrimStart('\', '/')
    $sizeMB = [math]::Round(($_.Length / 1MB), 2)
    Write-Host "$rel`t$sizeMB MB"
}





#Search for ip-addresses in conf-files
Write-Host ""
Write-Host "UNIKA IP-ADRESSER FUNNA I .conf-FILER"
Write-Host $("-" * 50)
$ipMatches = Get-ChildItem -Path $root -Filter "*.conf" -Recurse |
Select-String -Pattern "192." -SimpleMatch #Find rows with 192 in it. only way i found to find IP that was reasonable. 
Select-Object -ExpandProperty Matches | #brings out the row with the match
ForEach-Object { $_.Value } | #removes doubles
Sort-Object -Unique
$ipMatches | ForEach-Object { Write-Host $_ }# writes all rowes that contain IP


#Find securityproblems in logs
Write-Host ""
Write-Host "SÄKERHETSPROBLEM I LOGGFILER (ERROR, FAILED, DENIED)"
Write-Host $("-" * 60)
$patterns = "ERROR", "FAILED", "DENIED"
$logFiles = Get-ChildItem -Path $root -Filter "*.log" -Recurse
foreach ($log in $logFiles) {
    #go through all log files and count how many times the words happen
    $counts = @{}
    foreach ($p in $patterns) {
        $count = (Select-String -Path $log.FullName -Pattern $p -SimpleMatch | Measure-Object).Count
        $counts[$p] = $count
    }
    $rel = $log.FullName.Split('network_configs')[1].TrimStart('\', '/')
    Write-Host "$rel`tERROR: $($counts['ERROR'])  FAILED: $($counts['FAILED'])  DENIED: $($counts['DENIED'])"
}


#Export file-inventory to CSV file
Write-Host ""
Write-Host "SKAPAR CSV-FIL: config_inventory.csv"
Write-Host $("-" * 40)
$confFiles = Get-ChildItem -Path $root -Recurse -File |
Where-Object { $_.Extension -in ".conf", ".rules", ".log" } | ##get all relevant files
Select-Object Name,#get namn + info for export
@{Name = "RelativSökväg"; Expression = { ($_.FullName.Split('network_configs')[1].TrimStart('\', '/')) } },
@{Name = "StorlekBytes"; Expression = { $_.Length } },
@{Name = "SenastÄndrad"; Expression = { $_.LastWriteTime } }

$confFiles | Export-Csv -Path "config_inventory.csv" -NoTypeInformation -Encoding UTF8 ##Write to csv-file
Write-Host "Export klar: config_inventory.csv"  #confirmation in terminal




# Base and rot
$now = Get-Date "2024-10-14"
$root = Join-Path (Get-Location) "network_configs"

# ------------------------------------------------------------

#Function : Find-SecureityIssues
#Search for PW and secret
# ------------------------------------------------------------
function Find-SecurityIssues {
    param(
        [string]$SearchRoot
    )
    $patterns = @(
        @{ Issue = "cleartext password/secret"; Pattern = "\b(password|secret)\b" },
        @{ Issue = "snmp community (public/private)"; Pattern = "\b(public|private)\b" },
        @{ Issue = "enable password (unencrypted)"; Pattern = "enable\s+password\b" }
    )

    $targetFiles = Get-ChildItem -Path $SearchRoot -Recurse -File -Filter *.conf
    $results = @()

    foreach ($f in $targetFiles) {
        foreach ($p in $patterns) {
            $hits = Select-String -Path $f.FullName -Pattern $p.Pattern -AllMatches
            foreach ($h in $hits) {
                $results += [pscustomobject]@{
                    File    = $f.FullName.Split('network_configs')[1].TrimStart('\', '/')
                    Line    = $h.LineNumber
                    Issue   = $p.Issue
                    Match   = $h.Matches.Value -join ", "
                    Preview = $h.Line
                }
            }
        }
    }
    $results
}

# ------------------------------------------------------------
# Logganalysys
# ------------------------------------------------------------
$lines = @()
$lines += "SECURITY AUDIT"
$lines += ("-" * 60)
$lines += ""

# Summary per log file
$lines += "ERROR summary per log file:"
$logFiles = Get-ChildItem -Path $root -Recurse -File -Filter *.log
$totalError = 0
foreach ($lf in $logFiles) {
    $cnt = (Select-String -Path $lf.FullName -Pattern "ERROR" -SimpleMatch | Measure-Object).Count
    $totalError += $cnt
    $rel = $lf.FullName.Split('network_configs')[1].TrimStart('\', '/')
    $lines += ("  {0} : {1}" -f $rel, $cnt)
}
$lines += ("Total ERRORs: {0}" -f $totalError)
$lines += ""

# List of  FAILED (Failer logins)
$lines += "FAILED logins:"
$failedHits = Select-String -Path ($logFiles.FullName) -Pattern "FAILED" -SimpleMatch
if ($failedHits) {
    foreach ($h in $failedHits) {
        $rel = $h.Path.Split('network_configs')[1].TrimStart('\', '/')
        $lines += ("  {0}:{1}  {2}" -f $rel, $h.LineNumber, $h.Line)
    }
}
else {
    $lines += "  (none)"
}
$lines += ""


#WWeak Configurations (Find-SecureIssues)
$lines += "Weak configuration findings:"
$secIssues = Find-SecurityIssues -SearchRoot $root
if ($secIssues) {
    
    
    $byFile = $secIssues | Group-Object File
    foreach ($g in $byFile) {
        $lines += ("  {0}" -f $g.Name)
        foreach ($r in $g.Group) {
            $lines += ("    [{0}] line {1}: {2}" -f $r.Issue, $r.Line, $r.Preview)
        }
    }
}
else {
    $lines += "  (no obvious weak patterns found)"
}
$lines += ""


#Files that lacks backup (compare with backups/)
$lines += "Configs missing backup:"
$configs = Get-ChildItem -Path $root -Recurse -File | Where-Object { $_.Extension -in ".conf", ".rules" }
$backupRoot = Join-Path $root "backups"
$missing = @()
foreach ($c in $configs) {
    $expected = ($c.Name + ".bak") # example: XXXXX.conf.bak
    $found = $false
    if (Test-Path $backupRoot) {
        $found = @(Get-ChildItem -Path $backupRoot -Recurse -File -Filter $expected).Count -gt 0
    }
    if (-not $found) {
        $missing += $c
    }
}
if ($missing.Count -gt 0) {
    foreach ($m in $missing) {
        $lines += ("  {0}" -f ($m.FullName.Split('network_configs')[1].TrimStart('\', '/')))
    }
}
else {
    $lines += "  (all configs have at least one backup)"
}
$lines += ""

