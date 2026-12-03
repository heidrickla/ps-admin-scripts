# The one Check every suite dot-sources, so the verdict rule lives in one place.
# The verdict is the LAST value the block outputs; anything before it is a diagnostic, printed on
# failure. Judging the whole output passed every check that printed a diagnosis first, because
# PowerShell treats an array of two or more items as true whatever they hold.
function Check($name, [scriptblock]$Body) {
    try {
        $out = @(& $Body)
        if ($out.Count -gt 0 -and $out[-1]) { "  PASS  $name"; return }
        "  FAIL  $name"
        if ($out.Count -gt 1) { $out[0..($out.Count - 2)] | ForEach-Object { "$_" } }
    } catch { "  FAIL  $name -- $($_.Exception.Message)" }
    $script:fail++
}
