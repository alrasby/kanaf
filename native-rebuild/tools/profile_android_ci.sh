#!/usr/bin/env bash
# Diagnostic samples for the emulator workload. No battery-use extrapolation.
set -euo pipefail
package="${KANAF_TEST_APP_ID:?set the CI test application ID}"
[[ "$package" =~ ^[a-zA-Z0-9_.]+$ ]]
report=android-resource-samples.tsv
printf 'elapsed_seconds\tprocess\tpss_kib\tnative_heap_alloc_kib\tjava_heap_alloc_kib\tcpu_percent\n' > "$report"

sample() {
    local process="$1" elapsed="$2" mem cpu
    mem="$(timeout 5 adb shell dumpsys meminfo "$process" 2>/dev/null | tr -d '\r')" || return 0
    cpu="$(timeout 5 adb shell dumpsys cpuinfo 2>/dev/null | awk -v p="$process" '
        $2 ~ /^[0-9]+\// { n=$2; sub(/^[0-9]+\//, "", n); sub(/:$/, "", n);
            if (n==p) { v=$1; sub(/%$/, "", v); if (v ~ /^[0-9.]+$/) print v; exit } }')" || cpu=""
    awk -v p="$process" -v t="$elapsed" -v c="$cpu" '
        /MEMINFO in pid/ { matches = index($0, "[" p "]") > 0 }
        matches && $1 == "TOTAL" && $2 == "PSS:" { pss=$3 }
        matches && $1 == "Native" && $2 == "Heap" && $NF ~ /^[0-9]+$/ { native=$(NF-1) }
        matches && $1 == "Dalvik" && $2 == "Heap" && $NF ~ /^[0-9]+$/ { java=$(NF-1) }
        END { if (pss ~ /^[0-9]+$/) printf "%s\t%s\t%s\t%s\t%s\t%s\n", t,p,pss,native,java,c }
    ' <<< "$mem" >> "$report"
}

(
    start=$SECONDS
    for ((i=0; i<120; i++)); do
        for app in "$package" 'kanaf.nabdhserv.net.preview'; do
            sample "$app" "$((SECONDS - start))"
            sample "$app:scanner" "$((SECONDS - start))"
        done
        sleep 12
    done
) &
sampler=$!
report_on_exit() {
    kill "$sampler" 2>/dev/null || true
    wait "$sampler" 2>/dev/null || true
    sample 'kanaf.nabdhserv.net.preview' "$SECONDS"
    awk -F '\t' 'NR > 1 { count[$2]++; if ($3 > max[$2]) max[$2]=$3 }
        END { for (p in count) printf "Emulator profile: %s — %d samples; peak sampled PSS %d KiB\n", p,count[p],max[p] }' "$report"
}
trap report_on_exit EXIT
"$@"
