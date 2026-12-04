#!/usr/bin/env python3
"""Preflight the manifest extracted from the actual Play review AAB."""
import sys
import xml.etree.ElementTree as ET

A = "{http://schemas.android.com/apk/res/android}"
root = ET.parse(sys.argv[1]).getroot()
permissions = {node.get(A + "name") for node in root.findall("uses-permission")}
app = root.find("application")
sdk = root.find("uses-sdk")
vpn = app.find("service[@{}name='com.kanaf.alrasby.engine.KanafDnsVpnService']".format(A))
policy = vpn.find("property[@{}name='android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE']".format(A))
if root.get("package") != "kanaf.nabdhserv.net" or int(sdk.get(A + "targetSdkVersion", "0")) < 36:
    raise SystemExit("Unexpected Play application ID or target SDK")
if int(sdk.get(A + "minSdkVersion", "0")) < 24:
    raise SystemExit("Play automatic protection requires minimum SDK 24 or higher")
expected_permissions = {
    "android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.POST_NOTIFICATIONS", "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.FOREGROUND_SERVICE", "android.permission.FOREGROUND_SERVICE_SPECIAL_USE",
    "android.permission.FOREGROUND_SERVICE_DATA_SYNC",
    "android.permission.WAKE_LOCK", "android.permission.RECEIVE_BOOT_COMPLETED",
    root.get("package") + ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
}
if permissions != expected_permissions:
    raise SystemExit(f"Play permission audit failed: unexpected={sorted(permissions - expected_permissions)}, "
                     f"missing={sorted(expected_permissions - permissions)}")
expected_exports = {
    "activity": {"com.kanaf.alrasby.MainActivity": None},
    "service": {
        "com.kanaf.alrasby.engine.KanafDnsVpnService": "android.permission.BIND_VPN_SERVICE",
        "com.kanaf.alrasby.engine.KanafDnsTileService": "android.permission.BIND_QUICK_SETTINGS_TILE",
        "androidx.work.impl.background.systemjob.SystemJobService": "android.permission.BIND_JOB_SERVICE",
    },
}
for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
    for component in app.findall(kind):
        if component.get(A + "exported") == "true":
            name = component.get(A + "name")
            allowed = expected_exports.get(kind, {})
            if name not in allowed or component.get(A + "permission") != allowed[name]:
                raise SystemExit(f"Unexpected exported {kind}: {name}")
if (app.get(A + "debuggable") == "true" or app.get(A + "usesCleartextTraffic") != "false"
        or app.get(A + "allowBackup") != "false"):
    raise SystemExit("Unexpected Play build privacy or debugging settings")
if (vpn.get(A + "permission") != "android.permission.BIND_VPN_SERVICE"
        or vpn.get(A + "foregroundServiceType") not in {"specialUse", "0x40000000", "1073741824"}
        or "malware and phishing protection" not in policy.get(A + "value", "")):
    raise SystemExit("Incorrect VPN binder or security-only foreground service declaration")
scan = app.find("service[@{}name='com.kanaf.alrasby.DeviceScanService']".format(A))
if (scan is None or scan.get(A + "exported") != "false"
        or scan.get(A + "foregroundServiceType") not in {"dataSync", "0x1", "0x00000001", "1"}):
    raise SystemExit("Incorrect foreground service declaration for local file processing")
print("Play AAB manifest passed package, scoped-storage, minimum/target SDK and DNS-only VPN checks.")
