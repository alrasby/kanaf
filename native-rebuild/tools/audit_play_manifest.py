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
if permissions & {"android.permission.MANAGE_EXTERNAL_STORAGE", "android.permission.READ_EXTERNAL_STORAGE"}:
    raise SystemExit("The Play variant must use scoped file selection")
if permissions & {"com.android.vending.BILLING", "com.google.android.gms.permission.AD_ID"}:
    raise SystemExit("The free Play build must not request billing or advertising identifiers")
if not {"android.permission.QUERY_ALL_PACKAGES", "android.permission.FOREGROUND_SERVICE_SPECIAL_USE"} <= permissions:
    raise SystemExit("Missing declared package inventory or VPN capability")
if (app.get(A + "debuggable") == "true" or app.get(A + "usesCleartextTraffic") != "false"
        or app.get(A + "allowBackup") != "false"):
    raise SystemExit("Unexpected Play build privacy or debugging settings")
if (vpn.get(A + "permission") != "android.permission.BIND_VPN_SERVICE"
        or vpn.get(A + "foregroundServiceType") not in {"specialUse", "0x40000000", "1073741824"}
        or "malware and phishing protection" not in policy.get(A + "value", "")):
    raise SystemExit("Incorrect VPN binder or security-only foreground service declaration")
print("Play AAB manifest passed package, scoped-storage, minimum/target SDK and DNS-only VPN checks.")
