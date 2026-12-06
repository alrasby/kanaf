#!/usr/bin/env bash
set -euo pipefail

abis="$(adb shell getprop ro.product.cpu.abilist | tr -d '\r')"
[[ ",$abis," == *",arm64-v8a,"* ]]
adb install -t native-rebuild/app/build/outputs/apk/debug/app-debug.apk
adb install -t native-rebuild/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
engine=com.kanaf.alrasby.NativeArm64EngineRuntimeTest
ipc=com.kanaf.alrasby.NativeScannerProcessIntegrationTest
scan=com.kanaf.alrasby.AutomaticDeviceScanAndroidTest
ui=com.kanaf.alrasby.KanafUiNavigationTest
apk_review=com.kanaf.alrasby.RealApkPipelineAndroidTest
test_app_id="${KANAF_TEST_APP_ID:-kanaf.nabdhserv.net.fulltest}"
tests="$engine#bothActualArm64EnginesPassEicarSelfTestThroughWorkerIpc,$engine#actualArm64EnginesScanBothBenignAndEicarFiles,$engine#officialClamAvCompletesSeventyMiBAndYaraReportsItsOwnLimit,$engine#officialClamAvScansCompressedEntriesInApkShapedArchive,$engine#realYaraContentRuleRunsOnHarmlessControlAndRejectsNearMiss,$ipc#workerDeathFailsClosedAndNextScanRecovers,$scan#activeDeviceScanKeepsItsOwnerAfterActivityRecreation,$scan#interruptionReportRestoresLastPhaseCounterAndOriginalBuild,$scan#appOnlyScanIsBoundedAndHonestAboutUnavailableNativeChecks"
adb shell am instrument -w -r -e class "$tests" \
  "${test_app_id}.test/androidx.test.runner.AndroidJUnitRunner" | tee android-runtime.txt
grep -Eq 'OK \(9 tests\)' android-runtime.txt
! grep -Eq 'FAILURES|INSTRUMENTATION_FAILED' android-runtime.txt
adb shell am instrument -w -r -e class "$scan#foregroundScanContinuesAfterActivityClosesAndScreenSleeps,$scan#screenOffPolicyCompletesLocalChecksAndReportsDeferredOfficialRules,$scan#quickScanRunsLocalEnginesWithoutLoadingTheOfficialDatabase,$scan#repeatedQuickScanReusesLocalEvidenceButStillQueuesTheOfficialCheck" \
  "${test_app_id}.test/androidx.test.runner.AndroidJUnitRunner" | tee -a android-runtime.txt
tail -n 8 android-runtime.txt | grep -Eq 'OK \(4 tests\)'
! grep -Eq 'FAILURES|INSTRUMENTATION_FAILED' android-runtime.txt

# The synthetic feed fixture needs a fresh install before share inspection bootstraps the live list.
adb shell am instrument -w -r -e class "$scan#targetedRetryChecksOnlyItsSelectedInstalledApk,$scan#targetedRetryKeepsItemsBeyondTheCurrentBatch,$scan#pendingBatchRestoresInFreshControllerWithItsOriginalScope,$scan#retryFindsCurrentApkWhenQueuedPackageHasBeenUpdated,$scan#savedCoverageSeparatesWholeScopeAndFollowUpCounts,com.kanaf.alrasby.SignedDomainFeedAndroidTest,com.kanaf.alrasby.CompletedDeviceChecksAndroidTest" \
  "${test_app_id}.test/androidx.test.runner.AndroidJUnitRunner" | tee -a android-runtime.txt
grep -Eq 'OK \(7 tests\)' android-runtime.txt
! grep -Eq 'FAILURES|INSTRUMENTATION_FAILED' android-runtime.txt
adb shell am instrument -w -r -e class "$ipc#yaraStageDeathRetriesWithOfficialClamavAndContinuesClamavOnly,$ui#scanResultShowsPendingCountAndRunsNextBatch,$ui#quickScanResultShowsEngineCountsAndLinksToSecuritySettings,$ui#storageCleanupShowsReviewBeforeDelete,$ui#connectionReviewShowsAnAndroidStatus,$ui#securityReviewShowsPatchLockAndPermissionsTogether,com.kanaf.alrasby.PermissionReviewHistoryAndroidTest,com.kanaf.alrasby.DuplicateStorageAndroidTest,$ui#featureDescriptionsHaveCompactReadableTextInBothLanguages,$ui#sharedTextAutomaticallyDisplaysActualDomain,$ui#advancedScanToolsMovedAwayFromHome,$ui#footerAndAboutLiveOnlyInsideSettingsAndLanguageChangesImmediately,$apk_review#reviewReadsRealApkSignerAndComparesWithInstalledPackage" \
  "${test_app_id}.test/androidx.test.runner.AndroidJUnitRunner" | tee -a android-runtime.txt
tail -n 8 android-runtime.txt | grep -Eq 'OK \(13 tests\)'
! grep -Eq 'FAILURES|INSTRUMENTATION_FAILED' android-runtime.txt

if [[ "${KANAF_TEST_SIGNED_PUBLISHER_FEEDS:-}" == "true" ]]; then
  adb shell am instrument -w -r -e class com.kanaf.alrasby.SignedPublisherFeedsAndroidTest \
    "${test_app_id}.test/androidx.test.runner.AndroidJUnitRunner" | tee -a android-runtime.txt
  tail -n 8 android-runtime.txt | grep -Eq 'OK \(2 tests\)'
  ! grep -Eq 'FAILURES|INSTRUMENTATION_FAILED' android-runtime.txt
fi

if [[ -n "${KANAF_TEST_OWNER_CANDIDATE:-}" ]]; then
  release_features="com.kanaf.alrasby.DnsFilterAndroidTest,com.kanaf.alrasby.VaultAndroidKeyStoreTest,com.kanaf.alrasby.KanafUiPreferencesAndroidTest,com.kanaf.alrasby.ProtectionFeaturesAndroidTest#androidPackagePermissionAndSigningEvidenceCanBeRead"
  adb shell am instrument -w -r -e class "$release_features" \
    "${test_app_id}.test/androidx.test.runner.AndroidJUnitRunner" | tee -a android-runtime.txt
  tail -n 8 android-runtime.txt | grep -Eq 'OK \(5 tests\)'
  ! grep -Eq 'FAILURES|INSTRUMENTATION_FAILED' android-runtime.txt
  candidate_test="$(mktemp -d)"
  trap 'rm -rf -- "$candidate_test"' EXIT
  signed_candidate="$candidate_test/owner-candidate-emulator-only.apk"
  test_keystore="$candidate_test/emulator-test.p12"
  keytool -genkeypair -storetype PKCS12 -keystore "$test_keystore" \
    -alias emulator-test -keyalg RSA -keysize 2048 -validity 30 \
    -dname 'CN=Kanaf emulator test only' -storepass android -noprompt
  "$ANDROID_HOME/build-tools/35.0.0/apksigner" sign \
    --ks "$test_keystore" --ks-key-alias emulator-test \
    --ks-pass pass:android --key-pass pass:android --out "$signed_candidate" "$KANAF_TEST_OWNER_CANDIDATE"
  adb install "$signed_candidate"
  launch="$(adb shell am start -W -n kanaf.nabdhserv.net/com.kanaf.alrasby.MainActivity | tr -d '\r')"
  printf '%s\n' "$launch" | tee -a android-runtime.txt
  grep -Fxq 'Status: ok' <<< "$launch"
  sleep 2
  adb shell pidof kanaf.nabdhserv.net >/dev/null
  printf '%s\n' 'Non-debug owner candidate installed and launched on Android.' | tee -a android-runtime.txt
fi

if [[ -n "${KANAF_TEST_PREVIEW_APK:-}" ]]; then
  adb install "$KANAF_TEST_PREVIEW_APK"
  launch="$(adb shell am start -W -n kanaf.nabdhserv.net.preview/com.kanaf.alrasby.MainActivity | tr -d '\r')"
  printf '%s\n' "$launch" | tee -a android-runtime.txt
  grep -Fxq 'Status: ok' <<< "$launch"
  sleep 2
  adb shell pidof kanaf.nabdhserv.net.preview >/dev/null
  printf '%s\n' 'The installable Play preview APK launched on Android.' | tee -a android-runtime.txt
fi
