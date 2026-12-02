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
test_app_id="${KANAF_TEST_APP_ID:-com.kanaf.alrasby.fulltest}"
tests="$engine#bothActualArm64EnginesPassEicarSelfTestThroughWorkerIpc,$engine#officialClamAvCompletesSeventyMiBAndYaraReportsItsOwnLimit,$engine#officialClamAvScansCompressedEntriesInApkShapedArchive,$engine#realYaraContentRuleRunsOnHarmlessControlAndRejectsNearMiss,$ipc#workerDeathFailsClosedAndNextScanRecovers,$scan#activeDeviceScanKeepsItsOwnerAfterActivityRecreation,$scan#interruptionReportRestoresLastPhaseCounterAndOriginalBuild,$scan#appOnlyScanIsBoundedAndHonestAboutUnavailableNativeChecks"
adb shell am instrument -w -r -e class "$tests" \
  "${test_app_id}.test/androidx.test.runner.AndroidJUnitRunner" | tee android-runtime.txt
grep -Eq 'OK \(8 tests\)' android-runtime.txt
! grep -Eq 'FAILURES|INSTRUMENTATION_FAILED' android-runtime.txt
adb shell am instrument -w -r -e class "$ipc#yaraStageDeathRetriesWithOfficialClamavAndContinuesClamavOnly,$ui#featureDescriptionsHaveCompactReadableTextInBothLanguages,$ui#advancedScanToolsMovedAwayFromHome,$ui#footerAndAboutLiveOnlyInsideSettingsAndLanguageChangesImmediately,$apk_review#reviewReadsRealApkSignerAndComparesWithInstalledPackage" \
  "${test_app_id}.test/androidx.test.runner.AndroidJUnitRunner" | tee -a android-runtime.txt
grep -Eq 'OK \(5 tests\)' android-runtime.txt
! grep -Eq 'FAILURES|INSTRUMENTATION_FAILED' android-runtime.txt
adb shell am instrument -w -r -e class "$scan#targetedRetryChecksOnlyItsSelectedInstalledApk,com.kanaf.alrasby.SignedDomainFeedAndroidTest" \
  "${test_app_id}.test/androidx.test.runner.AndroidJUnitRunner" | tee -a android-runtime.txt
grep -Eq 'OK \(2 tests\)' android-runtime.txt
! grep -Eq 'FAILURES|INSTRUMENTATION_FAILED' android-runtime.txt

if [[ "${KANAF_TEST_SIGNED_PUBLISHER_FEEDS:-}" == "true" ]]; then
  adb shell am instrument -w -r -e class com.kanaf.alrasby.SignedPublisherFeedsAndroidTest \
    "${test_app_id}.test/androidx.test.runner.AndroidJUnitRunner" | tee -a android-runtime.txt
  tail -n 8 android-runtime.txt | grep -Eq 'OK \(2 tests\)'
  ! grep -Eq 'FAILURES|INSTRUMENTATION_FAILED' android-runtime.txt
fi
