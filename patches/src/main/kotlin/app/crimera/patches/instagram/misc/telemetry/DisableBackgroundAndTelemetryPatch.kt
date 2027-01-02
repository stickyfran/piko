/*
 * Copyright (C) 2026 piko <https://github.com/crimera/piko>
 *
 * See the included NOTICE file for GPLv3 §7(b) terms that apply to this code.
 */

package app.crimera.patches.instagram.misc.telemetry

import app.crimera.patches.instagram.utils.Constants.COMPATIBILITY_INSTAGRAM
import app.morphe.patcher.Fingerprint
import app.morphe.patcher.anyInstruction
import app.morphe.patcher.extensions.InstructionExtensions.addInstruction
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.extensions.InstructionExtensions.replaceInstruction
import app.morphe.patcher.methodCall
import app.morphe.patcher.opcode
import app.morphe.patcher.patch.PatchException
import app.morphe.patcher.patch.booleanOption
import app.morphe.patcher.patch.document
import app.morphe.patcher.patch.mutableClassDefBy
import app.morphe.patcher.patch.mutableClassDefByOrNull
import app.morphe.patcher.patch.patch
import app.morphe.patcher.string
import app.morphe.util.findInstructionIndicesReversedOrThrow
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.builder.BuilderOffsetInstruction
import org.w3c.dom.Element

private const val FALCO_LOGGER_CLASS = "Lcom/facebook/falco/fabric/FFSingletonJNILogger;"
private const val FF_SAMPLING_CLASS = "Lcom/facebook/falco/sampling/FFSamplingBridgeJava;"
private const val UPLOAD_METHOD_SIGNATURE = "V"

private val falcoLogCall = anyInstruction(
    methodCall(definingClass = FALCO_LOGGER_CLASS, name = "log", returnType = "V"),
    methodCall(definingClass = FALCO_LOGGER_CLASS, name = "logBatched", returnType = "V"),
    methodCall(definingClass = FALCO_LOGGER_CLASS, name = "logBatchedMixed", returnType = "V"),
    methodCall(definingClass = FALCO_LOGGER_CLASS, name = "logBatchedCompressed", returnType = "V"),
    methodCall(definingClass = FALCO_LOGGER_CLASS, name = "logWithPlatformSampling", returnType = "V"),
    methodCall(definingClass = FALCO_LOGGER_CLASS, name = "logWithCollectionControlDecision", returnType = "V"),
)

private object FalcoLogCallerFingerprint : Fingerprint(
    filters = listOf(falcoLogCall),
)

/**
 * In Instagram 458 the cold-start job is a Kotlin lambda (`invoke()`), not the old
 * `initializeAllColdStartJobs` method anymore. The lambda checks:
 *
 *   versions/<BuildConstants.A00()> exists?
 *     yes -> skip component refresh (unless version code == 1 and file timestamp check fails)
 *     no  -> compare PackageInfo.versionCode with APK version code, then call LX/07Sm.A03(Context)
 *
 * Replacing the first IF_NEZ (the "versions/<code> exists" branch) with nop makes the
 * fall-through path always execute the version check and the component refresh call.
 */
private object ComponentStartupFingerprint : Fingerprint(
    returnType = "Ljava/lang/Object;",
    parameters = emptyList(),
    filters = listOf(
        methodCall(
            definingClass = "Lcom/facebook/common/build/BuildConstants;",
            name = "A00",
            parameters = emptyList(),
            returnType = "I",
        ),
        opcode(Opcode.MOVE_RESULT),
        methodCall(definingClass = "Ljava/io/File;", name = "exists", returnType = "Z"),
        opcode(Opcode.MOVE_RESULT),
        opcode(Opcode.IF_NEZ),
        string("Android PackageManager returned version code: %d, apk version code is: %d"),
        methodCall(parameters = listOf("Landroid/content/Context;"), returnType = "V"),
    ),
)

/**
 * Matches WorkManager's SystemJobScheduler.scheduleInternal(WorkSpec, int), preventing
 * periodic workers (EmergencyPushPeriodicFetchWorker, OnDeviceDerivedAppHistoryWorker,
 * IGFamilyAppLastUsedStatesLogWorker, KeyAttestationWorker, etc.) from ever being
 * scheduled into Android's JobScheduler.
 */
private object SystemJobSchedulerScheduleFingerprint : Fingerprint(
    returnType = "V",
    filters = listOf(
        methodCall(
            definingClass = "Landroid/app/job/JobScheduler;",
            name = "schedule",
            returnType = "I",
        ),
        string("Unable to schedule work ID "),
    ),
)

/**
 * Matches the helper that enables InappFbnsService and starts it with Intent("Orca.START").
 */
private object FbnsStartServiceFingerprint : Fingerprint(
    returnType = "V",
    filters = listOf(
        string("com.facebook.rti.pushv2.inapp.InappFbnsService"),
        string("Orca.START"),
    ),
)

/**
 * Matches the FBNS controller method that dynamically registers FbnsInitBroadcastReceiver
 * (CONNECTIVITY_CHANGE / USER_PRESENT) and re-enables FbnsInitBroadcastReceiver / InappFbnsService.
 */
private object FbnsEnableAndRegisterFingerprint : Fingerprint(
    returnType = "V",
    filters = listOf(
        string("com.facebook.rti.pushv2.inapp.InappFbnsService"),
        string("android.intent.action.USER_PRESENT"),
        methodCall(
            definingClass = "Landroid/content/pm/PackageManager;",
            name = "setComponentEnabledSetting",
            returnType = "V",
        ),
    ),
)

/**
 * Dedicated analytics uploaders. They are stable library classes and implement
 * `LX/0pno;` with a void upload method. Keeping the method descriptor validation
 * avoids touching constructors or unrelated code if the obfuscated name changes.
 */
private val UPLOADERS = listOf(
    "Lcom/instagram/analytics/analytics2/IGAnalytics2SimpleUploader;",
    "Lcom/instagram/analytics/analytics2/IgAnalytics2TaskBasedUploader;",
    "Lcom/facebook/analytics2/logger/legacy/uploader/PrivacyControlledUploader;",
)

private val UPLOAD_PARAMETERS = listOf("LX/0gGT;", "LX/0W8v;", "LX/0e2i;")

private val ANALYTICS_COMPONENTS = setOf(
    "com.instagram.analytics.uploadscheduler.AnalyticsUploadAlarmReceiver",
    "com.facebook.analytics2.fabric.onefabric.OneFabricUploadAlarmReceiver",
    "com.facebook.analytics2.fabric.onefabric.FFAlarmUploadJobService",
    "com.google.android.gms.analytics.AnalyticsService",
    "com.google.android.gms.analytics.AnalyticsJobService",
    "com.google.android.gms.analytics.AnalyticsReceiver",
    "com.google.android.datatransport.runtime.scheduling.jobscheduling.JobInfoSchedulerService",
    "com.google.android.datatransport.runtime.scheduling.jobscheduling.AlarmManagerSchedulerBroadcastReceiver",
    "com.facebook.analytics2.logger.GooglePlayUploadService",
    "com.facebook.analytics2.logger.service.LollipopUploadSafeService",
    "com.facebook.analytics2.logger.legacy.uploader.LollipopUploadService",
    "com.facebook.analytics2.logger.legacy.uploader.Analytics2UploadService",
    "com.facebook.analytics2.logger.legacy.uploader.AlarmBasedUploadService",
    "com.facebook.analytics2.logger.legacy.uploader.HighPriUploadRetryReceiver",
    "com.facebook.common.errorreporting.memory.service.jobschedulercompat.igsvc.DumperUploadService",
)

private val TRACKING_PROVIDERS = setOf(
    "com.facebook.usdidsdk.provider.UsdidValuesProvider",
    "com.instagram.liteprovider.usdid.UsdidValuesProvider",
    "com.instagram.liteprovider.v2.FirstPartyUserValuesLiteProviderV2",
    "com.instagram.contentprovider.AsyncFamilyAppsUserValuesProvider",
    "com.instagram.contentprovider.InstallReferrerProvider",
    "com.instagram.common.analytics.fdidlite.AsyncInstagramFDIDLiteProvider",
    "com.instagram.common.analytics.phoneid.AsyncInstagramPhoneIdProvider",
    "com.instagram.common.analytics.phoneid.InstagramPhoneIdRequestReceiver",
)

private val BACKGROUND_COMPONENTS = setOf(
    // Component manager and isolated helper processes.
    "com.facebook.appcomponentmanager.AppComponentManagerService",
    "com.instagram.appcomponentmanager.IgAppComponentReceiver",
    "com.facebook.browser.helium.preload.AppZygoteWarmerService",
    "com.instagram.basel.vulkanprobe.BaselVulkanProbeWorkerService",
    "com.facebook.cameracore.mediapipeline.asyncscripting.AsyncScriptingService",
    "com.instagram.lockscreen.honolulu.logging.HonoluluCameraLoggingService",
    // Background jobs, warm-up, sync, on-device ML, gallery scanner and boot/screen receivers.
    "com.instagram.backgroundsync.BackgroundSyncJobService",
    "com.instagram.contacts.ccu.impl.CCUJobService",
    "com.facebook.papaya.fb.instagram.papaya.PapayaExecutionJobService",
    "com.instagram.gallery.scanner.MediaScannerJobService",
    "com.instagram.gallery.scanner.MediaScannerWorkerService",
    "com.instagram.publisher.HeartbeatJobService",
    "com.instagram.jobscheduler.bgfetch.scheduler.IgBgFetchSchedulerService",
    "com.instagram.jobscheduler.bgfetch.scheduler.IgBgFetchTaskLifeService",
    "com.instagram.jobscheduler.SchedulerNetworkChangeReceiver",
    "com.instagram.util.startup.tracking.TaskLifeDetectingService",
    "com.instagram.util.startup.appwarmer.KeepWarmReceiver",
    "com.instagram.util.offline.BackgroundPrefetchJobService",
    "com.facebook.video.heroplayer.service.HeroKeepAliveService",
    "com.facebook.delayedworker.DelayedWorkerService",
    "com.facebook.delayedworker.DelayedWorkerServiceReceiver",
    "com.facebook.oxygen.preloads.sdk.firstparty.managedappcache.IsManagedAppCacheService",
    "com.facebook.oxygen.preloads.sdk.firstparty.managedappcache.IsManagedAppCacheJobService",
    "com.facebook.oxygen.preloads.sdk.firstparty.managedappcache.IsManagedAppReceiver",
    "com.facebook.oxygen.preloads.sdk.firstparty.managedappcache.IsManagedAppFlag",
    "com.facebook.voltron.download.scheduledinstaller.OxygenScheduledInstallerJobService",
    "com.instagram.notifications.local.LocalNotificationBootReceiver",
    "com.instagram.notifications.local.LocalNotificationAlarmReceiver",
    "com.instagram.quicksnap.appwidget.QuickSnapWidgetUpdateReceiver",
    "com.instagram.api.realtimepeak.LauncherSyncBootReceiver",
    "com.instagram.publisher.CopypastaConnectivityChangeReceiver",
    "com.instagram.push.InstagramAppUpgradeEventReceiver",
    "com.facebook.errorreporting.lacrima.detector.broadcast.SecureShutdownBootBroadcastReceiver",
    "com.facebook.errorreporting.lacrima.detector.broadcast.ProtectedLockScreenBroadcastReceiver",
    "com.facebook.errorreporting.lacrima.detector.broadcast.PublicLockScreenBroadcastReceiver",
    "com.instagram.metacasper.receiverfeatures.SystemEventReceiver",
    "com.instagram.metacasper.receiverfeatures.IgFbClientSignalStaticBroadcastReceiver",
    "com.instagram.metacasper.receiverfeatures.IgPreloadsFbnsClientSignalStaticBroadcastReceiver",
    "com.facebook.odinusecases.devicestatesnapshot.ig4a.PreloadsFbnsUnlockSignalReceiver",
    "com.instagram.zero.wake.FbToIgZbdWakeReceiver",
    // Wearables / Ray-Ban background services.
    "com.instagram.direct.stella.StellaDirectMessagingService",
    "com.facebook.wearable.mediastream.service.MediaStreamService",
    "com.meta.wearable.acdc.sdk.service.ACDCRegistrationService",
    // Generic WorkManager & ProfileInstaller execution paths.
    "androidx.work.impl.background.systemjob.SystemJobService",
    "androidx.work.impl.foreground.SystemForegroundService",
    "androidx.work.multiprocess.RemoteWorkManagerService",
    "androidx.work.impl.background.systemalarm.RescheduleReceiver",
    "androidx.work.impl.utils.ForceStopRunnable\$BroadcastReceiver",
    "androidx.work.impl.diagnostics.DiagnosticsReceiver",
    "androidx.profileinstaller.ProfileInstallReceiver",
)

private val CROSS_APP_WAKEUP_COMPONENTS = setOf(
    // Exported cross-app providers that allow WhatsApp/Facebook/Threads/Meta to wake Instagram.
    "libraries.accessv2.src.provider.AccessLibraryContentProvider",
    "com.instagram.contentprovider.users.impl.IgLoggedInUsersContentProvider",
    "com.instagram.contentprovider.DeferredCurrentUserProvider",
    "com.instagram.barcelona.feed.crossapp.contentprovider.ThreadsContentProvider",
    "com.instagram.whatsapp.foabackuptoken.FoaBackupTokenProvider",
    "com.instagram.contentprovider.DeferredDeeplinkProvider",
    "com.instagram.barcelonaig.tixu.directtransfer.TixuDirectTransferProvider",
    "com.instagram.barcelonaig.deferreddeeplink.TixuDeferredDeeplinkProvider",
    "com.instagram.growth.xav.fifudeferreddeeplink.FifuDeferredDeeplinkProvider",
    "com.instagram.quicksnap.viewer.seenstate.provider.QuickSnapSeenStateProvider",
    "instagram.features.creation.drafts.contentprovider.ClipsDraftProvider",
    "com.instagram.basel.integration.contentprovider.BaselContextProvider",
    "instagram.features.creation.capture.quickcapture.openinbasel.carousel.transfer.FeedCarouselHandoffProvider",
    // Exported cross-app services/receivers kept disabled so AppComponentManager cannot enable them.
    "com.facebook.secure.usdid.signing.CrossSigningService",
    "com.facebook.secure.usdid.signing.CrossSigningBroadcastReceiver",
    "com.meta.mfa.service.MfaCrossAppServiceImpl",
    "com.meta.trusteddevice.service.TrustedDeviceFoundationServiceImpl",
    "com.fbpay.w3c.ipc.AutofillKeyFetchServiceImpl",
    "com.instagram.fbpay.w3c.ipc.IsReadyToPayServiceImpl",
    "com.instagram.fbpay.w3c.ipc.FBPaymentServiceImpl",
    "com.bloks.signatures.frontiergooglepayimpl.FrontierGooglePayCallbacksService",
)

private val PUSH_COMPONENTS = setOf(
    "com.facebook.rti.push.service.FbnsService",
    "com.facebook.rti.pushv2.inapp.InappFbnsService",
    "com.facebook.mqtt.service.MqttServiceV2",
    "com.instagram.push.FbnsInitBroadcastReceiver",
    "com.instagram.notifications.push.fbns.IgPushSdkFbnsReceiverShim",
    "com.instagram.push.fcm.customprovider.IgFirebaseInitProvider",
    "com.instagram.notifications.push.fcm.IgFirebaseMessagingService",
    "com.instagram.notifications.push.fcm.FcmListenerService",
    "com.instagram.notifications.push.fcm.GetFCMTokenAndRegisterWithServerGCMService",
    "com.instagram.notifications.push.fcm.GetFCMTokenAndRegisterWithServerLollipopService",
    "com.instagram.notifications.push.fcm.RegisterPushPeriodicJobService",
    "com.facebook.pushlite.tokenprovider.fcm.PushLiteFcmListenerService",
    "com.facebook.pushlite.tokenprovider.fcm.PushLiteFirebaseMessagingService",
    "com.google.firebase.messaging.FirebaseMessagingService",
    "com.instagram.notifications.push.GCMJobService",
    "com.instagram.notifications.push.IgPushRegistrationService",
    "com.instagram.notifications.push.ADMMessageLegacyHandler",
    "com.instagram.notifications.push.ADMMessageJobHandler",
    "com.instagram.notifications.push.BloksNotificationService",
    "com.facebook.pushlite.PushLiteFallbackJobService",
    "com.facebook.pushlite.PushLiteLollipopJobService",
    "com.facebook.pushlite.PushLiteGCMJobService",
    "com.instagram.notifications.push.ADMMessageHandler\$Receiver",
    "com.instagram.registrationpush.RegistrationPushAlarmReceiver",
    "com.instagram.registrationpush.RegistrationPushActionReceiver",
    "com.google.firebase.iid.FirebaseInstanceIdReceiver",
)

private val SANDBOX_COMPONENTS = setOf(
    "com.facebook.browser.helium.content.SandboxedProcessService0",
    "com.facebook.browser.helium.content.SandboxedProcessService1",
    "org.chromium.content.app.SandboxedProcessService0",
    "org.chromium.content.app.SandboxedProcessService1",
)

private val ALWAYS_BLOCKED_PROCESSES = setOf(
    ":pretosproc",
    ":fdidsync",
    ":vulkan_probe",
    ":zygote_warmer",
    ":honolulu",
    ":AsyncScriptingProcess",
)

private val PUSH_PROCESSES = setOf(":mqtt", ":fbns")
private val SANDBOX_PROCESSES = setOf(
    ":sandboxed_process0",
    ":sandboxed_process1",
    ":he_sandboxed_process0",
    ":he_sandboxed_process1",
)

private val BLOCKED_PERMISSIONS = setOf(
    "com.google.android.gms.permission.AD_ID",
    "android.permission.ACCESS_ADSERVICES_AD_ID",
    "android.permission.ACCESS_ADSERVICES_ATTRIBUTION",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "com.instagram.fbpermission.PROVIDER_TRIGGER_REALTIME_KEEPALIVE",
    "com.instagram.android.fbpermission.PROVIDER_READ_BACKGROUND_STATE",
)

private fun patchComponentRefresh() {
    val match = ComponentStartupFingerprint.match()
    val method = match.method
    val instructions = method.implementation?.instructions
        ?: throw PatchException("Component startup lambda has no implementation")

    val guardIndex = match.instructionMatches[4].index
    val refreshIndex = match.instructionMatches.last().index
    val guard = instructions[guardIndex] as? BuilderOffsetInstruction
        ?: throw PatchException("Expected a conditional branch for the component version guard")
    if (guard.opcode != Opcode.IF_NEZ) {
        throw PatchException("Unexpected component version guard opcode: ${guard.opcode}")
    }

    val targetIndex = guard.target.location.index
    val target = instructions.getOrNull(targetIndex)
    if (targetIndex <= guardIndex || targetIndex >= refreshIndex) {
        throw PatchException("Component version guard target is outside the expected range")
    }
    if (target !is BuilderOffsetInstruction || target.opcode != Opcode.IF_NE) {
        throw PatchException(
            "Component version guard does not jump to the version==1 branch " +
                "(target=$targetIndex opcode=${target?.opcode})",
        )
    }
    // The version==1 branch must jump over the refresh call. This verifies that the
    // instruction we are about to nop is the "versions/<code> already exists" skip.
    val skipTarget = target.target.location.index
    if (skipTarget <= refreshIndex) {
        throw PatchException("Component version guard does not skip the refresh call")
    }

    method.replaceInstruction(guardIndex, "nop")
}

private fun patchUploaders() {
    for (descriptor in UPLOADERS) {
        val classDef = mutableClassDefBy(descriptor)
        val methods = classDef.methods.filter { method ->
            method.implementation != null &&
                method.returnType == UPLOAD_METHOD_SIGNATURE &&
                method.parameterTypes == UPLOAD_PARAMETERS
        }
        if (methods.size != 1) {
            throw PatchException("Expected one analytics upload method in $descriptor, found ${methods.size}")
        }
        methods.single().addInstruction(0, "return-void")
    }
}

private fun patchSamplingBridge() {
    val classDef = mutableClassDefBy(FF_SAMPLING_CLASS)
    val targets = listOf(
        "scheduleUpload" to listOf("J"),
        "doUpload" to listOf("Ljava/nio/ByteBuffer;", "Z", "Z"),
    )
    for ((name, parameters) in targets) {
        val method = classDef.methods.singleOrNull { method ->
            method.implementation != null &&
                method.name == name &&
                method.returnType == "V" &&
                method.parameterTypes == parameters
        } ?: throw PatchException("Expected $FF_SAMPLING_CLASS->$name$parameters")
        method.addInstruction(0, "return-void")
    }
}

private fun patchFalcoCallers() {
    var patched = 0
    FalcoLogCallerFingerprint.matchAll().forEach { match ->
        match.method.apply {
            findInstructionIndicesReversedOrThrow(falcoLogCall).forEach { index ->
                replaceInstruction(index, "nop")
                patched++
            }
        }
    }
    if (patched == 0) {
        throw PatchException("No calls to FFSingletonJNILogger log methods were found")
    }
}

private fun String.toClassDescriptor(): String = "L${replace('.', '/')};"

private val EXTRA_NEUTRALIZED_RECEIVERS = setOf(
    "com.instagram.push.FbnsInitBroadcastReceiver",
    "com.instagram.appcomponentmanager.IgAppComponentReceiver",
    "com.instagram.notifications.push.fbns.IgPushSdkFbnsReceiverShim",
    "com.instagram.push.InstagramAppUpgradeEventReceiver",
    "androidx.work.impl.background.systemalarm.RescheduleReceiver",
    "androidx.work.impl.utils.ForceStopRunnable\$BroadcastReceiver",
    "androidx.work.impl.diagnostics.DiagnosticsReceiver",
    "androidx.profileinstaller.ProfileInstallReceiver",
    "com.instagram.analytics.uploadscheduler.AnalyticsUploadAlarmReceiver",
    "com.facebook.analytics2.fabric.onefabric.OneFabricUploadAlarmReceiver",
    "com.google.android.gms.analytics.AnalyticsReceiver",
    "com.google.android.datatransport.runtime.scheduling.jobscheduling.AlarmManagerSchedulerBroadcastReceiver",
    "com.facebook.analytics2.logger.legacy.uploader.HighPriUploadRetryReceiver",
    "com.instagram.common.analytics.phoneid.InstagramPhoneIdRequestReceiver",
    "com.instagram.jobscheduler.SchedulerNetworkChangeReceiver",
    "com.instagram.util.startup.appwarmer.KeepWarmReceiver",
    "com.facebook.delayedworker.DelayedWorkerServiceReceiver",
    "com.facebook.oxygen.preloads.sdk.firstparty.managedappcache.IsManagedAppReceiver",
    "com.instagram.notifications.local.LocalNotificationBootReceiver",
    "com.instagram.notifications.local.LocalNotificationAlarmReceiver",
    "com.instagram.quicksnap.appwidget.QuickSnapWidgetUpdateReceiver",
    "com.instagram.api.realtimepeak.LauncherSyncBootReceiver",
    "com.instagram.publisher.CopypastaConnectivityChangeReceiver",
    "com.facebook.errorreporting.lacrima.detector.broadcast.SecureShutdownBootBroadcastReceiver",
    "com.facebook.errorreporting.lacrima.detector.broadcast.ProtectedLockScreenBroadcastReceiver",
    "com.facebook.errorreporting.lacrima.detector.broadcast.PublicLockScreenBroadcastReceiver",
    "com.instagram.metacasper.receiverfeatures.SystemEventReceiver",
    "com.instagram.metacasper.receiverfeatures.IgFbClientSignalStaticBroadcastReceiver",
    "com.instagram.metacasper.receiverfeatures.IgPreloadsFbnsClientSignalStaticBroadcastReceiver",
    "com.facebook.odinusecases.devicestatesnapshot.ig4a.PreloadsFbnsUnlockSignalReceiver",
    "com.instagram.zero.wake.FbToIgZbdWakeReceiver",
)

private val PUSH_RECEIVER_CLASSES = setOf(
    "com.instagram.push.FbnsInitBroadcastReceiver",
    "com.instagram.notifications.push.fbns.IgPushSdkFbnsReceiverShim",
    "com.instagram.notifications.push.ADMMessageHandler\$Receiver",
    "com.instagram.registrationpush.RegistrationPushAlarmReceiver",
    "com.instagram.registrationpush.RegistrationPushActionReceiver",
    "com.google.firebase.iid.FirebaseInstanceIdReceiver",
)

private val BACKGROUND_JOB_SERVICES = setOf(
    "androidx.work.impl.background.systemjob.SystemJobService",
    "com.instagram.backgroundsync.BackgroundSyncJobService",
    "com.instagram.contacts.ccu.impl.CCUJobService",
    "com.facebook.papaya.fb.instagram.papaya.PapayaExecutionJobService",
    "com.instagram.gallery.scanner.MediaScannerJobService",
    "com.instagram.publisher.HeartbeatJobService",
    "com.instagram.jobscheduler.bgfetch.scheduler.IgBgFetchSchedulerService",
    "com.instagram.util.offline.BackgroundPrefetchJobService",
    "com.facebook.oxygen.preloads.sdk.firstparty.managedappcache.IsManagedAppCacheJobService",
    "com.facebook.voltron.download.scheduledinstaller.OxygenScheduledInstallerJobService",
    "com.facebook.analytics2.fabric.onefabric.FFAlarmUploadJobService",
    "com.google.android.gms.analytics.AnalyticsJobService",
    "com.google.android.datatransport.runtime.scheduling.jobscheduling.JobInfoSchedulerService",
    "com.facebook.analytics2.logger.service.LollipopUploadSafeService",
    "com.facebook.analytics2.logger.legacy.uploader.LollipopUploadService",
    "com.facebook.common.errorreporting.memory.service.jobschedulercompat.igsvc.DumperUploadService",
)

private val PUSH_JOB_SERVICES = setOf(
    "com.instagram.notifications.push.fcm.GetFCMTokenAndRegisterWithServerLollipopService",
    "com.instagram.notifications.push.fcm.RegisterPushPeriodicJobService",
    "com.facebook.pushlite.PushLiteFallbackJobService",
    "com.facebook.pushlite.PushLiteLollipopJobService",
    "com.instagram.notifications.push.GCMJobService",
    "com.instagram.notifications.push.ADMMessageJobHandler",
)

private val BACKGROUND_SERVICE_CLASSES = setOf(
    "com.facebook.appcomponentmanager.AppComponentManagerService",
    "com.facebook.browser.helium.preload.AppZygoteWarmerService",
    "com.instagram.basel.vulkanprobe.BaselVulkanProbeWorkerService",
    "com.facebook.cameracore.mediapipeline.asyncscripting.AsyncScriptingService",
    "com.instagram.lockscreen.honolulu.logging.HonoluluCameraLoggingService",
    "com.instagram.gallery.scanner.MediaScannerWorkerService",
    "com.instagram.jobscheduler.bgfetch.scheduler.IgBgFetchTaskLifeService",
    "com.instagram.util.startup.tracking.TaskLifeDetectingService",
    "com.facebook.video.heroplayer.service.HeroKeepAliveService",
    "com.facebook.delayedworker.DelayedWorkerService",
    "com.facebook.oxygen.preloads.sdk.firstparty.managedappcache.IsManagedAppCacheService",
    "com.instagram.direct.stella.StellaDirectMessagingService",
    "com.facebook.wearable.mediastream.service.MediaStreamService",
    "com.meta.wearable.acdc.sdk.service.ACDCRegistrationService",
    "androidx.work.impl.foreground.SystemForegroundService",
    "androidx.work.multiprocess.RemoteWorkManagerService",
    "com.google.android.gms.analytics.AnalyticsService",
    "com.facebook.analytics2.logger.GooglePlayUploadService",
    "com.facebook.analytics2.logger.legacy.uploader.Analytics2UploadService",
    "com.facebook.analytics2.logger.legacy.uploader.AlarmBasedUploadService",
)

private val PUSH_SERVICE_CLASSES = setOf(
    "com.facebook.rti.push.service.FbnsService",
    "com.facebook.rti.pushv2.inapp.InappFbnsService",
    "com.facebook.mqtt.service.MqttServiceV2",
    "com.instagram.notifications.push.fcm.IgFirebaseMessagingService",
    "com.instagram.notifications.push.fcm.FcmListenerService",
    "com.facebook.pushlite.tokenprovider.fcm.PushLiteFcmListenerService",
    "com.facebook.pushlite.tokenprovider.fcm.PushLiteFirebaseMessagingService",
    "com.google.firebase.messaging.FirebaseMessagingService",
    "com.instagram.notifications.push.IgPushRegistrationService",
    "com.instagram.notifications.push.BloksNotificationService",
)

private fun patchReceivers(disablePush: Boolean) {
    val targets = buildSet {
        addAll(EXTRA_NEUTRALIZED_RECEIVERS)
        if (!disablePush) {
            removeAll(PUSH_RECEIVER_CLASSES)
        } else {
            addAll(PUSH_RECEIVER_CLASSES)
        }
    }
    for (className in targets) {
        val classDef = mutableClassDefByOrNull(className.toClassDescriptor()) ?: continue
        val method = classDef.methods.firstOrNull { candidate ->
            candidate.implementation != null &&
                candidate.name == "onReceive" &&
                candidate.returnType == "V"
        } ?: continue
        method.addInstruction(0, "return-void")
    }
}

private fun patchJobServices(disablePush: Boolean) {
    val targets = buildSet {
        addAll(BACKGROUND_JOB_SERVICES)
        if (disablePush) addAll(PUSH_JOB_SERVICES)
    }
    for (className in targets) {
        val classDef = mutableClassDefByOrNull(className.toClassDescriptor()) ?: continue
        val method = classDef.methods.firstOrNull { candidate ->
            candidate.implementation != null &&
                candidate.name == "onStartJob" &&
                candidate.returnType == "Z" &&
                candidate.parameterTypes == listOf("Landroid/app/job/JobParameters;")
        } ?: continue
        method.addInstructions(
            0,
            """
                const/4 v0, 0x0
                return v0
            """.trimIndent(),
        )
    }
}

private fun neutralizeServiceClass(descriptor: String, includeOnCreate: Boolean = false) {
    val classDef = mutableClassDefByOrNull(descriptor) ?: return
    if (includeOnCreate) {
        classDef.methods.firstOrNull { candidate ->
            candidate.implementation != null &&
                candidate.name == "onCreate" &&
                candidate.returnType == "V" &&
                candidate.parameterTypes.isEmpty()
        }?.addInstruction(0, "return-void")
    }
    classDef.methods.firstOrNull { candidate ->
        candidate.implementation != null &&
            candidate.name == "onStartCommand" &&
            candidate.returnType == "I" &&
            candidate.parameterTypes == listOf("Landroid/content/Intent;", "I", "I")
    }?.addInstructions(
        0,
        """
            invoke-virtual/range {p0 .. p0}, Landroid/app/Service;->stopSelf()V
            const/4 v0, 0x2
            return v0
        """.trimIndent(),
    )
    classDef.methods.firstOrNull { candidate ->
        candidate.implementation != null &&
            candidate.name == "onBind" &&
            candidate.returnType == "Landroid/os/IBinder;" &&
            candidate.parameterTypes == listOf("Landroid/content/Intent;")
    }?.addInstructions(
        0,
        """
            const/4 v0, 0x0
            return-object v0
        """.trimIndent(),
    )
}

private fun patchServices(disablePush: Boolean) {
    for (className in BACKGROUND_SERVICE_CLASSES) {
        neutralizeServiceClass(className.toClassDescriptor())
    }
    if (disablePush) {
        for (className in PUSH_SERVICE_CLASSES) {
            neutralizeServiceClass(className.toClassDescriptor())
        }
        // InappFbnsService and FbnsService inherit onCreate/onStartCommand/onBind from a
        // shared obfuscated AsyncService base class (only used by FBNS/MQTT services).
        val inappFbnsSuper = mutableClassDefByOrNull(
            "Lcom/facebook/rti/pushv2/inapp/InappFbnsService;",
        )?.superclass
        val fbnsSuper = mutableClassDefByOrNull(
            "Lcom/facebook/rti/push/service/FbnsService;",
        )?.superclass
        if (inappFbnsSuper != null && inappFbnsSuper == fbnsSuper && inappFbnsSuper != "Landroid/app/Service;") {
            neutralizeServiceClass(inappFbnsSuper, includeOnCreate = true)
        }
    }
}

private fun patchManifest(
    disablePush: Boolean,
    disableBrowserSandbox: Boolean,
    disableCrossAppWakeups: Boolean,
) {
    document("AndroidManifest.xml").use { document ->
        val root = document.documentElement
        val appNode = root.getElementsByTagName("application").item(0) as? Element
            ?: throw PatchException("AndroidManifest.xml has no <application> element")

        val permissions = root.getElementsByTagName("uses-permission")
        for (i in permissions.length - 1 downTo 0) {
            val element = permissions.item(i) as Element
            if (element.getAttribute("android:name") in BLOCKED_PERMISSIONS) {
                root.removeChild(element)
            }
        }

        val disabledComponents = mutableSetOf<String>().apply {
            addAll(ANALYTICS_COMPONENTS)
            addAll(TRACKING_PROVIDERS)
            addAll(BACKGROUND_COMPONENTS)
            if (disableCrossAppWakeups) addAll(CROSS_APP_WAKEUP_COMPONENTS)
            if (disablePush) addAll(PUSH_COMPONENTS)
            if (disableBrowserSandbox) addAll(SANDBOX_COMPONENTS)
        }
        val blockedProcesses = mutableSetOf<String>().apply {
            addAll(ALWAYS_BLOCKED_PROCESSES)
            if (disablePush) addAll(PUSH_PROCESSES)
            if (disableBrowserSandbox) addAll(SANDBOX_PROCESSES)
        }

        // Keep component-manager metadata in sync so a forced refresh also disables
        // components that were previously left enabled by an older patch or update.
        fun Element.disableComponent() {
            setAttribute("android:enabled", "false")
            setAttribute("android:exported", "false")
            removeAttribute("android:process")

            val intentFilters = getElementsByTagName("intent-filter")
            for (i in intentFilters.length - 1 downTo 0) {
                val filter = intentFilters.item(i)
                filter.parentNode.removeChild(filter)
            }

            val metadata = getElementsByTagName("meta-data")
            for (key in listOf("default-state", "cmp_manager.persist_state")) {
                val existing = (0 until metadata.length)
                    .map { metadata.item(it) as Element }
                    .firstOrNull { it.getAttribute("android:name") == key }
                val entry = existing ?: document.createElement("meta-data").also { entry ->
                    entry.setAttribute("android:name", key)
                    appendChild(entry)
                }
                entry.removeAttribute("android:resource")
                entry.setAttribute("android:value", "false")
            }
        }

        for (tagName in listOf("activity", "activity-alias", "service", "receiver")) {
            val components = appNode.getElementsByTagName(tagName)
            for (i in 0 until components.length) {
                val element = components.item(i) as Element
                val name = element.getAttribute("android:name")
                val process = element.getAttribute("android:process")
                when {
                    name in disabledComponents -> element.disableComponent()
                    // Never silently leak a component from a blocked daemon process into
                    // the main process: disable services/receivers and only move
                    // activities (e.g. Honolulu camera UI) to the main process.
                    process in blockedProcesses && tagName != "activity" && tagName != "activity-alias" ->
                        element.disableComponent()
                    process in blockedProcesses -> element.removeAttribute("android:process")
                }
            }
        }

        // Content providers marked enabled=false are still instantiated by ActivityThread
        // on some Android builds during process bind. Remove them from the manifest
        // completely so disabled/missing classes cannot crash startup.
        val providers = appNode.getElementsByTagName("provider")
        for (i in providers.length - 1 downTo 0) {
            val element = providers.item(i) as Element
            val name = element.getAttribute("android:name")
            val process = element.getAttribute("android:process")
            if (name in disabledComponents || process in blockedProcesses) {
                element.parentNode.removeChild(element)
            } else if (name == "androidx.startup.InitializationProvider") {
                val metadata = element.getElementsByTagName("meta-data")
                for (j in metadata.length - 1 downTo 0) {
                    val meta = metadata.item(j) as Element
                    if (meta.getAttribute("android:name") == "androidx.profileinstaller.ProfileInstallerInitializer") {
                        meta.parentNode.removeChild(meta)
                    }
                }
            }
        }
    }
}

private fun patchWorkManagerScheduling() {
    SystemJobSchedulerScheduleFingerprint.matchAll().forEach { match ->
        match.method.addInstruction(0, "return-void")
    }
    mutableClassDefByOrNull("Lcom/instagram/emergencypush/EmergencyPushPeriodicFetchWorker;")
        ?.methods
        ?.firstOrNull { candidate ->
            candidate.implementation != null &&
                candidate.returnType == "V" &&
                candidate.parameterTypes == listOf("Landroid/content/Context;")
        }
        ?.addInstruction(0, "return-void")
}

private fun patchFbnsStarters() {
    FbnsStartServiceFingerprint.matchAll().forEach { match ->
        match.method.addInstruction(0, "return-void")
    }
    FbnsEnableAndRegisterFingerprint.matchAll().forEach { match ->
        match.method.addInstruction(0, "return-void")
    }
}

@Suppress("unused")
val disableBackgroundAndTelemetryPatch =
    patch(
        name = "Disable background processes and telemetry",
        description = "Disables background daemons, analytics uploaders, Falco logging, " +
            "tracking/cross-app providers, blocks WorkManager job scheduling and FBNS " +
            "runtime starts, neutralizes JobServices/receivers/push services in bytecode " +
            "and forces component state refresh on every cold start.",
        default = true,
    ) {
        compatibleWith(COMPATIBILITY_INSTAGRAM)

        val disablePush by booleanOption(
            key = "disablePush",
            default = true,
            title = "Disable push services",
            description = "Also disables FBNS/MQTT/FCM push services and processes. " +
                "Instagram notifications will stop working.",
        )
        val disableCrossAppWakeups by booleanOption(
            key = "disableCrossAppWakeups",
            default = true,
            title = "Disable cross-app Meta wakeups",
            description = "Removes exported cross-app providers and disables cross-app services " +
                "so WhatsApp, Facebook and Threads cannot wake Instagram in the background.",
        )
        val disableBrowserSandbox by booleanOption(
            key = "disableBrowserSandbox",
            default = false,
            title = "Disable in-app browser sandbox processes",
            description = "Disables Chromium/Helium sandboxed processes. " +
                "This can break links opened inside Instagram.",
        )

        execute {
            val pushDisabled = disablePush == true
            val sandboxDisabled = disableBrowserSandbox == true
            val crossAppDisabled = disableCrossAppWakeups == true

            patchComponentRefresh()
            patchManifest(pushDisabled, sandboxDisabled, crossAppDisabled)
            patchUploaders()
            patchSamplingBridge()
            patchFalcoCallers()
            patchReceivers(pushDisabled)
            patchJobServices(pushDisabled)
            patchServices(pushDisabled)
            patchWorkManagerScheduling()
            if (pushDisabled) patchFbnsStarters()
        }
    }
