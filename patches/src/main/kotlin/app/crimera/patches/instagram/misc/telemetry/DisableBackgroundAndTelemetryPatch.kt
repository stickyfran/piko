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
    // Background jobs, warm-up, sync and boot receivers.
    "com.instagram.backgroundsync.BackgroundSyncJobService",
    "com.instagram.contacts.ccu.impl.CCUJobService",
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
    "com.instagram.publisher.CopypastaConnectivityChangeReceiver",
    "com.instagram.push.InstagramAppUpgradeEventReceiver",
    "com.facebook.errorreporting.lacrima.detector.broadcast.SecureShutdownBootBroadcastReceiver",
    // Generic WorkManager execution paths (keeps the app from doing generic background work).
    "androidx.work.impl.background.systemjob.SystemJobService",
    "androidx.work.impl.foreground.SystemForegroundService",
    "androidx.work.multiprocess.RemoteWorkManagerService",
    "androidx.work.impl.background.systemalarm.RescheduleReceiver",
    "androidx.work.impl.utils.ForceStopRunnable\$BroadcastReceiver",
)

private val PUSH_COMPONENTS = setOf(
    "com.facebook.rti.push.service.FbnsService",
    "com.facebook.rti.pushv2.inapp.InappFbnsService",
    "com.facebook.mqtt.service.MqttServiceV2",
    "com.instagram.push.FbnsInitBroadcastReceiver",
    "com.instagram.notifications.push.fbns.IgPushSdkFbnsReceiverShim",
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

private val RECEIVER_CLASSES = listOf(
    "Lcom/instagram/push/FbnsInitBroadcastReceiver;",
    "Lcom/instagram/appcomponentmanager/IgAppComponentReceiver;",
    "Lcom/instagram/notifications/push/fbns/IgPushSdkFbnsReceiverShim;",
    "Lcom/instagram/push/InstagramAppUpgradeEventReceiver;",
)

private fun patchReceivers() {
    for (descriptor in RECEIVER_CLASSES) {
        val classDef = mutableClassDefByOrNull(descriptor) ?: continue
        val method = classDef.methods.firstOrNull { candidate ->
            candidate.implementation != null &&
                candidate.name == "onReceive" &&
                candidate.returnType == "V"
        } ?: continue
        method.addInstruction(0, "return-void")
    }
}

private fun patchManifest(disablePush: Boolean, disableBrowserSandbox: Boolean) {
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
            }
        }
    }
}

@Suppress("unused")
val disableBackgroundAndTelemetryPatch =
    patch(
        name = "Disable background processes and telemetry",
        description = "Disables background daemons, analytics uploaders, Falco logging, " +
            "tracking providers and forces component state refresh on every cold start.",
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
        val disableBrowserSandbox by booleanOption(
            key = "disableBrowserSandbox",
            default = false,
            title = "Disable in-app browser sandbox processes",
            description = "Disables Chromium/Helium sandboxed processes. " +
                "This can break links opened inside Instagram.",
        )

        execute {
            patchComponentRefresh()
            patchManifest(disablePush == true, disableBrowserSandbox == true)
            patchUploaders()
            patchSamplingBridge()
            patchFalcoCallers()
            patchReceivers()
        }
    }
