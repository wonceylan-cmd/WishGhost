package io.github.wonceylan.wishghost.shizuku;

import android.os.ParcelFileDescriptor;
import android.view.Surface;

/**
 * 第三阶段 Shizuku UserService 跨进程 AIDL 接口骨架。
 * 事务码 16777114 为 Shizuku 约定的 destroy() 销毁钩子。
 */
interface IMuseShizukuService {
    void destroy() = 16777114;

    String ping() = 1;
    int createVirtualDisplay(String name, int width, int height, int densityDpi) = 2;
    boolean destroyVirtualDisplay(int displayId) = 3;
    boolean launchAppOnDisplay(String packageName, String activityName, int displayId) = 4;
    boolean injectTap(int displayId, float x, float y) = 5;
    boolean injectSwipe(int displayId, float x1, float y1, float x2, float y2, long durationMs) = 6;
    boolean injectKey(int displayId, int keyCode) = 7;
    byte[] captureFrame(int displayId, int maxWidth, int quality) = 8;
    String queryAppOps(String packageName, int hours) = 9;
    boolean injectLongPress(int displayId, float x, float y, long durationMs) = 10;
    String listDisplayTasks(int displayId) = 11;
    String switchTaskOnDisplay(int displayId, int taskId, String packageName) = 12;
    String wakeVirtualDisplayIfNeeded(int displayId) = 13;
    String destroyVirtualDisplayWithMigration(int displayId) = 14;
    String getDisplayPowerState(int displayId) = 15;
    String queryBatteryStats(String packageName, int topN) = 16;
    String createVirtualDisplayWithReport(String name, int width, int height, int densityDpi) = 17;
    boolean launchAppOnDisplayWithOptions(String packageName, String activityName, int displayId, boolean keepTaskOnDestroy) = 18;
    String destroyVirtualDisplayWithPolicy(int displayId, String migratePolicy) = 19;
    String createVirtualDisplayWithOptions(String name, int width, int height, int densityDpi, boolean ownFocus) = 20;
    String launchAppOnDisplayWithFocusMode(String packageName, String activityName, int displayId, boolean keepTaskOnDestroy, String focusMode) = 21;
    String probeMainDisplayFocusAndIme() = 22;
    String recoverMainDisplayImeBinding(int virtualDisplayId, String baselineJson, boolean allowFocusBounce) = 23;
    String recoverMainDisplayImeBindingWithOptions(int virtualDisplayId, String baselineJson, boolean allowFocusBounce, boolean bounceOnImeInputHidden) = 24;
    String createVirtualDisplayWithImePolicy(String name, int width, int height, int densityDpi, boolean ownFocus, String imePolicyMode) = 25;
    int[] getActiveDisplayIds() = 26;
    String dumpDisplayTreeViaUiAutomation(int displayId, int maxNodes, int timeoutMs) = 27;
    String wakeUpDevice(String reason, String method, boolean force) = 28;
    boolean startMirrorWithPipe(int displayId, in ParcelFileDescriptor writeFd, int width, int height, int fps, int bitrateBps, long autoOffTimeoutMs) = 29;
    boolean stopMirror(int displayId, String reason) = 30;
    boolean requestMirrorKeyFrame(int displayId) = 31;
    String getMirrorSnapshot(int displayId) = 32;
    boolean attachMirrorOverlaySurface(int displayId, in Surface overlaySurface, int width, int height) = 33;
    boolean detachMirrorOverlaySurface(int displayId) = 34;
    int getServiceVersion() = 35;
    String[] getCapabilities() = 36;
    String forceStopPackage(String packageName) = 37;
    String installApkFromPath(String apkPath, String expectedPackageName) = 38;
    String uninstallPackage(String packageName) = 39;
    String clearPackageCache(String packageName) = 40;
    String executeWhitelistedFileOp(String requestJson) = 41;
    String executeSystemSettingOp(String requestJson) = 42;
    String executePermissionOp(String requestJson) = 43;
    String executeDiagnosticQuery(String requestJson) = 44;
    String executeReadonlyShellTemplate(String requestJson) = 45;
    String executeShellCommand(String requestJson) = 46;
}
