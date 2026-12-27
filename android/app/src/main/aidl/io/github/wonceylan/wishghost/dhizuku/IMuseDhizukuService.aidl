package io.github.wonceylan.wishghost.dhizuku;

import android.os.ParcelFileDescriptor;

/**
 * Dhizuku Device Owner UserService 跨进程 AIDL 接口。
 * 注意：Dhizuku 服务端 UserService.java 在启动与退出时会分别向
 * FIRST_CALL_TRANSACTION + 1 与 FIRST_CALL_TRANSACTION + 2 发送无参数 oneway 事务，
 * 因此方法槽位 1 与 2 固定保留给 onDhizukuServiceCreate / onDhizukuServiceDestroy。
 */
interface IMuseDhizukuService {
    String ping();

    oneway void onDhizukuServiceCreate();

    oneway void onDhizukuServiceDestroy();

    boolean setUninstallBlocked(String packageName, boolean blocked);

    boolean isUninstallBlocked(String packageName);

    String setPackagesSuspended(in String[] packageNames, boolean suspended);

    boolean isPackageSuspended(String packageName);

    boolean setApplicationHidden(String packageName, boolean hidden);

    boolean isApplicationHidden(String packageName);

    String silentInstallApk(
        in ParcelFileDescriptor apkPfd,
        long apkSizeBytes,
        String expectedPackageName,
        String requestedVersionName
    );

    String silentUninstallPackage(String packageName);

    String lockNow();

    String wipeData(int flags);
}
