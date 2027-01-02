package local.grapheneanchor.phone

import android.app.KeyguardManager
import android.app.admin.DeviceAdminInfo
import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.UserManager
import android.provider.Settings

class PhoneLockAdmin : DeviceAdminReceiver()

internal object PhoneLock {
    enum class Status { UNAVAILABLE, CREDENTIAL, ADMIN, READY }

    private fun admin(context: Context) = ComponentName(context, PhoneLockAdmin::class.java)

    fun status(context: Context): Status = try {
        val manager = checkNotNull(context.getSystemService(DevicePolicyManager::class.java))
        val users = checkNotNull(context.getSystemService(UserManager::class.java))
        val keyguard = checkNotNull(context.getSystemService(KeyguardManager::class.java))
        val component = admin(context)
        val active = manager.isAdminActive(component)
        status(
            supported = context.packageManager.hasSystemFeature(PackageManager.FEATURE_DEVICE_ADMIN) &&
                context.packageManager.hasSystemFeature(PackageManager.FEATURE_SECURE_LOCK_SCREEN),
            foreground = users.isUserForeground,
            profile = users.isProfile,
            secure = keyguard.isDeviceSecure,
            active = active,
            granted = active && manager.hasGrantedPolicy(component, DeviceAdminInfo.USES_POLICY_FORCE_LOCK)
        )
    } catch (_: RuntimeException) {
        Status.UNAVAILABLE
    }

    internal fun status(supported: Boolean, foreground: Boolean, profile: Boolean, secure: Boolean,
                        active: Boolean, granted: Boolean): Status = when {
        !supported || !foreground || profile -> Status.UNAVAILABLE
        !secure -> Status.CREDENTIAL
        !active -> Status.ADMIN
        !granted -> Status.UNAVAILABLE
        else -> Status.READY
    }

    fun ready(context: Context) = status(context) == Status.READY

    fun request(context: Context): Intent {
        if (status(context) != Status.ADMIN) return Intent(Settings.ACTION_SECURITY_SETTINGS)
        return Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN)
            .putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, admin(context))
            .putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION, context.getString(R.string.phone_lock_explanation))
    }

    // lockNow returns void. Success means the system accepted the request, not that the screen is already locked.
    fun lockNow(context: Context): Boolean = submit(status(context)) {
        checkNotNull(context.getSystemService(DevicePolicyManager::class.java)).lockNow()
    }

    internal fun submit(status: Status, lock: () -> Unit): Boolean {
        if (status != Status.READY) return false
        return try {
            lock()
            true
        } catch (_: RuntimeException) {
            false
        }
    }
}
