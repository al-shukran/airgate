/*
 * Copyright (C) 2026 The Airgate project contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package com.airgate.dhizuku

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.pm.PackageInfo
import android.database.Cursor
import android.net.Uri
import android.os.Binder
import android.os.Bundle
import android.os.IBinder
import androidx.test.core.app.ApplicationProvider
import com.airgate.domain.model.AppConfig
import com.rosan.dhizuku.aidl.IDhizuku
import com.rosan.dhizuku.api.Dhizuku
import com.rosan.dhizuku.shared.DhizukuVariables
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.lsposed.hiddenapibypass.HiddenApiBypass
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import java.lang.reflect.Proxy

private val OWNER = ComponentName(DhizukuServerIdentity.PACKAGE_NAME, DhizukuServerIdentity.ADMIN_CLASS_NAME)

/**
 * The first call a new [DhizukuManager] receives works, whatever that call is. The real Dhizuku client library
 * runs against a stand-in server, and its process-wide state is cleared before each test, as in a new process.
 */
@RunWith(RobolectricTestRunner::class)
@Config(
    shadows = [
        ShadowOwnerDevicePolicyManager::class,
        ShadowDevicePolicyService::class,
        ShadowTrustedSignerReader::class,
        ShadowHiddenApiBypass::class
    ]
)
class DhizukuFirstCallTest {

    private val context: Context = ApplicationProvider.getApplicationContext()
    private lateinit var manager: DhizukuManager

    @Before
    fun startProcess() {
        listOf("mContext", "mOwnerComponent", "remote").forEach { name ->
            Dhizuku::class.java.getDeclaredField(name).apply { isAccessible = true }.set(null, null)
        }
        shadowOf(context.packageManager).installPackage(
            PackageInfo().apply { packageName = DhizukuServerIdentity.PACKAGE_NAME }
        )
        Robolectric.buildContentProvider(StandInDhizukuProvider::class.java)
            .create(DhizukuVariables.getProviderAuthorityName(DhizukuServerIdentity.PACKAGE_NAME))
        ShadowOwnerDevicePolicyManager.calls.clear()
        ShadowOwnerDevicePolicyManager.deviceOwner = true
        // A long bound: these tests are about the connection, not about the transaction timeout.
        manager = DhizukuManager(context, transactionTimeoutMs = 30_000)
    }

    @After
    fun closeManager() {
        manager.close()
    }

    @Test
    fun `first call can set a global setting`() {
        assertTrue(manager.setGlobalSetting("airplane_mode_on", "1", AppConfig()))
        assertCalled("setGlobalSetting")
    }

    @Test
    fun `first call can add a user restriction`() {
        assertTrue(manager.addUserRestriction("no_usb_file_transfer", AppConfig()))
        assertCalled("addUserRestriction")
    }

    @Test
    fun `first call can clear a user restriction`() {
        assertTrue(manager.clearUserRestriction("no_usb_file_transfer", AppConfig()))
        assertCalled("clearUserRestriction")
    }

    @Test
    fun `first call can block uninstall`() {
        assertTrue(manager.setUninstallBlocked(context.packageName, true))
        assertCalled("setUninstallBlocked")
    }

    @Test
    fun `first call can set the packages the user cannot control`() {
        assertTrue(manager.setUserControlDisabledPackages(listOf(context.packageName)))
        assertCalled("setUserControlDisabledPackages")
    }

    @Test
    fun `first call can read the uninstall block`() {
        assertEquals(true, manager.isUninstallBlocked(context.packageName))
        assertCalled("isUninstallBlocked")
    }

    @Test
    fun `first call can read the packages the user cannot control`() {
        assertEquals(listOf(context.packageName), manager.getUserControlDisabledPackages())
        assertCalled("getUserControlDisabledPackages")
    }

    @Test
    fun `first call can read the owner component`() {
        assertEquals(OWNER, manager.getAdminComponent())
    }

    @Test
    fun `a long-lived connection reports UNAVAILABLE after device ownership is removed`() {
        assertEquals(DhizukuAvailability.AUTHORIZED, manager.getDhizukuAvailability())

        // Ownership is removed while the stand-in server keeps running and still grants the app permission.
        ShadowOwnerDevicePolicyManager.deviceOwner = false
        assertTrue(Dhizuku.isPermissionGranted())

        assertEquals(DhizukuAvailability.UNAVAILABLE, manager.getDhizukuAvailability())
    }

    private fun assertCalled(method: String) {
        assertEquals(listOf(method to OWNER), ShadowOwnerDevicePolicyManager.calls)
    }
}

/** Hands out the binder of a server that has granted this app permission. */
class StandInDhizukuProvider : ContentProvider() {
    override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
        val binder = Binder()
        val server = Proxy.newProxyInstance(IDhizuku::class.java.classLoader, arrayOf(IDhizuku::class.java)) { _, m, _ ->
            when (m.name) {
                "asBinder" -> binder
                "isPermissionGranted" -> true
                else -> throw UnsupportedOperationException(m.name)
            }
        } as IDhizuku
        binder.attachInterface(server, IDhizuku.DESCRIPTOR)
        return Bundle().apply { putBinder(DhizukuVariables.PARAM_DHIZUKU_BINDER, binder) }
    }

    override fun onCreate() = true
    override fun query(uri: Uri, p: Array<String>?, s: String?, a: Array<String>?, o: String?): Cursor? = null
    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, s: String?, a: Array<String>?): Int = 0
    override fun update(uri: Uri, values: ContentValues?, s: String?, a: Array<String>?): Int = 0
}

/** A device whose owner is Dhizuku; records each policy call with the admin it was made as. */
@Implements(DevicePolicyManager::class)
class ShadowOwnerDevicePolicyManager {
    companion object {
        val calls = mutableListOf<Pair<String, ComponentName>>()

        /** True while Dhizuku is the device owner; false once ownership is removed. */
        var deviceOwner = true
    }

    @Implementation
    fun getActiveAdmins(): List<ComponentName> = if (deviceOwner) listOf(OWNER) else emptyList()

    @Implementation
    fun isDeviceOwnerApp(packageName: String): Boolean = deviceOwner && packageName == OWNER.packageName

    @Implementation
    fun setGlobalSetting(admin: ComponentName, setting: String, value: String) {
        calls += "setGlobalSetting" to admin
    }

    @Implementation
    fun addUserRestriction(admin: ComponentName, key: String) {
        calls += "addUserRestriction" to admin
    }

    @Implementation
    fun clearUserRestriction(admin: ComponentName, key: String) {
        calls += "clearUserRestriction" to admin
    }

    @Implementation
    fun setUninstallBlocked(admin: ComponentName, packageName: String, blocked: Boolean) {
        calls += "setUninstallBlocked" to admin
    }

    @Implementation
    fun isUninstallBlocked(admin: ComponentName, packageName: String): Boolean {
        calls += "isUninstallBlocked" to admin
        return true
    }

    @Implementation
    fun setUserControlDisabledPackages(admin: ComponentName, packages: List<String>) {
        calls += "setUserControlDisabledPackages" to admin
    }

    @Implementation
    fun getUserControlDisabledPackages(admin: ComponentName): List<String> {
        calls += "getUserControlDisabledPackages" to admin
        return listOf(ApplicationProvider.getApplicationContext<Context>().packageName)
    }
}

/**
 * Robolectric gives [DevicePolicyManager] no service binder. The Dhizuku path reroutes that binder before it makes
 * a call, so it needs one to reroute.
 */
@Implements(className = "android.app.admin.IDevicePolicyManager\$Stub")
class ShadowDevicePolicyService {
    companion object {
        @JvmStatic
        @Implementation
        fun asInterface(binder: IBinder?): Any {
            val type = Class.forName("android.app.admin.IDevicePolicyManager")
            val own = binder ?: Binder()
            return Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, m, _ ->
                if (m.name == "asBinder") own else throw UnsupportedOperationException(m.name)
            }
        }
    }
}

/**
 * Reports the certificate Airgate trusts, which a test cannot sign with. The owner package and component checks
 * still run.
 */
@Implements(AndroidDhizukuSignerReader::class)
class ShadowTrustedSignerReader {
    @Implementation
    fun readSignerDigests(): List<String>? =
        listOf("8934df3b402d650e0ec7b5d1e3a8cfcc1181b4378e1b8df257ea126d474c685a")
}

/** The hidden-API exemption needs the Android runtime; there is nothing to exempt on the JVM. */
@Implements(HiddenApiBypass::class)
class ShadowHiddenApiBypass {
    companion object {
        @JvmStatic
        @Implementation
        fun __staticInitializer__() = Unit

        @JvmStatic
        @Implementation
        fun setHiddenApiExemptions(vararg signaturePrefixes: String): Boolean = true
    }
}
