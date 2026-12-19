package com.airgate

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Test

/** Robolectric must run from the Gradle-verified jars; online it downloads its own without verification. */
class RobolectricOfflineTest {
    @Test
    fun robolectricRunsOfflineFromTheVerifiedJars() {
        assertEquals("true", System.getProperty("robolectric.offline"))
        val jars = File(System.getProperty("robolectric.dependency.dir").orEmpty()).list().orEmpty()
        assertEquals(3, jars.count { it.startsWith("android-all-instrumented-") && it.endsWith(".jar") })
    }
}
