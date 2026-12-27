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

package com.airgate.ui.alarm

import android.content.Context
import android.content.Intent

import android.media.AudioAttributes
import android.media.MediaPlayer
import android.media.RingtoneManager
import android.os.Build
import android.os.Bundle
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.text
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.airgate.R
import com.airgate.data.crypto.PinManager
import com.airgate.data.repository.ProtectedPrefsStore
import com.airgate.data.repository.SecurityStateRepository
import com.airgate.dhizuku.DhizukuManager
import com.airgate.domain.model.SecurityState
import com.airgate.engine.ThreatEngine
import com.airgate.ui.components.CapsuleStyle
import com.airgate.ui.components.PinVerifyDialog
import com.airgate.ui.components.PrimaryActionButton
import com.airgate.ui.theme.AirgateTheme
import com.airgate.ui.theme.ClearAirType
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class AlarmActivity : ComponentActivity() {

    private var mediaPlayer: MediaPlayer? = null
    private var vibrator: Vibrator? = null
    private lateinit var repository: SecurityStateRepository
    private lateinit var threatEngine: ThreatEngine
    private lateinit var dhizukuManager: DhizukuManager
    private var showPinDialog by mutableStateOf(false)
    private var breachCategory by mutableStateOf("SECURITY BREACH")
    private var breachDescription by mutableStateOf("Unauthorized activity detected")
    private var isCountdown by mutableStateOf(false)
    // The PIN was verified and the disarm is queued: an activity recreated before it closes
    // (rotation) closes only once the disarm is stored.
    private var disarmVerified = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Full screen lock screen flags
        window.addFlags(
            WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON or
                    WindowManager.LayoutParams.FLAG_SECURE
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        }
        // System bar icons that follow the theme, so they are readable on the screen background.
        enableEdgeToEdge()

        repository = SecurityStateRepository(applicationContext)
        dhizukuManager = DhizukuManager(applicationContext)
        threatEngine = ThreatEngine(applicationContext, repository, dhizukuManager)

        if (repository.getSecurityState() == SecurityState.WIPING) {
            // Once phone is wiped, immediately dismiss AlarmActivity so SimulatedWipeScreen takes priority
            finish()
            return
        }
        disarmVerified = savedInstanceState?.getBoolean(STATE_DISARM_VERIFIED) == true
        if (disarmVerified && isDisarmStored()) {
            finish()
            return
        }

        showAlarm(intent)
        // The countdown intent names no breach: a recreated alarm keeps the one it showed. The saved
        // breach is never older than this intent (after process death it is the first one again), and
        // a newer breach arrives through onNewIntent.
        savedInstanceState?.getString(STATE_BREACH_CATEGORY)?.let { breachCategory = it }
        savedInstanceState?.getString(STATE_BREACH_DESCRIPTION)?.let { breachDescription = it }

        startAlarmAudioAndVibration()
        // The disarm queued before the recreation may not have landed yet: decide again once it has.
        if (disarmVerified) {
            SecurityStateRepository.afterWrites {
                if (isDestroyed) return@afterWrites
                if (isDisarmStored()) closeAlarm() else showDisarmNotSaved()
            }
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                // Block back button; disarm required
            }
        })

        setContent {
            // A wipe that fires (or is simulated) while this alarm is open leaves no wipe to
            // cancel: close the alarm so the wipe screen takes over, as onCreate does.
            val securityState by repository.securityStateFlow.collectAsState()
            val scope = rememberCoroutineScope()
            LaunchedEffect(securityState) {
                if (securityState == SecurityState.WIPING) finish()
            }
            // A countdown runs even when its launch never reached this alarm, or when the alarm
            // was recreated while a queued disarm showed the armed state for a moment.
            val countdownShown = isCountdown || securityState == SecurityState.COUNTDOWN_WIPE
            // A state that cannot be read at launch is read again until it can: the flow then has it.
            LaunchedEffect(Unit) {
                while (repository.readNow { repository.getSecurityState() } == null) delay(1_000)
            }
            AirgateTheme {
                if (showPinDialog) {
                    // A refused wipe waiting to run again is a pending wipe too.
                    // While that cannot be read, a wipe may be waiting.
                    val cancelsWipe = countdownShown || repository.readNow {
                        repository.getSecurityState() == SecurityState.COUNTDOWN_WIPE || repository.isWipeRetryPending()
                    } != false
                    PinVerifyDialog(
                        repository = repository,
                        // Only a countdown alarm has a scheduled wipe; a plain alarm's
                        // dialog must not promise to cancel one (issue #1).
                        title = if (cancelsWipe) "Cancel Pending Wipe" else "Disarm & Dismiss Alarm",
                        description = if (cancelsWipe)
                            "Enter your Armed PIN to cancel the pending wipe and dismiss this alarm."
                        else
                            "Enter your Armed PIN to disarm and dismiss this alarm.",
                        confirmLabel = if (cancelsWipe) "Cancel Wipe" else "Disarm",
                        onDismiss = { showPinDialog = false },
                        onVerified = {
                            showPinDialog = false
                            disarmVerified = true
                            // Cancel any scheduled grace-window wipe: the owner disarmed in time.
                            // The accumulated threat score is intentionally preserved; PIN-gating
                            // dismissal must not zero the streak. The owner's PIN also clears the
                            // persistent in-app alarm marker: this is the acknowledgment path.
                            // The writes run on the write thread and the alarm closes once they landed.
                            val disarmed = SecurityStateRepository.writeAsync {
                                threatEngine.cancelPendingWipe()
                            }
                            scope.launch {
                                if (!disarmed.await()) {
                                    // The disarm was not stored: the countdown runs on.
                                    showDisarmNotSaved()
                                } else if (!isDisarmStored()) {
                                    // A countdown or a breach that followed the disarm keeps the alarm.
                                    disarmVerified = false
                                } else {
                                    closeAlarm()
                                }
                            }
                        }
                    )
                }
                AlarmScreen(
                    breachCategory = breachCategory,
                    breachDescription = breachDescription,
                    isCountdown = countdownShown,
                    onDismissAlarm = {
                        showPinDialog = true
                    }
                )
            }
        }
    }


    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(STATE_DISARM_VERIFIED, disarmVerified)
        outState.putString(STATE_BREACH_CATEGORY, breachCategory)
        outState.putString(STATE_BREACH_DESCRIPTION, breachDescription)
    }

    private companion object {
        const val NOT_DISMISSED_MESSAGE = "The alarm was not dismissed. Enter your Armed PIN again."
        const val STATE_DISARM_VERIFIED = "disarm_verified"
        const val STATE_BREACH_CATEGORY = "breach_category"
        const val STATE_BREACH_DESCRIPTION = "breach_description"
    }

    /**
     * Armed and compliant, no refused wipe waiting to run again and no pending alarm, all read without
     * a Keystore failure: a failed read can look like nothing pending. Under the wipe lock: a disarm
     * that cannot be stored shows the disarmed state before it puts the countdown back.
     */
    private fun isDisarmStored(): Boolean = synchronized(SecurityStateRepository.wipeTransitionLock) {
        val failures = ProtectedPrefsStore.operationalFailures()
        repository.getSecurityState() == SecurityState.ARMED_COMPLIANT &&
            !repository.isWipeRetryPending() &&
            repository.getPendingAlarm() == null &&
            ProtectedPrefsStore.operationalFailures() == failures
    }

    private fun closeAlarm() {
        stopAlarmAudioAndVibration()
        finish()
    }

    private fun showDisarmNotSaved() {
        disarmVerified = false
        // Only a countdown or a refused wipe leaves a wipe that "was not cancelled". While the
        // stored state cannot be read, what the alarm was launched as stands in.
        val wipePending = repository.readNow {
            repository.getSecurityState() == SecurityState.COUNTDOWN_WIPE || repository.isWipeRetryPending()
        } ?: isCountdown
        val message = if (wipePending) ThreatEngine.CANCEL_NOT_SAVED_MESSAGE else NOT_DISMISSED_MESSAGE
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    }

    /**
     * AlarmNotifier launches with CLEAR_TOP | SINGLE_TOP, so a countdown or a later breach
     * that fires while this alarm is on screen arrives here, not in onCreate.
     */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        showAlarm(intent)
    }

    private fun showAlarm(intent: Intent) {
        // The countdown intent names no breach: keep the one already shown.
        intent.getStringExtra("breach_category")?.let { breachCategory = it }
        intent.getStringExtra("breach_description")?.let { breachDescription = it }
        // A plain alarm must not hide a running countdown: an ALARM-tier breach during
        // the countdown launches with is_countdown=false, so the stored state decides
        // too. A refused wipe (WIPE FAILED) leaves no wipe pending and shows as plain.
        isCountdown = intent.getBooleanExtra("is_countdown", false) ||
            repository.getSecurityState() == SecurityState.COUNTDOWN_WIPE
    }

    override fun onDestroy() {
        super.onDestroy()
        dhizukuManager.close()
        stopAlarmAudioAndVibration()
    }

    private fun startAlarmAudioAndVibration() {
        try {
            val alarmUri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM)
                ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
            mediaPlayer = MediaPlayer().apply {
                setDataSource(applicationContext, alarmUri)
                setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_ALARM)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                        .build()
                )
                isLooping = true
                prepare()
                start()
            }
        } catch (e: Exception) {
            // Audio setup fallback
        }

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val vibratorManager = getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as VibratorManager
                vibrator = vibratorManager.defaultVibrator
            } else {
                @Suppress("DEPRECATION")
                vibrator = getSystemService(Context.VIBRATOR_SERVICE) as Vibrator
            }

            val pattern = longArrayOf(0, 500, 200, 500)
            vibrator?.vibrate(VibrationEffect.createWaveform(pattern, 0))
        } catch (e: Exception) {
            // Vibration fallback
        }
    }

    private fun stopAlarmAudioAndVibration() {
        try {
            mediaPlayer?.stop()
            mediaPlayer?.release()
            mediaPlayer = null
        } catch (e: Exception) {}

        try {
            vibrator?.cancel()
            vibrator = null
        } catch (e: Exception) {}
    }
}

@Composable
fun AlarmScreen(
    breachCategory: String,
    breachDescription: String,
    isCountdown: Boolean,
    onDismissAlarm: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(scheme.background)
            .safeDrawingPadding()
            .padding(horizontal = 28.dp, vertical = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        // Centred while it fits; a long text or a large font scrolls it, and the capsule
        // below keeps its full size.
        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState()),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Box(
                modifier = Modifier
                    .size(88.dp)
                    .background(scheme.errorContainer, CircleShape)
                    .border(1.dp, scheme.error, CircleShape),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = ImageVector.vectorResource(R.drawable.ic_shieldbang),
                    contentDescription = null,
                    tint = scheme.error,
                    modifier = Modifier.size(44.dp)
                )
            }

            Spacer(modifier = Modifier.height(36.dp))

            // Drawn in capitals as an eyebrow; the semantics keep the category as it is named.
            Text(
                text = breachCategory.uppercase(),
                style = ClearAirType.eyebrow,
                color = scheme.error,
                textAlign = TextAlign.Center,
                modifier = Modifier.clearAndSetSemantics { text = AnnotatedString(breachCategory) }
            )

            Spacer(modifier = Modifier.height(14.dp))

            Text(
                text = if (isCountdown) "Wipe Imminent" else "Security Breach",
                style = ClearAirType.display,
                color = scheme.onBackground,
                textAlign = TextAlign.Center
            )

            Spacer(modifier = Modifier.height(12.dp))

            Text(
                text = breachDescription,
                style = ClearAirType.body,
                color = scheme.onSurfaceVariant,
                textAlign = TextAlign.Center
            )
        }

        Spacer(modifier = Modifier.height(16.dp))

        PrimaryActionButton(
            text = if (isCountdown) "Disarm & Cancel Wipe" else "Disarm & Dismiss Alarm",
            onClick = onDismissAlarm,
            style = CapsuleStyle.Danger
        )

        Spacer(modifier = Modifier.height(14.dp))

        Text(
            text = if (isCountdown)
                "Wipe imminent · PIN required to cancel"
            else
                "Alarm active · PIN required",
            style = ClearAirType.small,
            color = scheme.onSurfaceVariant,
            textAlign = TextAlign.Center
        )
    }
}
