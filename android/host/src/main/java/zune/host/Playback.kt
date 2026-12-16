// The firmware's playback, to Android (1038, 1039). A foreground service of the media
// playback type while the app runs: Android then doesn't freeze the app, and zrun, its child,
// in the background, so a song's end there starts the next as it does in front. zrun writes
// what plays to the file Firmware.state names (android/shim/dshow.c: "play|pause|stop PATH"
// at each change); the service shows it in a media session (the notification's and the lock
// screen's controls, headset buttons) and holds Android's audio focus while it plays: a
// call, another app's sound or unplugged headphones pause the firmware (with its play key,
// which toggles, so only when it plays), and the end of a short interruption plays on.
package zune.host

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.media.MediaMetadata
import android.media.session.MediaSession
import android.media.session.PlaybackState
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.provider.MediaStore
import android.system.Os
import android.system.OsConstants
import android.util.Log
import java.io.File

class Playback : Service() {
    private val handler = Handler(Looper.getMainLooper())
    private lateinit var session: MediaSession
    private lateinit var audio: AudioManager
    private var state = "stop"
    private var path = ""
    private var title = "Zune"
    private var artist = ""
    private var focused = false
    private var resume = false        // paused for a short interruption: plays on after it
    private val focus = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN)
        .setAudioAttributes(AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_MEDIA)
            .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
            .build())
        .setOnAudioFocusChangeListener { onFocus(it) }   // a ducking loss: Android lowers it itself
        .build()
    private val noisy = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (state == "play") key("play")   // headphones out: pause, as a music player does
        }
    }
    private val poll = object : Runnable {
        override fun run() {
            read()
            boost()
            handler.postDelayed(this, POLL_MS)
        }
    }
    private var gain = -1             // the gain last sent (millibels), -1 none yet
    private var polls = 0

    /** The gain on top of full (1028, the owner's choice): the top half of Android's music
     *  volume adds up to +15 dB, through the songs' limiter (android/shim/wave.c, sound.c);
     *  the bottom half stays Android's own. Sent when it changes, and again every few seconds
     *  for a zrun started since (a restart at a new scale). */
    private fun boost() {
        val max = audio.getStreamMaxVolume(AudioManager.STREAM_MUSIC)
        val now = audio.getStreamVolume(AudioManager.STREAM_MUSIC)
        val half = max / 2
        val mb = if (max > half && now > half) MAX_BOOST_MB * (now - half) / (max - half) else 0
        if (mb != gain || ++polls % RESEND_POLLS == 0) {
            gain = if (send("gain $mb")) mb else -1
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        audio = getSystemService(AudioManager::class.java)
        session = MediaSession(this, "Zune").apply {
            setCallback(object : MediaSession.Callback() {
                override fun onPlay() { if (state != "play") key("play") }
                override fun onPause() { if (state == "play") key("play") }
                override fun onSkipToNext() { send("skip next") }
                override fun onSkipToPrevious() { send("skip prev") }
            })
            isActive = true
        }
        getSystemService(NotificationManager::class.java)
            .createNotificationChannel(NotificationChannel(CHANNEL, "Playing", NotificationManager.IMPORTANCE_LOW))
        show("stop")
        startForeground(NOTIFICATION, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK)
        registerReceiver(noisy, IntentFilter(AudioManager.ACTION_AUDIO_BECOMING_NOISY), RECEIVER_NOT_EXPORTED)
        handler.post(poll)
    }

    override fun onDestroy() {
        handler.removeCallbacks(poll)
        unregisterReceiver(noisy)
        if (focused) audio.abandonAudioFocusRequest(focus)
        session.release()
        super.onDestroy()
    }

    /** Swiped away from the recent apps: the service stays only while something plays. */
    override fun onTaskRemoved(rootIntent: Intent?) {
        if (state != "play") stopSelf()
    }

    private fun read() {
        val line = try {
            Firmware.state(this).readText().trim()
        } catch (e: Exception) {
            return
        }
        if (line.isEmpty()) return   // written as it's read
        val s = line.substringBefore(' ')
        val p = line.substringAfter(' ', "")
        if (s == state && p == path) return
        state = s
        if (p != path) {
            path = p
            describe(p)
        }
        when (s) {
            "play" -> {
                if (!focused) focused = audio.requestAudioFocus(focus) == AudioManager.AUDIOFOCUS_REQUEST_GRANTED
                resume = false
            }
            "stop" -> if (focused) {
                audio.abandonAudioFocusRequest(focus)
                focused = false
            }
        }
        show(s)
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION, notification())
    }

    private fun onFocus(change: Int) {
        when (change) {
            AudioManager.AUDIOFOCUS_LOSS -> {   // another player took over
                focused = false
                resume = false
                if (state == "play") key("play")
            }
            AudioManager.AUDIOFOCUS_LOSS_TRANSIENT -> if (state == "play") {   // a call, a voice
                resume = true
                key("play")
            }
            AudioManager.AUDIOFOCUS_GAIN -> {
                if (resume && state == "pause") key("play")
                resume = false
            }
        }
    }

    /** The song's title and artist from the phone's library, by its file. */
    private fun describe(p: String) {
        title = File(p).nameWithoutExtension.ifEmpty { "Zune" }
        artist = ""
        try {
            contentResolver.query(MediaStore.Audio.Media.EXTERNAL_CONTENT_URI,
                arrayOf(MediaStore.Audio.Media.TITLE, MediaStore.Audio.Media.ARTIST),
                "${MediaStore.MediaColumns.DATA}=?", arrayOf(p), null)?.use { c ->
                if (c.moveToFirst()) {
                    title = c.getString(0) ?: title
                    artist = c.getString(1)?.takeIf { it != "<unknown>" } ?: ""
                }
            }
        } catch (e: Exception) {
            Log.w(MainActivity.TAG, "playback: $p: $e")
        }
        session.setMetadata(MediaMetadata.Builder()
            .putString(MediaMetadata.METADATA_KEY_TITLE, title)
            .putString(MediaMetadata.METADATA_KEY_ARTIST, artist)
            .build())
    }

    private fun show(s: String) {
        session.setPlaybackState(PlaybackState.Builder()
            .setActions(PlaybackState.ACTION_PLAY or PlaybackState.ACTION_PAUSE or PlaybackState.ACTION_PLAY_PAUSE or
                PlaybackState.ACTION_SKIP_TO_NEXT or PlaybackState.ACTION_SKIP_TO_PREVIOUS)
            .setState(when (s) {
                "play" -> PlaybackState.STATE_PLAYING
                "pause" -> PlaybackState.STATE_PAUSED
                else -> PlaybackState.STATE_STOPPED
            }, PlaybackState.PLAYBACK_POSITION_UNKNOWN, 1f)
            .build())
    }

    private fun notification(): Notification {
        val open = PendingIntent.getActivity(this, 0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_media_play)
            .setContentTitle(title)
            .setContentText(artist)
            .setContentIntent(open)
            .setOngoing(true)
            .setStyle(Notification.MediaStyle().setMediaSession(session.sessionToken))
            .build()
    }

    /** A firmware button (touch.c's names), pressed and let go, down zrun's input pipe. */
    private fun key(name: String) = send("key $name down\nkey $name up")

    /** Lines down zrun's input pipe (touch.c live()). Next and previous are skips in the
     *  playback queue itself (touch.c skip()): as keys they acted only with Now Playing in
     *  front, and only when the up came within half a second (1073: "takes two presses"). */
    private fun send(lines: String): Boolean {
        try {
            val fd = Os.open(Firmware.input(this).path, OsConstants.O_RDWR or OsConstants.O_NONBLOCK, 0)
            try {
                val bytes = "$lines\n".toByteArray()
                Os.write(fd, bytes, 0, bytes.size)
            } finally {
                Os.close(fd)
            }
            return true
        } catch (e: Exception) {
            if (!lines.startsWith("gain")) Log.w(MainActivity.TAG, "playback: $lines: $e")   // no zrun yet
            return false
        }
    }

    companion object {
        private const val CHANNEL = "playing"
        private const val NOTIFICATION = 1
        private const val POLL_MS = 300L
        private const val MAX_BOOST_MB = 1500   // +15 dB at the top of the slider
        private const val RESEND_POLLS = 10     // 3 s
    }
}
