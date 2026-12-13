// The host app's start (PLAN.md step 6): asks for the music, video and picture permissions, scans the library
// into the firmware's file system root, asks the first time for the owner's own firmware file
// and makes the firmware's files from it (1072: Firmware.unpack), then starts the firmware (Firmware.kt) and shows
// its screen (Screen.kt, over the SurfaceView whose layers show the frames: Zscreen.kt),
// the status line on top until the first frame; every few seconds the log and the screen
// go to Download/Zune (Report.kt).
package zune.host

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioManager
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.KeyEvent
import android.view.SurfaceView
import android.view.WindowManager
import android.window.OnBackInvokedDispatcher
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.SeekBar
import android.widget.TextView
import java.io.File
import java.util.Locale
import kotlin.math.abs
import kotlin.math.roundToInt
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : Activity() {
    private lateinit var status: TextView
    private lateinit var choose: Button
    private var songs = 0
    private lateinit var screen: Screen
    private val handler = Handler(Looper.getMainLooper())
    private val reporter = Executors.newSingleThreadExecutor()
    private val report = object : Runnable {
        override fun run() {
            val frame = screen.frame()
            val log = File(Firmware.run(this@MainActivity), "zrun.log")
            reporter.execute { Report.write(this@MainActivity, log, frame) }
            handler.postDelayed(this, REPORT_MS)
        }
    }
    /** A web link the firmware opens (Firmware.open, android/shim/browser.c): with Android's
     *  "Open with", or the default browser for none (1026). */
    private val links = object : Runnable {
        override fun run() {
            val f = Firmware.open(this@MainActivity)
            if (f.exists()) {
                val url = f.readText().trim()
                f.delete()
                if (url == DISPLAY) {
                    pickScale()
                    handler.postDelayed(this, LINKS_MS)
                    return
                }
                try {
                    startActivity(
                        if (url.isEmpty()) Intent.makeMainSelectorActivity(Intent.ACTION_MAIN, Intent.CATEGORY_APP_BROWSER)
                        else Intent.createChooser(Intent(Intent.ACTION_VIEW, Uri.parse(url)), null)
                    )
                } catch (e: ActivityNotFoundException) {
                    Log.w(TAG, "links: nothing opens $url")
                }
            }
            handler.postDelayed(this, LINKS_MS)
        }
    }

    /** The main menu's display (1060, android/runtime/zload.c): a plain pop-up with one slider,
     *  1x the Zune's own size to 2x; OK keeps the scale and starts the app again at it (the
     *  firmware fits each page once, as it is made, so a new scale isn't live). */
    private fun pickScale() {
        val was = Firmware.picked(this)
        val label = TextView(this).apply { textSize = 20f; setPadding(48, 32, 48, 0) }
        val steps = ((Firmware.SCALE_HIGH - Firmware.SCALE_LOW) / SCALE_STEP).roundToInt()
        fun scaleAt(p: Int) = Firmware.SCALE_LOW + p * SCALE_STEP
        val bar = SeekBar(this).apply {
            max = steps
            progress = ((was - Firmware.SCALE_LOW) / SCALE_STEP).roundToInt()
            setPadding(48, 32, 48, 32)
            setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                override fun onProgressChanged(b: SeekBar, p: Int, user: Boolean) {
                    label.text = String.format(Locale.ROOT, "%.2fx", scaleAt(p))
                }
                override fun onStartTrackingTouch(b: SeekBar) {}
                override fun onStopTrackingTouch(b: SeekBar) {}
            })
        }
        label.text = String.format(Locale.ROOT, "%.2fx", scaleAt(bar.progress))
        AlertDialog.Builder(this)
            .setTitle("Scale")
            .setView(LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                addView(label)
                addView(bar)
            })
            .setPositiveButton("OK") { _, _ ->
                val now = scaleAt(bar.progress)
                if (abs(now - was) > 0.001f) {
                    Firmware.pick(this, now)
                    restart()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    /** The firmware again at the new scale: zrun stopped (its processes with it), started anew,
     *  and the activity made again, so its screen takes the new run's frames and touch pipe. */
    private fun restart() {
        Log.i(TAG, "display: the firmware again at scale ${Firmware.picked(this)}")
        val root = root(this)
        screen.display(false)                // the history saved first (library.c's saver)
        Thread {                             // off the UI thread: zrun's end can take seconds
            Thread.sleep(SAVE_MS)
            Firmware.stop()
            Firmware.start(this, root)       // (a window's context: Firmware reads its size)
        }.start()
        recreate()
    }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        status = TextView(this).apply {
            textSize = 16f
            setOnApplyWindowInsetsListener { v, insets ->   // below the status bar and the camera
                val top = insets.getInsets(android.view.WindowInsets.Type.systemBars() or
                    android.view.WindowInsets.Type.displayCutout()).top
                v.setPadding(48, top + 32, 48, 0)
                insets
            }
        }
        screen = Screen(this, Firmware.screen(this), Firmware.input(this))
        screen.onFirstFrame = { status.visibility = TextView.GONE }
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)  // a music player stays lit
        volumeControlStream = AudioManager.STREAM_MUSIC  // the buttons set the music's volume, playing or not
        Zscreen.start()                      // before the firmware: zrun finds its socket
        Zscreen.fastest(display?.supportedModes?.maxOfOrNull { it.refreshRate } ?: 0f)
        val layers = SurfaceView(this).apply { holder.addCallback(Zscreen) }
        choose = Button(this).apply {
            text = "Choose the firmware file"
            visibility = Button.GONE
            setOnClickListener { pickFirmware() }
        }
        setContentView(FrameLayout(this).apply {
            addView(layers)
            addView(screen)
            addView(status)
            addView(choose, FrameLayout.LayoutParams(FrameLayout.LayoutParams.WRAP_CONTENT,
                FrameLayout.LayoutParams.WRAP_CONTENT, android.view.Gravity.CENTER))
        })
        // Back comes this way on Android 16, not as a key: a press and release for the firmware
        onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT) {
            screen.key("back", true)
            screen.key("back", false)
        }
        // the firmware's playback to Android: awake in the background, audio focus (Playback.kt)
        startForegroundService(Intent(this, Playback::class.java))
        val missing = PERMISSIONS.filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (missing.isEmpty()) scan() else requestPermissions(missing.toTypedArray(), 1)
    }

    override fun onRequestPermissionsResult(code: Int, permissions: Array<String>, results: IntArray) {
        // each kind the owner allows is scanned (LibraryScan skips the others)
        if (PERMISSIONS.any { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }) scan()
        else {
            status.text = "No media permission: the library stays empty."
            boot(0)
        }
    }

    private fun scan() {
        if (scanned.getAndSet(true)) return  // once per process: the toy has no rescans
        Thread {
            val n = LibraryScan.write(this, root(this))
            Log.i(TAG, "library: $n songs")
            runOnUiThread { boot(n) }
        }.start()
    }

    private fun boot(songs: Int) {
        if (started.getAndSet(true)) return  // once per process
        this.songs = songs
        when {
            Firmware.ready(this) -> go()
            Firmware.cab(this).exists() -> unpack()
            else -> ask(null)
        }
    }

    private fun go() {
        choose.visibility = Button.GONE
        status.text = "Library: $songs songs. Starting the firmware."
        Thread { Firmware.start(this, root(this)) }.start()
    }

    /** No firmware yet (1072): the owner's own Zune HD 4.5 firmware file is asked for; the
     *  app makes what it needs from it, on the phone. */
    private fun ask(problem: String?) {
        status.text = (if (problem != null) "That file didn't work: $problem.\n\n" else "") +
            "This app needs your own copy of the Zune HD 4.5 firmware, the file named " +
            "PavoBaseline.cab. It is unpacked on this phone and stays here; nothing is sent anywhere."
        choose.visibility = Button.VISIBLE
    }

    private fun pickFirmware() {
        try {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*"), PICK_FIRMWARE)
        } catch (e: ActivityNotFoundException) {
            ask("this phone has no file picker")
        }
    }

    @Deprecated("the platform's own; this app has no AndroidX")
    override fun onActivityResult(code: Int, result: Int, data: Intent?) {
        super.onActivityResult(code, result, data)
        val uri = data?.data
        if (code != PICK_FIRMWARE || result != RESULT_OK || uri == null) return
        choose.visibility = Button.GONE
        status.text = "Copying the firmware file."
        Thread {
            val cab = Firmware.cab(this)
            val part = File(cab.path + ".part")
            val copied = runCatching {
                contentResolver.openInputStream(uri)!!.use { input -> part.outputStream().use { input.copyTo(it) } }
                part.renameTo(cab)
            }.getOrDefault(false)
            runOnUiThread { if (copied) unpack() else ask("it didn't copy") }
        }.start()
    }

    private fun unpack() {
        choose.visibility = Button.GONE
        status.text = "Unpacking the firmware."
        Thread {
            val problem = Firmware.unpack(this, root(this)) { line ->
                runOnUiThread { status.text = "Unpacking the firmware.\n" + line.removePrefix("zfirm: ") }
            }
            runOnUiThread {
                if (problem == null) go()
                else {
                    Firmware.cab(this).delete()
                    ask(problem)
                }
            }
        }.start()
    }

    /** Back in sight after being out of it: the firmware's display on again (phase 2 of 1047). */
    override fun onStart() {
        super.onStart()
        if (away.getAndSet(false)) screen.display(true)
    }

    /** Out of sight (home, another app, the phone's screen off): the firmware's display off,
     *  so it stops drawing until the app is back (the playback goes on). */
    override fun onStop() {
        away.set(true)
        screen.display(false)
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        handler.postDelayed(report, REPORT_MS)
        handler.postDelayed(links, LINKS_MS)
    }

    override fun onPause() {
        handler.removeCallbacks(report)
        handler.removeCallbacks(links)
        super.onPause()
    }

    /** The Zune's other buttons, to the firmware (play, next, previous) instead of Android.
     *  Volume stays Android's, with its overlay (the firmware plays at full, ZVOLUME). A short
     *  press of next or previous is a skip in the playback queue (touch.c skip(), 1073: as a
     *  key it acted only with Now Playing in front and its up within half a second). Held,
     *  it goes on as the key from its first repeat, with the repeats: a scrub (gemstone
     *  fast-forwards or rewinds on a repeat that comes after half a second, FUN_0004f72c). */
    override fun onKeyDown(code: Int, e: KeyEvent): Boolean {
        val name = KEYS[code] ?: return super.onKeyDown(code, e)
        if (name == "next" || name == "prev") {
            if (e.repeatCount > 0) {
                held.add(name)
                screen.key(name, true)
            }
        } else if (e.repeatCount == 0) screen.key(name, true)
        return true
    }

    override fun onKeyUp(code: Int, e: KeyEvent): Boolean {
        val name = KEYS[code] ?: return super.onKeyUp(code, e)
        if ((name == "next" || name == "prev") && !held.remove(name)) screen.skip(name)
        else screen.key(name, false)
        return true
    }

    /** Next or previous held past its first repeat: a scrub, as the key. */
    private val held = mutableSetOf<String>()

    companion object {
        /** The line the main menu's display writes where web links go (zload.c's display()). */
        private const val DISPLAY = "zune:display"
        private const val SCALE_STEP = 0.05f
        /** How long the firmware gets to save the history, out of sight, before a restart. */
        private const val SAVE_MS = 2000L
        private const val PICK_FIRMWARE = 2
        private val KEYS = mapOf(
            KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE to "play",
            KeyEvent.KEYCODE_MEDIA_NEXT to "next",
            KeyEvent.KEYCODE_MEDIA_PREVIOUS to "prev",
        )

        const val TAG = "zune"
        /** How often the log and the screen go to Download/Zune (Report.kt). */
        private const val REPORT_MS = 5000L
        /** How often a web link from the firmware is looked for. */
        private const val LINKS_MS = 500L
        val PERMISSIONS = listOf(
            Manifest.permission.READ_MEDIA_AUDIO,
            Manifest.permission.READ_MEDIA_VIDEO,
            Manifest.permission.READ_MEDIA_IMAGES,
        )
        private val scanned = AtomicBoolean()
        private val started = AtomicBoolean()
        /** The firmware was told its display is off (per process, as the firmware is: an
         *  activity made again while away still turns it back on). */
        private val away = AtomicBoolean()

        /** The firmware's file system root ($ZFS, android/shim/files.c) in the app's files. */
        fun root(activity: Activity) = File(activity.filesDir, "zfs")
    }
}
