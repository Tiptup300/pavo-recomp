// Loads the firmware (PLAN.md step 6): the bring-up program android/runtime/zrun.c, packaged
// as lib/arm64-v8a/libzrun.so by tools/apk.sh, runs as a child process of the app, as
// tools/zrun.py runs it under adb. A program of its own keeps the app's address space out of
// the way: the images need fixed addresses below 4 GB (docs/arena.md), and a new process
// starts with them free. Its output goes to files/run/zrun.log, its frames (android/shim/
// egl.c) to files/run; the screen it shows to files/run/screen, or to the app's buffers through
// the socket Zscreen.NAME, and its touches come from the pipe files/run/input (Screen.kt).
package zune.host

import android.content.Context
import android.system.Os
import android.util.Log
import android.view.WindowInsets
import android.view.WindowManager
import java.io.File
import java.util.Locale
import kotlin.math.roundToInt

object Firmware {
    private const val ASSETS = "firmware"
    // The flash volumes zconfig_serv waits for (HKLM\Software\Microsoft\Zune\Directories):
    // kept between runs, like the device's flash.
    private val VOLUMES = listOf("Flash", "Flash2")

    fun run(context: Context) = File(context.filesDir, "run")
    /** The screen zrun shows ($ZSCREEN) and the pipe its touches come from ($ZINPUT). */
    fun screen(context: Context) = File(run(context), "screen")
    fun input(context: Context) = File(run(context), "input")
    /** What plays, as zrun writes it ($ZSTATE, android/shim/dshow.c; Playback.kt reads it). */
    fun state(context: Context) = File(run(context), "state")
    /** A web link the firmware opens ($ZOPEN, android/shim/browser.c; MainActivity opens it). */
    fun open(context: Context) = File(run(context), "open")

    /** The firmware's screen: 1.5 times the Zune HD's 272 wide, so everything is drawn smaller
     *  and more fits (1041), and as tall as the phone's shape below Android's status bar makes
     *  it ($ZWIDTH and $ZHEIGHT: android/shim/gwes.c and egl.c, and xuitree.c fits each page to
     *  it; 1027). The Zune HD's own was 272 by 480; a Pixel 7's 1080 by 2400, less the status
     *  bar, gives 408 by about 843. Screen.kt maps touches back to it. */
    @Volatile var width = 408
        private set
    @Volatile var height = 480
        private set

    /** The scale the owner picks on the main menu's display (1060): the firmware's screen is
     *  the Zune HD's 272 wide times it (1x the Zune's own, 1.5x the 408 above, at most 2x, the
     *  544 gwes.c takes), so a bigger scale draws everything smaller. Kept in the app's
     *  preferences; the firmware fits each page once as it is made, so a new one takes effect
     *  when the firmware starts again (MainActivity restarts the app). */
    const val SCALE_LOW = 1f
    const val SCALE_HIGH = 2f
    private const val SCALE_DEFAULT = 1.5f
    fun picked(context: Context): Float =
        context.getSharedPreferences("zune", Context.MODE_PRIVATE).getFloat("scale", SCALE_DEFAULT)
            .coerceIn(SCALE_LOW, SCALE_HIGH)
    fun pick(context: Context, scale: Float) {
        context.getSharedPreferences("zune", Context.MODE_PRIVATE).edit().putFloat("scale", scale).commit()
    }
    private fun width(context: Context) = ((272 * picked(context) / 2).roundToInt() * 2).coerceIn(272, 544)

    @Volatile private var process: Process? = null
    @Volatile private var generation = 0

    /** Stops the firmware, for a start again at a new scale: zrun, and its processes with it
     *  (android/runtime/zrun.c: each forked with PR_SET_PDEATHSIG). */
    fun stop() {
        generation++
        process?.let {
            it.destroyForcibly()
            it.waitFor()
        }
        process = null
    }

    /** The phone's screen below the status bar, portrait: width and height in pixels. */
    private fun room(context: Context): Pair<Float, Float> {
        val m = context.getSystemService(WindowManager::class.java).maximumWindowMetrics
        val b = m.bounds
        val top = m.windowInsets.getInsets(WindowInsets.Type.statusBars() or WindowInsets.Type.displayCutout()).top
        val w = minOf(b.width(), b.height()).toFloat()
        return w to maxOf(b.width(), b.height()).toFloat() - top
    }

    fun height(context: Context): Int {
        val (w, h) = room(context)
        return (width(context) * h / w).roundToInt().coerceIn(480, 1280)
    }

    /** How many times bigger zrun draws ($ZSCALE, android/shim/egl.c): the screen at the
     *  phone's own resolution, as large as it fits (a Pixel 7: 1080 / 408, about 2.65). */
    fun scale(context: Context): Float {
        val (w, h) = room(context)
        return minOf(w / width(context), h / height(context)).coerceIn(1f, 8f)
    }

    /** The firmware file the owner picked (1072: the Zune HD 4.5 firmware, PavoBaseline.cab),
     *  kept, so a new APK makes the firmware's files again without asking. The APK carries no
     *  part of the firmware: zfirm (android/host/src/main/c/zfirm.c, lib/arm64-v8a/libzfirm.so)
     *  makes image.bin, the Windows files and the start-up bar's bitmap from it, by the
     *  APK's recipe (tools/recipe.py), each checked by its SHA-1. */
    fun cab(context: Context) = File(context.filesDir, "firmware.cab")
    private fun dir(context: Context) = File(context.filesDir, "firmware")
    private fun stamp(context: Context) = context.assets.open("$ASSETS/stamp").use { it.readBytes() }.decodeToString()

    /** Whether the firmware's files are made, for this APK. */
    fun ready(context: Context): Boolean {
        val mark = File(dir(context), "stamp")
        return mark.exists() && mark.readText() == stamp(context) && File(dir(context), "image.bin").exists()
    }

    /** Makes the firmware's files from the kept firmware file; each line zfirm prints goes to
     *  progress. Null when done, else what went wrong (the file isn't the right firmware, say). */
    fun unpack(context: Context, root: File, progress: (String) -> Unit): String? {
        val dir = dir(context)
        dir.deleteRecursively()
        dir.mkdirs()
        for (name in listOf("image.txt", "recipe.txt")) copy(context, "$ASSETS/$name", File(dir, name))
        val out = File(dir, "out")
        val program = File(context.applicationInfo.nativeLibraryDir, "libzfirm.so")
        val p = ProcessBuilder(program.path, cab(context).path, File(dir, "recipe.txt").path, out.path)
            .redirectErrorStream(true).start()
        var last = ""
        p.inputStream.bufferedReader().forEachLine {
            last = it
            Log.i(MainActivity.TAG, it)
            progress(it)
        }
        if (p.waitFor() != 0) return last.removePrefix("zfirm: error: ")
        for (name in listOf("image.bin", "splash.dib")) File(out, name).renameTo(File(dir, name))
        val windows = File(root, "Windows")
        windows.deleteRecursively()
        root.mkdirs()
        if (!File(out, "Windows").renameTo(windows)) return "the firmware's files didn't move into place"
        out.deleteRecursively()
        File(dir, "stamp").writeText(stamp(context))
        Log.i(MainActivity.TAG, "firmware: made from ${cab(context)}")
        return null
    }

    /** The start-up bar's bitmap (zsplash.exe's, made by zfirm), or null before it is made. */
    fun splash(context: Context) = File(dir(context), "splash.dib").takeIf { it.exists() }

    /** The firmware's files, made (ready()), and the flash volumes. */
    fun install(context: Context, root: File): File {
        for (v in VOLUMES) File(root, v).mkdirs()
        return dir(context)
    }

    private fun copy(context: Context, asset: String, to: File) {
        context.assets.open(asset).use { input -> to.outputStream().use { input.copyTo(it) } }
    }

    /** Starts zrun on a thread of its own and logs how it ended; again when the address
     * range it needs was taken, as zrun.py does (the emulator's ARM translator can sit there). */
    fun start(context: Context, root: File) {
        val mine = generation
        val dir = install(context, root)
        val run = run(context)
        run.mkdirs()
        run.listFiles()?.forEach { it.delete() }
        Os.mkfifo(input(context).path, 384)  // 0600
        val program = File(context.applicationInfo.nativeLibraryDir, "libzrun.so")
        val log = File(run, "zrun.log")
        Thread {
            for (attempt in 1..10) {
                val p = ProcessBuilder(program.path, dir.path)
                    .directory(run)
                    .redirectErrorStream(true)
                    .redirectOutput(log)
                p.environment()["ZFS"] = root.path
                p.environment()["ZSCREEN"] = screen(context).path
                if (Zscreen.on) p.environment()["ZSOCKET"] = Zscreen.NAME   // the frames' buffers (1047)
                p.environment()["ZINPUT"] = input(context).path
                p.environment()["ZSTATE"] = state(context).path
                p.environment()["ZOPEN"] = open(context).path
                p.environment()["ZVOLUME"] = "phone"  // Android's volume buttons and overlay
                p.environment()["ZSCALE"] = String.format(Locale.ROOT, "%.4f", scale(context))
                width = width(context)
                height = height(context)
                p.environment()["ZWIDTH"] = width.toString()
                p.environment()["ZHEIGHT"] = height.toString()
                if (generation != mine) break
                val proc = p.start()
                process = proc
                val code = proc.waitFor()
                Log.i(MainActivity.TAG, "firmware: zrun ended with $code (launch $attempt)")
                if (generation != mine || !runCatching { log.readText() }.getOrDefault("").contains("address range taken")) break
            }
        }.start()
    }
}
