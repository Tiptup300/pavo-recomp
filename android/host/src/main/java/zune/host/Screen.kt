// The firmware's screen in the app's window, and the app's touches and buttons back to it
// (PLAN.md step 6). zrun writes each frame gemstone shows into the file Firmware.SCREEN
// names (android/shim/egl.c, screen_show): four words (magic "ZSCR", width, height, a count
// bumped after each frame), then the frame, RGBA top row first. The view maps the file,
// copies a frame whenever the count moves, and draws it scaled to fit. Touches go down the
// pipe Firmware.INPUT names as lines touch.c's live() reads: "down X Y", "move X Y",
// "up X Y" in the firmware's screen pixels, "key NAME down|up". Until a run's first frame
// it shows the firmware's own start-up bar (splash()).
package zune.host

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Rect
import android.graphics.RectF
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.util.Log
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
import android.view.WindowInsets
import java.io.File
import java.io.FileDescriptor
import java.io.RandomAccessFile
import java.nio.ByteOrder
import java.nio.MappedByteBuffer
import java.nio.channels.FileChannel
import java.util.concurrent.Executors
import kotlin.math.abs

class Screen(context: Context, private val file: File, private val pipe: File) : View(context) {
    private var map: MappedByteBuffer? = null
    private var bitmap: Bitmap? = null
    private var count = 0
    /** Whether bitmap holds a frame of this run (else the start-up bar shows). */
    private var framed = false
    private val paint = Paint(Paint.FILTER_BITMAP_FLAG)
    private val dest = Rect()
    private val writer = Executors.newSingleThreadExecutor()
    @Volatile private var fd: FileDescriptor? = null
    private var screenInode = -1L
    @Volatile private var pipeInode = -1L
    /** Called once, when the first frame is drawn. */
    var onFirstFrame: (() -> Unit)? = null

    private val tick = object : Runnable {
        override fun run() {
            if (poll() || !framed) invalidate()
            postOnAnimation(this)
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        postOnAnimation(tick)
    }

    override fun onDetachedFromWindow() {
        removeCallbacks(tick)
        super.onDetachedFromWindow()
    }

    /** True when a new frame came. */
    private fun poll(): Boolean {
        stale()
        val m = map ?: open() ?: return false
        val n = m.getInt(12)
        if (n == count) return false
        count = n
        val b = bitmap ?: return false
        m.position(16)
        b.copyPixelsFromBuffer(m.slice())
        framed = true
        if (onFirstFrame != null) {
            val at = IntArray(2).also { getLocationOnScreen(it) }
            val r = place(b)
            // tools/apptest.py aims its taps with this
            Log.i(MainActivity.TAG, "screen: shown at ${at[0] + r.left} ${at[1] + r.top} ${r.width()} ${r.height()}")
            onFirstFrame?.invoke()
            onFirstFrame = null
        }
        return true
    }

    /** A reopened app finds the last run's screen and pipe until Firmware.start makes new
     *  ones: when the files change under the view, it lets go of the old ones (a frozen
     *  frame, and touches into a pipe no zrun reads), and the start-up bar shows until the
     *  new run's first frame (1029: the old frame stayed until then, which after a new build
     *  is a while). */
    private fun stale() {
        if (map != null && inode(file) != screenInode) {
            map = null
            count = 0
            bitmap = null
            framed = false
            splashFrom = SystemClock.uptimeMillis()
        }
        val f = fd ?: return
        if (inode(pipe) != pipeInode) writer.execute {
            if (fd === f) {
                fd = null
                try { Os.close(f) } catch (e: Exception) {}
            }
        }
    }

    private fun inode(f: File): Long = try { Os.stat(f.path).st_ino } catch (e: Exception) { -1 }

    private fun open(): MappedByteBuffer? {
        if (file.length() < 16) return null
        screenInode = inode(file)
        RandomAccessFile(file, "r").use { f ->
            val head = f.channel.map(FileChannel.MapMode.READ_ONLY, 0, 16).order(ByteOrder.LITTLE_ENDIAN)
            if (head.getInt(0) != MAGIC) return null
            val w = head.getInt(4)
            val h = head.getInt(8)
            val size = 16L + w.toLong() * h * 4
            if (w <= 0 || h <= 0 || f.length() < size) return null
            val m = f.channel.map(FileChannel.MapMode.READ_ONLY, 0, size)
            m.order(ByteOrder.LITTLE_ENDIAN)
            bitmap = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
            map = m
            Log.i(MainActivity.TAG, "screen: ${w}x$h from ${file.path}")
            return m
        }
    }

    override fun onDraw(canvas: Canvas) {
        canvas.drawColor(Color.BLACK)
        val b = bitmap
        if (b != null && framed) canvas.drawBitmap(b, null, place(b), paint) else splash(canvas)
    }

    /** zsplash.exe's start (FUN_00011e48, FUN_00011c84), over and over until a frame comes: its
     *  bitmap (the colour ramp, 1 by 380: tools/splash.py, staged by apk.sh) stretched 48 wide,
     *  its bottom rising from the bottom of a 380-high band in the screen's middle, 5 pixels
     *  every 32 ms after a quarter second; held a second at full height, then faded out in
     *  steps of 0.05 every 16 ms. */
    private fun splash(canvas: Canvas) {
        val bar = ramp ?: return
        val t = (SystemClock.uptimeMillis() - splashFrom) % SPLASH_MS
        val rise = ((t - RISE_FROM) / 32 * 5).coerceIn(0L, bar.height.toLong()).toInt()
        if (rise == 0) return
        val alpha = if (t < FADE_FROM) 1f else (1f - (t - FADE_FROM) / 16 * 0.05f).coerceAtLeast(0f)
        val r = place(Firmware.WIDTH, Firmware.height)
        val s = r.width().toFloat() / Firmware.WIDTH
        val left = r.left + (Firmware.WIDTH - BAR_WIDTH) / 2f * s
        val bottom = r.top + (Firmware.height + bar.height) / 2f * s
        rampFrom.set(0, bar.height - rise, bar.width, bar.height)
        rampTo.set(left, bottom - rise * s, left + BAR_WIDTH * s, bottom)
        rampPaint.alpha = (alpha * 255).toInt()
        canvas.drawBitmap(bar, rampFrom, rampTo, rampPaint)
    }

    private val ramp: Bitmap? = try {
        context.assets.open("firmware/splash.png").use { BitmapFactory.decodeStream(it) }
    } catch (e: Exception) {
        null
    }
    private val rampPaint = Paint(Paint.FILTER_BITMAP_FLAG)
    private val rampFrom = Rect()
    private val rampTo = RectF()
    private var splashFrom = SystemClock.uptimeMillis()

    /** The frame scaled to fit the view below Android's status bar (the firmware's screen is
     *  as tall as that room, Firmware.height), centred. */
    private fun place(b: Bitmap): Rect = place(b.width, b.height)

    private fun place(bw: Int, bh: Int): Rect {
        val top = rootWindowInsets?.getInsets(WindowInsets.Type.statusBars() or WindowInsets.Type.displayCutout())?.top ?: 0
        val room = height - top
        val scale = minOf(width.toFloat() / bw, room.toFloat() / bh)
        val w = (bw * scale).toInt()
        val h = (bh * scale).toInt()
        dest.set((width - w) / 2, top + (room - h) / 2, (width + w) / 2, top + (room + h) / 2)
        return dest
    }

    override fun onTouchEvent(e: MotionEvent): Boolean {
        val b = bitmap ?: return true
        val r = place(b)
        // in the firmware's pixels, whatever the scale the frame was drawn at, with the time
        // the finger was there: the firmware's flicks take their speed from those times
        fun at(word: String, ex: Float, ey: Float, t: Long) {
            val x = ((ex - r.left) * Firmware.WIDTH / r.width()).toInt().coerceIn(0, Firmware.WIDTH - 1)
            val y = ((ey - r.top) * Firmware.height / r.height()).toInt().coerceIn(0, Firmware.height - 1)
            val line = "$word $x $y $t"
            held?.add(line) ?: send(line)
        }
        fun moved(ex: Float, ey: Float, t: Long) {
            at("move", ex, ey, t)
            if (held == null || crossed) return
            val dx = abs(ex - downX)
            val dy = abs(ey - downY)
            when {
                t - e.downTime > BACK_TIMEOUT -> release()   // Android gave up: a hold
                dy > dx && dy > backSlop -> release()         // along the edge: a scroll
                dx > dy && dx > backSlop -> crossed = true    // across: Android's, a cancel follows
            }
        }
        when (e.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                held = if (edge(e.x, e.y)) mutableListOf() else null
                crossed = false
                downX = e.x
                downY = e.y
                at("down", e.x, e.y, e.eventTime)
            }
            MotionEvent.ACTION_MOVE -> {
                // a fast swipe's samples come batched, one event a frame
                for (h in 0 until e.historySize) moved(e.getHistoricalX(h), e.getHistoricalY(h), e.getHistoricalEventTime(h))
                moved(e.x, e.y, e.eventTime)
            }
            MotionEvent.ACTION_POINTER_DOWN -> if (!crossed) release()   // Android's back is one finger
            MotionEvent.ACTION_UP -> if (crossed) held = null else {   // gone across: Android's,
                at("up", e.x, e.y, e.eventTime)                       // its cancel came late
                release()
            }
            // Android took the touch: a held one was its back gesture, and never happened here
            MotionEvent.ACTION_CANCEL -> if (held != null) held = null else at("up", e.x, e.y, e.eventTime)
        }
        return true
    }

    /** A touch that starts at a side edge may be Android's back gesture (1024): when Android
     *  takes it, the app gets a cancel and the back comes through MainActivity's callback, so
     *  the firmware must not see the swipe as well. Its lines wait here until Android has
     *  decided, by the rule Android's back gesture keeps (SystemUI's EdgeBackGestureHandler):
     *  it is a back swipe once it goes farther across than along the edge, past three
     *  quarters of the touch slop, within 250 ms (then a cancel comes, or the end first when
     *  Android is slow to take it, as on the emulator: the lines are dropped); it is not one
     *  once it goes farther along the edge, or moves after the 250 ms first, or ends before
     *  going across (then the lines go on, with their times). */
    private var held: MutableList<String>? = null
    private var crossed = false
    private var downX = 0f
    private var downY = 0f
    private val backSlop = ViewConfiguration.get(context).scaledTouchSlop * 0.75f

    private fun release() {
        held?.forEach(::send)
        held = null
    }

    /** Whether a touch here starts inside the side edges Android's back gesture watches (the
     *  system gesture insets, above the home gesture's strip at the bottom). */
    private fun edge(x: Float, y: Float): Boolean {
        val insets = rootWindowInsets ?: return false
        val side = insets.getInsets(WindowInsets.Type.systemGestures())
        val bottom = insets.getInsets(WindowInsets.Type.mandatorySystemGestures()).bottom
        val at = IntArray(2).also { getLocationInWindow(it) }
        val wx = x + at[0]
        val wy = y + at[1]
        return wy < rootView.height - bottom && (wx <= side.left || wx >= rootView.width - side.right)
    }

    /** A copy of the frame shown now, or null before the first. */
    fun frame(): Bitmap? = bitmap?.let { if (count == 0) null else it.copy(Bitmap.Config.ARGB_8888, false) }

    /** A button by touch.c's name (back, home, play, volup, voldown). */
    fun key(name: String, down: Boolean) = send("key $name ${if (down) "down" else "up"}")

    /** A line down the pipe, off the UI thread (opened read-write: never waits for zrun). */
    private fun send(line: String) {
        writer.execute {
            try {
                val f = fd ?: Os.open(pipe.path, OsConstants.O_RDWR, 0).also { fd = it; pipeInode = Os.fstat(it).st_ino }
                val bytes = "$line\n".toByteArray()
                Os.write(f, bytes, 0, bytes.size)
            } catch (e: Exception) {
                Log.w(MainActivity.TAG, "screen: input: $e")
            }
        }
    }

    companion object {
        private const val MAGIC = 0x5243535a  // "ZSCR"
        /** The start-up bar (splash()): its width in firmware pixels, and its timing in ms. */
        private const val BAR_WIDTH = 48
        private const val RISE_FROM = 250L
        private const val FADE_FROM = 3714L  // 77 rises of 32 ms, then a second
        private const val SPLASH_MS = 4050L  // and 21 fading steps of 16 ms
        /** Android's back gesture gives up on a touch that hasn't gone across by then. */
        private val BACK_TIMEOUT = minOf(ViewConfiguration.getLongPressTimeout(), 250).toLong()
    }
}
