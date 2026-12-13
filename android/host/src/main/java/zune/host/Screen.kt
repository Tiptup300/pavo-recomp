// The firmware's screen in the app's window, and the app's touches and buttons back to it
// (PLAN.md step 6). zrun writes frames gemstone shows into the file Firmware.SCREEN names
// (android/shim/egl.c, screen_show): eight words (magic "ZSC2", width, height, a count
// bumped after each frame, the mode, want, done, 0), then the frame, RGBA top row first.
// In mode 1 the frames go to the screen as layers of the SurfaceView under this view
// instead (Zscreen, 1047): the view draws only the black around the frame's place, and the
// file gets a frame only when the view asks (want: the report's picture). In mode 0 (zrun
// without the app's buffers) the view copies a frame whenever the count moves, and draws
// it scaled to fit. Touches go down the pipe Firmware.INPUT names as lines touch.c's live()
// reads: "down X Y", "move X Y", "up X Y" in the firmware's screen pixels, "key NAME
// down|up". Until a run's first frame it shows the firmware's own start-up bar (splash()).
package zune.host

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Rect
import android.graphics.RectF
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.util.Log
import android.util.TypedValue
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
    /** Whether a frame of this run is shown (else the start-up bar shows): in bitmap, or as
     *  Zscreen's layers in mode 1. */
    private var framed = false
    /** The header's mode (1: the frames go to Zscreen's layers), width and height. */
    private var mode = 0
    private var fw = 0
    private var fh = 0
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
            // with the layers showing the frames only a change of mode is left to watch for
            if (framed && mode == 1) postDelayed(this, MODE_MS) else postOnAnimation(this)
        }
    }

    /** 1048, the owner's "ugly fps display in top right": the page frames shown in the last
     *  second (the compositor's commits in mode 1, the frames copied from the file in mode 0),
     *  white on black in the frame's top right corner, counted and drawn once a second. */
    private var fps = 0
    private var copied = 0
    private var meterCount = 0
    private var meterAt = 0L
    private val meterText = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE
        textSize = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 14f, resources.displayMetrics)
    }
    private val meterBack = Paint().apply { color = Color.BLACK }
    private val meterTick = object : Runnable {
        override fun run() {
            val n = if (mode == 1) Zscreen.shown() else copied
            val t = SystemClock.uptimeMillis()
            if (meterAt > 0) fps = ((n - meterCount) * 1000L / maxOf(1L, t - meterAt)).toInt()
            meterCount = n
            meterAt = t
            if (framed) invalidate()
            postDelayed(this, 1000)
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        postOnAnimation(tick)
        postDelayed(meterTick, 1000)
    }

    override fun onDetachedFromWindow() {
        removeCallbacks(tick)
        removeCallbacks(meterTick)
        super.onDetachedFromWindow()
    }

    /** True when the view has something new to draw. */
    private fun poll(): Boolean {
        stale()
        val m = map ?: open() ?: return false
        val was = mode
        mode = m.getInt(16)
        if (mode == 1) {
            if (was != 1) Log.i(MainActivity.TAG, "screen: the frames go to the screen as layers")
            if ((framed && was == 1) || Zscreen.shown() == 0) return false
            framed = true
            first()
            return true                      // now only the black around the frame
        }
        if (was == 1) Log.i(MainActivity.TAG, "screen: the frames come through the file again")
        val n = m.getInt(12)
        if (n == count && was == mode) return false
        count = n
        val b = bitmap ?: return false
        m.position(HEAD)
        b.copyPixelsFromBuffer(m.slice())
        copied++
        framed = true
        first()
        return true
    }

    private fun first() {
        if (onFirstFrame == null) return
        val at = IntArray(2).also { getLocationOnScreen(it) }
        val r = place(fw, fh)
        // tools/apptest.py aims its taps with this
        Log.i(MainActivity.TAG, "screen: shown at ${at[0] + r.left} ${at[1] + r.top} ${r.width()} ${r.height()}")
        onFirstFrame?.invoke()
        onFirstFrame = null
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
            mode = 0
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
        if (file.length() < HEAD) return null
        screenInode = inode(file)
        RandomAccessFile(file, "rw").use { f ->   // read-write: the view asks for frames (want)
            val head = f.channel.map(FileChannel.MapMode.READ_ONLY, 0, HEAD.toLong()).order(ByteOrder.LITTLE_ENDIAN)
            if (head.getInt(0) != MAGIC) return null
            val w = head.getInt(4)
            val h = head.getInt(8)
            val size = HEAD + w.toLong() * h * 4
            if (w <= 0 || h <= 0 || f.length() < size) return null
            val m = f.channel.map(FileChannel.MapMode.READ_WRITE, 0, size)
            m.order(ByteOrder.LITTLE_ENDIAN)
            bitmap = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
            fw = w
            fh = h
            map = m
            Log.i(MainActivity.TAG, "screen: ${w}x$h from ${file.path}")
            return m
        }
    }

    override fun onDraw(canvas: Canvas) {
        if (map != null) Zscreen.at(place(fw, fh))   // where the layers go (after a layout too)
        if (framed && mode == 1) {           // the layers under the view show the frame there
            canvas.save()
            canvas.clipOutRect(place(fw, fh))
            canvas.drawColor(Color.BLACK)
            canvas.restore()
        } else {
            canvas.drawColor(Color.BLACK)
            val b = bitmap
            if (b != null && framed) canvas.drawBitmap(b, null, place(fw, fh), paint) else splash(canvas)
        }
        if (framed) meter(canvas)
    }

    private fun meter(canvas: Canvas) {
        val r = place(fw, fh)
        val text = "$fps fps"
        val pad = meterText.textSize / 3
        val w = meterText.measureText(text)
        canvas.drawRect(r.right - w - 2 * pad, r.top.toFloat(), r.right.toFloat(), r.top + meterText.textSize + 2 * pad, meterBack)
        canvas.drawText(text, r.right - w - pad, r.top + pad + meterText.textSize * 0.85f, meterText)
    }

    /** zsplash.exe's start (FUN_00011e48, FUN_00011c84), over and over until a frame comes: its
     *  bitmap (the colour ramp, 1 by 380, made by zfirm from the owner's firmware) stretched 48 wide,
     *  its bottom rising from the bottom of a 380-high band in the screen's middle, 5 pixels
     *  every 32 ms after a quarter second; held a second at full height, then faded out in
     *  steps of 0.05 every 16 ms. */
    private fun splash(canvas: Canvas) {
        val bar = ramp ?: return
        val t = (SystemClock.uptimeMillis() - splashFrom) % SPLASH_MS
        val rise = ((t - RISE_FROM) / 32 * 5).coerceIn(0L, bar.height.toLong()).toInt()
        if (rise == 0) return
        val alpha = if (t < FADE_FROM) 1f else (1f - (t - FADE_FROM) / 16 * 0.05f).coerceAtLeast(0f)
        val r = place(Firmware.width, Firmware.height)
        val s = r.width().toFloat() / Firmware.width
        val left = r.left + (Firmware.width - BAR_WIDTH) / 2f * s
        val bottom = r.top + (Firmware.height + bar.height) / 2f * s
        rampFrom.set(0, bar.height - rise, bar.width, bar.height)
        rampTo.set(left, bottom - rise * s, left + BAR_WIDTH * s, bottom)
        rampPaint.alpha = (alpha * 255).toInt()
        canvas.drawBitmap(bar, rampFrom, rampTo, rampPaint)
    }

    /** The bar's bitmap, zsplash.exe's (Firmware.splash, made from the owner's firmware):
     *  a 32-bit device-independent bitmap, bottom-up when its height is positive. Looked for
     *  until it is there (the first run makes it after this screen shows). */
    private var rampData: Bitmap? = null
    private var rampLooked = 0L
    private val ramp: Bitmap?
        get() {
            val now = SystemClock.uptimeMillis()
            if (rampData == null && now - rampLooked > 1000) {
                rampLooked = now
                rampData = try {
                    Firmware.splash(context)?.readBytes()?.let { dib(it) }
                } catch (e: Exception) {
                    null
                }
            }
            return rampData
        }

    private fun dib(d: ByteArray): Bitmap? {
        val b = java.nio.ByteBuffer.wrap(d).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        val head = b.getInt(0)
        val w = b.getInt(4)
        val h = b.getInt(8)
        if (b.getShort(14).toInt() != 32 || b.getInt(16) != 0 || w <= 0 || h == 0) return null
        val rows = abs(h)
        if (head + 4 * w * rows > d.size) return null
        val px = IntArray(w * rows)
        for (y in 0 until rows) {
            val row = if (h > 0) rows - 1 - y else y
            for (x in 0 until w) {
                val at = head + 4 * (row * w + x)
                val c = (d[at].toInt() and 255) or ((d[at + 1].toInt() and 255) shl 8) or ((d[at + 2].toInt() and 255) shl 16)
                px[y * w + x] = c or (0xff shl 24)
            }
        }
        return Bitmap.createBitmap(px, w, rows, Bitmap.Config.ARGB_8888)
    }
    private val rampPaint = Paint(Paint.FILTER_BITMAP_FLAG)
    private val rampFrom = Rect()
    private val rampTo = RectF()
    private var splashFrom = SystemClock.uptimeMillis()

    /** The frame scaled to fit the view below Android's status bar (the firmware's screen is
     *  as tall as that room, Firmware.height), centred. */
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
        if (!framed) return true
        val r = place(fw, fh)
        // in the firmware's pixels, whatever the scale the frame was drawn at, with the time
        // the finger was there: the firmware's flicks take their speed from those times
        fun at(word: String, ex: Float, ey: Float, t: Long) {
            val x = ((ex - r.left) * Firmware.width / r.width()).toInt().coerceIn(0, Firmware.width - 1)
            val y = ((ey - r.top) * Firmware.height / r.height()).toInt().coerceIn(0, Firmware.height - 1)
            val line = "$word $x $y $t"
            held?.add(line) ?: send(line)
        }
        fun moved(ex: Float, ey: Float, t: Long) {
            at("move", ex, ey, t)
            if (held == null || crossed) return
            val dx = abs(ex - downX)
            val dy = abs(ey - downY)
            if (bottom) {                                     // any way: home, recent apps or
                crossed = dx > homeSlop || dy > homeSlop      // the next app, all Android's
                return
            }
            when {
                t - e.downTime > BACK_TIMEOUT -> release()   // Android gave up: a hold
                dy > dx && dy > backSlop -> release()         // along the edge: a scroll
                dx > dy && dx > backSlop -> crossed = true    // across: Android's, a cancel follows
            }
        }
        when (e.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                val where = edge(e.x, e.y)
                held = if (where != 0) mutableListOf() else null
                bottom = where == 2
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
            MotionEvent.ACTION_POINTER_DOWN -> if (!crossed) release()   // Android's gestures are one finger
            MotionEvent.ACTION_UP -> if (crossed) held = null else {   // gone across: Android's,
                at("up", e.x, e.y, e.eventTime)                       // its cancel came late
                release()
            }
            // Android took the touch: a held one was its back or home gesture, and never happened here
            MotionEvent.ACTION_CANCEL -> if (held != null) held = null else at("up", e.x, e.y, e.eventTime)
        }
        return true
    }

    /** A touch that starts at a side edge may be Android's back gesture (1024): when Android
     *  takes it, the app gets a cancel and the back comes through MainActivity's callback, so
     *  the firmware must not see the swipe as well. One that starts in the strip at the bottom
     *  may be Android's home gesture, recent apps or a swipe to the next app (1052): Android
     *  takes any of them once the finger moves past the touch slop (Launcher's input consumer
     *  then sends the cancel), so such a touch waits until it ends without going that far (a
     *  tap or a hold: its lines go on) or it goes farther (dropped). Its lines wait here until Android has
     *  decided, by the rule Android's back gesture keeps (SystemUI's EdgeBackGestureHandler):
     *  it is a back swipe once it goes farther across than along the edge, past three
     *  quarters of the touch slop, within 250 ms (then a cancel comes, or the end first when
     *  Android is slow to take it, as on the emulator: the lines are dropped); it is not one
     *  once it goes farther along the edge, or moves after the 250 ms first, or ends before
     *  going across (then the lines go on, with their times). */
    private var held: MutableList<String>? = null
    private var crossed = false
    private var bottom = false
    private var downX = 0f
    private var downY = 0f
    private val backSlop = ViewConfiguration.get(context).scaledTouchSlop * 0.75f
    private val homeSlop = ViewConfiguration.get(context).scaledTouchSlop.toFloat()

    private fun release() {
        held?.forEach(::send)
        held = null
    }

    /** Where a touch here starts: 1 inside the side edges Android's back gesture watches (the
     *  system gesture insets, above the home gesture's strip), 2 in that strip at the bottom
     *  (the mandatory gesture inset), else 0. */
    private fun edge(x: Float, y: Float): Int {
        val insets = rootWindowInsets ?: return 0
        val side = insets.getInsets(WindowInsets.Type.systemGestures())
        val bottom = insets.getInsets(WindowInsets.Type.mandatorySystemGestures()).bottom
        val at = IntArray(2).also { getLocationInWindow(it) }
        val wx = x + at[0]
        val wy = y + at[1]
        return when {
            bottom > 0 && wy >= rootView.height - bottom -> 2
            wx <= side.left || wx >= rootView.width - side.right -> 1
            else -> 0
        }
    }

    /** A copy of the frame shown now, or null before the first. In mode 1, the last one zrun
     *  put in the file, and the next one asked for (zrun's next frame after this goes there
     *  too): up to one change late, and without the video. */
    fun frame(): Bitmap? {
        val m = map ?: return null
        val b = bitmap ?: return null
        if (mode != 1) return if (count == 0) null else b.copy(Bitmap.Config.ARGB_8888, false)
        m.putInt(20, m.getInt(20) + 1)
        if (m.getInt(12) == 0) return null
        m.position(HEAD)
        b.copyPixelsFromBuffer(m.slice())
        return b.copy(Bitmap.Config.ARGB_8888, false)
    }

    /** A button by touch.c's name (back, home, play, volup, voldown). */
    fun key(name: String, down: Boolean) = send("key $name ${if (down) "down" else "up"}")

    /** The next or previous song, in the playback queue itself (touch.c skip(), 1073). */
    fun skip(name: String) = send("skip $name")

    /** The firmware's display off while the app is out of sight, on again when it's back
     *  (touch.c display(): the firmware then draws nothing on its own, as with the Zune's
     *  screen off, and the video's pictures aren't shown). */
    fun display(on: Boolean) = send("screen ${if (on) "on" else "off"}")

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
        private const val MAGIC = 0x3243535a  // "ZSC2"
        private const val HEAD = 32  // the header's eight words
        /** How often the mode is looked at while the layers show the frames. */
        private const val MODE_MS = 500L
        /** The start-up bar (splash()): its width in firmware pixels, and its timing in ms. */
        private const val BAR_WIDTH = 48
        private const val RISE_FROM = 250L
        private const val FADE_FROM = 3714L  // 77 rises of 32 ms, then a second
        private const val SPLASH_MS = 4050L  // and 21 fading steps of 16 ms
        /** Android's back gesture gives up on a touch that hasn't gone across by then. */
        private val BACK_TIMEOUT = minOf(ViewConfiguration.getLongPressTimeout(), 250).toLong()
    }
}
