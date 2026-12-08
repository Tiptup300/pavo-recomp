// The frames' way to the phone's screen without the processor (1047, docs/1047-rendering.md):
// libzscreen.so (src/main/c/zscreen.c) gives zrun the buffers it draws into, over the socket
// NAME ($ZSOCKET, Firmware.kt), and shows them as layers of the SurfaceView under Screen
// (MainActivity): the video, the pages, the HUD. Screen still draws the black around the
// frame, takes the touches, and shows the start-up bar until the first frame.
package zune.host

import android.graphics.Rect
import android.os.Process
import android.view.Surface
import android.view.SurfaceHolder

object Zscreen : SurfaceHolder.Callback {
    /** The socket's abstract name: per app process, so a zrun of an earlier one never finds it. */
    val NAME = "zune.host.screen.${Process.myPid()}"

    /** Whether the socket listens (else zrun gets no $ZSOCKET and goes the old way). */
    @Volatile var on = false
        private set

    fun start(): Boolean {
        if (!on) on = try {
            System.loadLibrary("zscreen")
            listen(NAME)
        } catch (e: UnsatisfiedLinkError) {
            false
        }
        return on
    }

    override fun surfaceCreated(holder: SurfaceHolder) {
        if (on) attach(holder.surface)
    }

    /** Another surface under the same holder takes the layers too (the same one: nothing). */
    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
        if (on) attach(holder.surface)
    }

    /** Returns once the layers are off the surface, which goes when this returns. */
    override fun surfaceDestroyed(holder: SurfaceHolder) {
        if (on) detach(holder.surface)
    }

    /** The page frames on the screen so far (Screen's first frame). */
    fun shown(): Int = if (on) frames() else 0

    /** 1049: the screen's top refresh rate, for the pages and the HUD (Android may run them
     *  at 60 Hz otherwise; the Pixel 7 goes to 90). */
    fun fastest(hz: Float) {
        if (on && hz > 0) rate(hz)
    }

    /** Where the frame goes, in the SurfaceView's pixels (Screen's place). */
    fun at(r: Rect) {
        if (on) place(r.left, r.top, r.right, r.bottom)
    }

    private external fun listen(name: String): Boolean
    private external fun attach(surface: Surface)
    private external fun detach(surface: Surface)
    private external fun place(left: Int, top: Int, right: Int, bottom: Int)
    private external fun frames(): Int
    private external fun rate(hz: Float)
}
