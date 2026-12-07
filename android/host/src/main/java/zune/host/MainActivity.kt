// The host app's start (PLAN.md step 6): asks for the music permission, scans the library
// into the firmware's file system root, then starts the firmware (Firmware.kt).
package zune.host

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.os.Bundle
import android.util.Log
import android.widget.TextView
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : Activity() {
    private lateinit var status: TextView

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        status = TextView(this)
        setContentView(status)
        if (checkSelfPermission(PERMISSION) == PackageManager.PERMISSION_GRANTED) scan()
        else requestPermissions(arrayOf(PERMISSION), 1)
    }

    override fun onRequestPermissionsResult(code: Int, permissions: Array<String>, results: IntArray) {
        if (results.firstOrNull() == PackageManager.PERMISSION_GRANTED) scan()
        else {
            status.text = "No music permission: the library stays empty."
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
        status.text = "Library: $songs songs. Starting the firmware."
        Thread { Firmware.start(this, root(this)) }.start()
    }

    companion object {
        const val TAG = "zune"
        const val PERMISSION = Manifest.permission.READ_MEDIA_AUDIO
        private val scanned = AtomicBoolean()
        private val started = AtomicBoolean()

        /** The firmware's file system root ($ZFS, android/shim/files.c) in the app's files. */
        fun root(activity: Activity) = File(activity.filesDir, "zfs")
    }
}
