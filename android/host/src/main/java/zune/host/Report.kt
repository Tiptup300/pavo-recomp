// What a run on a phone without adb leaves where the owner's tools can read it (PLAN.md
// step 8): every few seconds the app copies zrun's log and the screen as it is now into
// Download/Zune/ (zrun.txt, screen.png) through MediaStore, which needs no permission for
// the app's own files.
package zune.host

import android.content.ContentValues
import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import android.os.Environment
import android.provider.MediaStore
import android.util.Log
import java.io.File
import java.io.OutputStream

object Report {
    private const val DIR = "Zune"
    private val uris = HashMap<String, Uri>()

    /** Copies the log, and the frame when there is one; quietly gives up on errors. */
    fun write(context: Context, log: File, frame: Bitmap?) {
        try {
            if (log.exists()) put(context, "zrun.txt", "text/plain") { out -> log.inputStream().use { it.copyTo(out) } }
            if (frame != null) put(context, "screen.png", "image/png") { frame.compress(Bitmap.CompressFormat.PNG, 100, it) }
        } catch (e: Exception) {
            Log.w(MainActivity.TAG, "report: $e")
        }
    }

    private fun put(context: Context, name: String, type: String, body: (OutputStream) -> Unit) {
        val resolver = context.contentResolver
        val uri = uris[name] ?: find(context, name) ?: resolver.insert(
            MediaStore.Downloads.EXTERNAL_CONTENT_URI,
            ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, name)
                put(MediaStore.MediaColumns.MIME_TYPE, type)
                put(MediaStore.MediaColumns.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/$DIR/")
            },
        ) ?: return
        uris[name] = uri
        resolver.openOutputStream(uri, "wt")?.use(body)
    }

    /** The app's own copy from an earlier run (MediaStore shows an app only its own files). */
    private fun find(context: Context, name: String): Uri? {
        val sel = "${MediaStore.MediaColumns.DISPLAY_NAME}=? AND ${MediaStore.MediaColumns.RELATIVE_PATH}=?"
        context.contentResolver.query(
            MediaStore.Downloads.EXTERNAL_CONTENT_URI, arrayOf(MediaStore.MediaColumns._ID), sel,
            arrayOf(name, "${Environment.DIRECTORY_DOWNLOADS}/$DIR/"), null,
        )?.use { c ->
            if (c.moveToFirst()) return Uri.withAppendedPath(MediaStore.Downloads.EXTERNAL_CONTENT_URI, c.getLong(0).toString())
        }
        return null
    }
}
