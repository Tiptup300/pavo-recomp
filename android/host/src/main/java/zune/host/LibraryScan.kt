// The library bridge's toy scan (PLAN.md step 5, "Library bridge"), modeled on Phocid's
// scanTracks (data/LibraryIndex.kt): one MediaStore query at start, written as
// library.tsv in the firmware's file system root for android/shim/library.c to put in the
// firmware's database. No tag reading, no change detection, no playlists.
package zune.host

import android.content.Context
import android.provider.MediaStore.Audio.Media
import java.io.File

object LibraryScan {
    private val columns = arrayOf(
        Media.TITLE, Media.ARTIST, Media.ALBUM, Media.ALBUM_ARTIST, Media.GENRE,
        Media.TRACK, Media.DURATION, Media.DATA,
    )

    /** Writes [root]/library.tsv (library.c's format) and returns the number of songs. */
    fun write(context: Context, root: File): Int {
        val lines = StringBuilder(
            "# title, artist, album, album artist, genre, track, duration ms, path\n"
        )
        var n = 0
        context.contentResolver.query(
            Media.EXTERNAL_CONTENT_URI,
            columns,
            "${Media.IS_MUSIC} AND NOT ${Media.IS_DRM} AND NOT ${Media.IS_TRASHED}",
            null,
            "${Media._ID} ASC",
        )?.use { c ->
            val i = columns.map { c.getColumnIndexOrThrow(it) }
            while (c.moveToNext()) {
                fun text(k: Int) = c.getString(i[k])?.let(::field) ?: ""
                // MediaStore's TRACK is disc * 1000 + track (AudioColumns.TRACK), as Phocid reads it
                val track = if (c.isNull(i[5])) "" else (c.getInt(i[5]) % 1000).toString()
                val duration = if (c.isNull(i[6])) "0" else c.getLong(i[6]).toString()
                lines.append(text(0)).append('\t').append(text(1)).append('\t').append(text(2))
                    .append('\t').append(text(3)).append('\t').append(text(4))
                    .append('\t').append(track).append('\t').append(duration)
                    .append('\t').append(text(7)).append('\n')
                n++
            }
        }
        root.mkdirs()
        val tmp = File(root, "library.tsv.tmp")
        tmp.writeText(lines.toString())
        tmp.renameTo(File(root, "library.tsv"))
        return n
    }

    // One field per column: tabs and line breaks become spaces, ends trimmed (Phocid trims too).
    private fun field(s: String) = s.replace('\t', ' ').replace('\r', ' ').replace('\n', ' ').trim()
}
