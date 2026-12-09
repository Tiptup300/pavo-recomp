// The library bridge's toy scan (PLAN.md step 5, "Library bridge"), modeled on Phocid's
// scanTracks (data/LibraryIndex.kt): one MediaStore query at start, written as
// library.tsv in the firmware's file system root for android/shim/library.c to put in the
// firmware's database. No tag reading, no change detection, no playlists.
// The videos and pictures follow the songs (videos() and pictures(), each with its permission),
// with their thumbnails in files/thumbs.
//
// Album art: each album's picture from MediaStore (loadThumbnail of the album) as three
// JPEGs in files/art, ALBUM_ID.jpg (the art, up to 800 pixels) and .thumb.jpg and
// .tiny.jpg (the firmware's 100 and 24 pixel thumbnails, at the drawing scale), named in
// the tenth field for library.c to hand to the firmware. Kept between runs; an album
// without art gets an empty ALBUM_ID.none so it isn't asked again.
package zune.host

import android.Manifest
import android.content.ContentUris
import android.content.Context
import android.content.pm.PackageManager
import android.database.Cursor
import android.graphics.Bitmap
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.provider.MediaStore.Audio.Albums
import android.provider.MediaStore.Audio.Media
import android.provider.MediaStore.Images
import android.provider.MediaStore.Video
import android.util.Log
import android.util.Size
import java.io.File
import kotlin.math.roundToInt

object LibraryScan {
    private val columns = arrayOf(
        Media.TITLE, Media.ARTIST, Media.ALBUM, Media.ALBUM_ARTIST, Media.GENRE,
        Media.TRACK, Media.DURATION, Media.DATA, Media.ALBUM_ID, Media.IS_PODCAST,
        Media.IS_AUDIOBOOK,
    )

    /** Writes [root]/library.tsv (library.c's format) and returns the number of songs and videos.
     *  When MediaStore doesn't answer a query (a null cursor) the last list stays: library.c
     *  deletes what a new list leaves out, and the firmware's history with it. */
    fun write(context: Context, root: File): Int {
        val lines = StringBuilder(
            "# title, artist, album, album artist, genre, track, duration ms, path, (video|podcast|audiobook), art\n"
        )
        var n = 0
        unanswered = false
        val artDir = File(root.parentFile, "art").apply { mkdirs() }  // beside zfs: its folders are volumes
        val scale = Firmware.scale(context)
        val arts = HashMap<Long, String>()
        if (context.checkSelfPermission(Manifest.permission.READ_MEDIA_AUDIO) == PackageManager.PERMISSION_GRANTED)
            answered(context.contentResolver.query(
            Media.EXTERNAL_CONTENT_URI,
            columns,
            // podcasts and audiobooks aren't music to MediaStore (1037, 1046): library.c makes
            // them episodes and parts
            "(${Media.IS_MUSIC} OR ${Media.IS_PODCAST} OR ${Media.IS_AUDIOBOOK}) AND NOT ${Media.IS_DRM}" +
                " AND NOT ${Media.IS_TRASHED}",
            null,
            "${Media._ID} ASC",
        ))?.use { c ->
            val i = columns.map { c.getColumnIndexOrThrow(it) }
            while (c.moveToNext()) {
                fun text(k: Int) = c.getString(i[k])?.let(::field) ?: ""
                // MediaStore's TRACK is disc * 1000 + track (AudioColumns.TRACK), as Phocid reads it
                val track = if (c.isNull(i[5])) "" else (c.getInt(i[5]) % 1000).toString()
                val duration = if (c.isNull(i[6])) "0" else c.getLong(i[6]).toString()
                lines.append(text(0)).append('\t').append(text(1)).append('\t').append(text(2))
                    .append('\t').append(text(3)).append('\t').append(text(4))
                    .append('\t').append(track).append('\t').append(duration)
                    .append('\t').append(text(7))
                val podcast = !c.isNull(i[9]) && c.getInt(i[9]) != 0 || podcast(text(4), text(7))
                val book = !podcast && (!c.isNull(i[10]) && c.getInt(i[10]) != 0 || audiobook(text(4), text(7)))
                if (podcast) lines.append("\tpodcast")
                if (book) lines.append("\taudiobook")
                if (!c.isNull(i[8])) {
                    val album = c.getLong(i[8])
                    val art = arts.getOrPut(album) { art(context, album, artDir, scale) }
                    if (art.isNotEmpty()) lines.append(if (podcast || book) "\t" else "\t\t").append(art)
                }
                lines.append('\n')
                n++
            }
        }
        val thumbDir = File(root.parentFile, "thumbs").apply { mkdirs() }
        n += videos(context, lines, thumbDir, scale)
        n += pictures(context, lines, thumbDir, scale)
        if (unanswered && File(root, "library.tsv").exists()) {
            Log.w(MainActivity.TAG, "library: MediaStore didn't answer; the last list stays")
            return n
        }
        root.mkdirs()
        val tmp = File(root, "library.tsv.tmp")
        tmp.writeText(lines.toString())
        tmp.renameTo(File(root, "library.tsv"))
        return n
    }

    /** An episode MediaStore doesn't mark (1042): its IS_PODCAST comes only from a folder named
     *  Podcasts in the path, so a file in Music or a podcast app's "Podcast" folder counts as
     *  a song. Also an episode: the genre Podcast (iTunes' tag for one; one of several genres
     *  too), or a folder named Podcast or Podcasts anywhere in the path. */
    private fun podcast(genre: String, path: String): Boolean {
        fun named(s: String) = s.trim().let { it.equals("Podcast", true) || it.equals("Podcasts", true) }
        return genre.split(';', '/', ',').any(::named) || path.split('/').dropLast(1).any(::named)
    }

    /** A part of an audiobook (1046) MediaStore doesn't mark: its IS_AUDIOBOOK comes only from
     *  a folder named Audiobooks at the top of a volume. Also a part: the genre Audiobook or
     *  Audiobooks (one of several genres too), a folder named Audiobook or Audiobooks anywhere
     *  in the path, or an .m4b file (an audiobook's MPEG-4). */
    private fun audiobook(genre: String, path: String): Boolean {
        fun named(s: String) = s.trim().let { it.equals("Audiobook", true) || it.equals("Audiobooks", true) }
        return genre.split(';', '/', ',').any(::named) || path.split('/').dropLast(1).any(::named)
            || path.endsWith(".m4b", true)
    }

    /** The phone's videos as library.c's video lines (ninth field "video"): the title, the
     *  folder as the series (library.c names a series by the album field), the duration,
     *  the path and, in [dir], its thumbnails (made when missing, kept between runs):
     *  vID.thumb.jpg and vID.tiny.jpg, 100 and 24 square at the drawing scale, the sizes the
     *  shell makes for a video (gemstone FUN_00074a00). None without the video permission.
     *  Returns how many. */
    private fun videos(context: Context, lines: StringBuilder, dir: File, scale: Float): Int {
        val cols = arrayOf(
            Video.Media.TITLE, Video.Media.BUCKET_DISPLAY_NAME, Video.Media.DURATION, Video.Media.DATA, Video.Media._ID,
        )
        var n = 0
        try {
            answered(context.contentResolver.query(
                Video.Media.EXTERNAL_CONTENT_URI, cols, "NOT ${Video.Media.IS_TRASHED}", null,
                "${Video.Media._ID} ASC",
            ))?.use { c ->
                val i = cols.map { c.getColumnIndexOrThrow(it) }
                while (c.moveToNext()) {
                    fun text(k: Int) = c.getString(i[k])?.let(::field) ?: ""
                    val path = text(3)
                    if (path.isEmpty()) continue
                    val title = text(0).ifEmpty { File(path).nameWithoutExtension }
                    val duration = if (c.isNull(i[2])) "0" else c.getLong(i[2]).toString()
                    lines.append(title).append("\t\t").append(text(1)).append("\t\t\t\t")
                        .append(duration).append('\t').append(path).append("\tvideo")
                    val id = c.getLong(i[4])
                    if (videoThumbs(context, id, dir, scale)) lines.append('\t').append(File(dir, "v$id").path)
                    lines.append('\n')
                    n++
                }
            }
        } catch (e: SecurityException) {
        }
        return n
    }

    /** The phone's pictures as library.c's picture lines (ninth field "picture"): the name,
     *  the folder, the path and, in [dir], its thumbnails (made when missing, kept between
     *  runs): ID.thumb.jpg, 160 by 120 at the drawing scale, the size the shell makes for
     *  a picture (its grid's tiles are 4:3), and ID.tiny.jpg, 24 square; then its date (ms
     *  since 1970: when it was taken, else when the file changed) for By Date. None without
     *  the picture permission. Returns how many. */
    private fun pictures(context: Context, lines: StringBuilder, dir: File, scale: Float): Int {
        val cols = arrayOf(
            Images.Media._ID, Images.Media.TITLE, Images.Media.BUCKET_DISPLAY_NAME, Images.Media.DATA,
            Images.Media.DATE_TAKEN, Images.Media.DATE_MODIFIED,
        )
        var n = 0
        try {
            answered(context.contentResolver.query(
                Images.Media.EXTERNAL_CONTENT_URI, cols, "NOT ${Images.Media.IS_TRASHED}", null,
                "${Images.Media._ID} ASC",
            ))?.use { c ->
                val i = cols.map { c.getColumnIndexOrThrow(it) }
                while (c.moveToNext()) {
                    fun text(k: Int) = c.getString(i[k])?.let(::field) ?: ""
                    val path = text(3)
                    if (path.isEmpty()) continue
                    val id = c.getLong(i[0])
                    val title = text(1).ifEmpty { File(path).nameWithoutExtension }
                    lines.append(title).append("\t\t").append(text(2)).append("\t\t\t\t0\t").append(path)
                        .append("\tpicture\t")
                    if (thumbs(context, id, dir, scale)) lines.append(File(dir, id.toString()).path)
                    val date = when {
                        !c.isNull(i[4]) && c.getLong(i[4]) > 0 -> c.getLong(i[4])
                        !c.isNull(i[5]) -> c.getLong(i[5]) * 1000  // DATE_MODIFIED is in seconds
                        else -> 0L
                    }
                    if (date > 0) lines.append('\t').append(date)
                    lines.append('\n')
                    n++
                }
            }
        } catch (e: SecurityException) {
        }
        return n
    }

    /** A picture's thumbnails in [dir], made from MediaStore's when missing; false when it has none. */
    private fun thumbs(context: Context, id: Long, dir: File, scale: Float): Boolean {
        if (File(dir, "$id.tiny.jpg").exists()) return true
        if (File(dir, "$id.none").exists()) return false
        val w = (160 * scale).roundToInt()
        val h = (120 * scale).roundToInt()
        val picture = try {
            context.contentResolver.loadThumbnail(
                ContentUris.withAppendedId(Images.Media.EXTERNAL_CONTENT_URI, id), Size(w, w), null)
        } catch (e: Exception) {
            null
        }
        if (picture == null) {
            File(dir, "$id.none").writeText("")
            return false
        }
        save(crop(picture, w, h), File(dir, "$id.thumb.jpg"))
        val t = (24 * scale).roundToInt()
        save(crop(picture, t, t), File(dir, "$id.tiny.jpg"))
        return true
    }

    /** A video's thumbnails in [dir], made when missing: its frame at a third of its length
     *  (1036; vID.third marks them made so, and those made before from MediaStore's are made
     *  again once), else MediaStore's; false when it has none. library.c links the firmware's
     *  files to these, so a remade one shows at once. */
    private fun videoThumbs(context: Context, id: Long, dir: File, scale: Float): Boolean {
        val third = File(dir, "v$id.third")
        if (third.exists() && File(dir, "v$id.tiny.jpg").exists()) return true
        if (File(dir, "v$id.none").exists()) return false
        val w = (100 * scale).roundToInt()
        val uri = ContentUris.withAppendedId(Video.Media.EXTERNAL_CONTENT_URI, id)
        val picture = frameAtThird(context, uri, 3 * w) ?: try {
            context.contentResolver.loadThumbnail(uri, Size(w, w), null)
        } catch (e: Exception) {
            null
        }
        if (picture == null) {
            File(dir, "v$id.none").writeText("")
            return false
        }
        save(crop(picture, w, w), File(dir, "v$id.thumb.jpg"))
        val t = (24 * scale).roundToInt()
        save(crop(picture, t, t), File(dir, "v$id.tiny.jpg"))
        third.writeText("")
        return true
    }

    /** The video's frame at a third of its length (the nearest sync frame), fitted in a [box]
     *  square: at three times the thumbnail's side, a frame up to 3 to 1 still covers the
     *  thumbnail's square. Null when it can't be read. */
    private fun frameAtThird(context: Context, uri: Uri, box: Int): Bitmap? {
        val r = MediaMetadataRetriever()
        return try {
            r.setDataSource(context, uri)
            val ms = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull() ?: return null
            r.getScaledFrameAtTime(ms * 1000 / 3, MediaMetadataRetriever.OPTION_CLOSEST_SYNC, box, box)
        } catch (e: Exception) {
            null
        } finally {
            r.release()
        }
    }

    /** [picture] filling [w] by [h], its middle kept. */
    private fun crop(picture: Bitmap, w: Int, h: Int): Bitmap {
        val k = maxOf(w.toFloat() / picture.width, h.toFloat() / picture.height)
        val sw = (w / k).roundToInt().coerceIn(1, picture.width)
        val sh = (h / k).roundToInt().coerceIn(1, picture.height)
        val middle = Bitmap.createBitmap(picture, (picture.width - sw) / 2, (picture.height - sh) / 2, sw, sh)
        return Bitmap.createScaledBitmap(middle, w, h, true)
    }

    /** The album's art in [dir] (made when missing) as library.c's path without ending, or "". */
    private fun art(context: Context, album: Long, dir: File, scale: Float): String {
        val base = File(dir, album.toString())
        if (File(dir, "$album.none").exists()) return ""
        if (File(dir, "$album.tiny.jpg").exists()) return base.path
        val picture = try {
            context.contentResolver.loadThumbnail(
                ContentUris.withAppendedId(Albums.EXTERNAL_CONTENT_URI, album), Size(800, 800), null)
        } catch (e: Exception) {
            null
        }
        if (picture == null) {
            File(dir, "$album.none").writeText("")
            return ""
        }
        save(picture, File(dir, "$album.jpg"))
        for ((end, size) in listOf("thumb" to 100, "tiny" to 24)) {
            val px = (size * scale).roundToInt()
            save(Bitmap.createScaledBitmap(picture, px, px, true), File(dir, "$album.$end.jpg"))
        }
        return base.path
    }

    private fun save(picture: Bitmap, to: File) {
        val tmp = File(to.path + ".tmp")
        tmp.outputStream().use { picture.compress(Bitmap.CompressFormat.JPEG, 90, it) }
        tmp.renameTo(to)
    }

    /** Set when a query of this scan got no cursor (MediaStore not answering). */
    private var unanswered = false

    private fun answered(c: Cursor?): Cursor? {
        if (c == null) unanswered = true
        return c
    }

    // One field per column: tabs and line breaks become spaces, ends trimmed (Phocid trims too).
    private fun field(s: String) = s.replace('\t', ' ').replace('\r', ' ').replace('\n', ' ').trim()
}
