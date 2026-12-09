"""scantest: the host app's library scan (android/host, LibraryScan.kt) on the emulator.

    python tools/scantest.py [--keep]

Builds the APK (tools/apk.sh), makes a few tagged test songs with ffmpeg (made-up names,
one with a disc number, one with an accented title, one not music, three podcast episodes, four
audiobook parts, a video and a picture), starts the headless
emulator (tools/emu.py), pushes the songs to /sdcard/Music and has MediaStore scan them,
installs the app with the media permissions granted, starts it and prints the library.tsv it
writes, then checks it against the songs (the image's own songs are left in). The emulator stops again unless --keep or it was
already running. The file is copied to decomp/link/scan.tsv for tools/zrun.py --library."""
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu  # noqa: E402
import zrun  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APK = os.path.join(ROOT, "android", "host", "build", "outputs", "apk", "debug", "zune-host-debug.apk")
PKG = "zune.host"
# file, title, artist, album, album artist, genre, track (disc * 1000 + track), seconds
SONGS = [
    ("s1.mp3", "Morning Tide", "Harbor Lights", "Coastal Roads", "", "Indie", "1", 3),
    ("s2.mp3", "Café Lanterns", "Harbor Lights", "Coastal Roads", "", "Indie", "2", 4),
    ("s3.mp3", "Glass Orchard", "Vera Lund", "North Rooms", "Various", "Folk", "2/12", 5),
]
# podcast episodes (1037, 1042): file, folder in /sdcard, title, the podcast (album), genre
PODCASTS = [
    ("p1.mp3", "Podcasts/Tide Talk", "Low Water", "Tide Talk", "Speech"),   # MediaStore's IS_PODCAST
    ("p2.mp3", "Music", "High Water", "Tide Talk", "Podcast"),              # by the genre
    ("p3.mp3", "Podcast/Night Desk", "First Light", "Night Desk", "News"),  # by a folder named Podcast
]
# audiobook parts (1046): file, folder in /sdcard, title, the book (album), genre, track
AUDIOBOOKS = [
    ("b1.mp3", "Audiobooks/Small Engines", "Part One", "Small Engines", "Fiction", "1"),  # IS_AUDIOBOOK
    ("b2.mp3", "Music", "Part Two", "Small Engines", "Audiobook", "2"),                  # by the genre
    ("b3.mp3", "Audiobook/Iris Penn", "Arrival", "The Lighthouse Keeper", "Fiction", "1"),  # a folder
    ("b4.m4b", "Music", "The Lamp", "The Lighthouse Keeper", "Fiction", "2"),           # an .m4b
]
VIDEO = "v1.mp4"   # in /sdcard/Movies/Trips
EXPECT_VIDEO = ["Harbor at Dusk", "", "Trips", "", "", ""]
PICTURE = "pic1.jpg"   # in /sdcard/DCIM/Camera: the cover
EXPECT = [
    ["Morning Tide", "Harbor Lights", "Coastal Roads", "", "Indie", "1"],
    ["Café Lanterns", "Harbor Lights", "Coastal Roads", "", "Indie", "2"],
    ["Glass Orchard", "Vera Lund", "North Rooms", "Various", "Folk", "2"],
]


def make(folder):
    # Coastal Roads' songs carry a front cover (the scan's album art, LibraryScan.kt)
    cover = os.path.join(folder, "cover.jpg")
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "testsrc2=s=500x500", "-frames:v", "1",
                    cover], check=True)
    for f, title, artist, album, aa, genre, track, secs in SONGS:
        meta = {"title": title, "artist": artist, "album": album, "genre": genre, "track": track}
        if aa:
            meta["album_artist"] = aa
        cmd = ["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", f"sine=frequency=440:duration={secs}"]
        if album == "Coastal Roads":
            cmd += ["-i", cover, "-map", "0", "-map", "1", "-c:v", "copy", "-disposition:v", "attached_pic",
                    "-metadata:s:v", "comment=Cover (front)"]
        cmd += ["-c:a", "libmp3lame", "-b:a", "64k", "-id3v2_version", "3"]
        for k, v in meta.items():
            cmd += ["-metadata", f"{k}={v}"]
        subprocess.run(cmd + [os.path.join(folder, f)], check=True)
    for f, _, title, show, genre in PODCASTS:
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "sine=frequency=330:duration=4",
                        "-c:a", "libmp3lame", "-b:a", "64k", "-id3v2_version", "3", "-metadata", f"title={title}",
                        "-metadata", "artist=Ada Marsh", "-metadata", f"album={show}", "-metadata", f"genre={genre}",
                        os.path.join(folder, f)], check=True)
    for f, _, title, book, genre, track in AUDIOBOOKS:
        codec = ["-c:a", "aac", "-f", "mp4"] if f.endswith(".m4b") else ["-c:a", "libmp3lame", "-id3v2_version", "3"]
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "sine=frequency=220:duration=4",
                        "-b:a", "64k", *codec, "-metadata", f"title={title}", "-metadata", "artist=Owen Hale",
                        "-metadata", f"album={book}", "-metadata", f"genre={genre}", "-metadata", f"track={track}",
                        os.path.join(folder, f)], check=True)
    # not music: MediaStore's IS_MUSIC leaves out files in a Ringtones folder
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "sine=frequency=880:duration=1",
                    "-c:a", "libmp3lame", "-metadata", "title=Ring", os.path.join(folder, "ring.mp3")], check=True)
    # a video (LibraryScan's videos(): its folder is the series)
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "testsrc2=s=320x240:d=3", "-c:v", "libx264",
                    "-pix_fmt", "yuv420p", "-metadata", "title=Harbor at Dusk", os.path.join(folder, VIDEO)],
                   check=True)


def push_podcasts(folder):
    for f, where, *_ in PODCASTS + AUDIOBOOKS:   # and the audiobooks (the main menu's Audiobooks)
        emu.adb("shell", "mkdir", "-p", f"'/sdcard/{where}'")
        emu.adb("push", os.path.join(folder, f), f"/sdcard/{where}/{f}")


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    keep = "--keep" in sys.argv
    subprocess.run(["sh", os.path.join(ROOT, "tools", "apk.sh")], check=True)
    folder = tempfile.mkdtemp()
    make(folder)
    started = emu.start()
    try:
        zrun.sdcard_ready()   # "mounted" comes before /sdcard takes files: early pushes failed
        for f, *_ in SONGS:
            emu.adb("push", os.path.join(folder, f), f"/sdcard/Music/{f}")
        push_podcasts(folder)
        emu.adb("shell", "mkdir", "-p", "/sdcard/Ringtones")
        emu.adb("push", os.path.join(folder, "ring.mp3"), "/sdcard/Ringtones/ring.mp3")
        emu.adb("shell", "mkdir", "-p", "/sdcard/Movies/Trips")
        emu.adb("push", os.path.join(folder, VIDEO), f"/sdcard/Movies/Trips/{VIDEO}")
        emu.adb("shell", "mkdir", "-p", "/sdcard/DCIM/Camera")
        emu.adb("push", os.path.join(folder, "cover.jpg"), f"/sdcard/DCIM/Camera/{PICTURE}")
        print(emu.adb("shell", "content", "call", "--uri", "content://media/", "--method", "scan_volume",
                      "--arg", "external_primary").strip())
        print(emu.adb("install", "-r", "-g", APK).strip())
        emu.adb("logcat", "-c")
        emu.adb("shell", "am", "start", "-W", "-n", f"{PKG}/.MainActivity")
        text = ""
        for _ in range(30):
            time.sleep(1)
            text = emu.adb("shell", "run-as", PKG, "cat", "files/zfs/library.tsv")
            if "No such file" not in text and text.strip():
                break
        print(emu.adb("logcat", "-d", "-s", "zune:I").strip())
        print(text)
        out = os.path.join(ROOT, "decomp", "link", "scan.tsv")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "w", encoding="utf-8", newline="\n") as f:
            f.write(text.replace("\r\n", "\n"))
        rows = [line.split("\t") for line in text.replace("\r\n", "\n").split("\n")
                if line and not line.startswith("#")]
        # the emulator image has songs of its own (Music/ACTest): only the test's are checked
        mine = [r for r in rows if (len(r) < 9 or r[8] == "") and r[7].rsplit("/", 1)[-1] in {f for f, *_ in SONGS} | {"ring.mp3"}]
        got = sorted(r[:6] for r in mine)
        videos = [r for r in rows if len(r) >= 9 and r[8] == "video"]
        pictures = [r for r in rows if len(r) >= 9 and r[8] == "picture"]
        bad = [r for r in rows if len(r) not in (8, 9, 10, 11) or not r[6].isdigit()
               or (int(r[6]) < 1000 and r not in pictures) or not r[7].startswith("/storage/emulated/0/")]
        # a picture: its thumbnails' path (ID), then its date in ms
        picture = [(r[2], len(r) == 11 and r[9].endswith(tuple("0123456789")) and r[10].isdigit())
                   for r in pictures if r[7].endswith("/Camera/" + PICTURE)]
        thumbs = emu.adb("shell", "run-as", PKG, "ls", "files/thumbs")
        print("picture:", picture, "thumbnails:", " ".join(thumbs.split()))
        video = [r[:6] for r in videos if r[7].endswith("/Trips/" + VIDEO)]
        episodes = sorted((r[0], r[2], r[8]) for r in rows if len(r) >= 9
                          and r[7].rsplit("/", 1)[-1] in {f for f, *_ in PODCASTS})
        parts = sorted((r[0], r[2], r[8], r[5]) for r in rows if len(r) >= 9
                       and r[7].rsplit("/", 1)[-1] in {f for f, *_ in AUDIOBOOKS})
        ok = (got == sorted(EXPECT) and not bad and video == [EXPECT_VIDEO] and picture == [("Camera", True)]
              and episodes == sorted((t, show, "podcast") for _, _, t, show, _ in PODCASTS)
              and parts == sorted((t, book, "audiobook", n) for _, _, t, book, _, n in AUDIOBOOKS))
        print("video:", video)
        print("podcast episodes:", episodes)
        print("audiobook parts:", parts)
        print("scan:", "ok" if ok else f"differs: got {got}, odd rows {bad}")
        emu.adb("uninstall", PKG)
        return 0 if ok else 1
    finally:
        shutil.rmtree(folder, ignore_errors=True)
        if started and not keep:
            emu.stop()


if __name__ == "__main__":
    sys.exit(main())
