r"""soundcheck.py SRC.mp3 DUMP.raw MB: sound.c's gain and limiter on a loud song (1028).

Make a stereo song with bursts near full scale over a quieter tone (decomp/link/songs/loud.mp3):
  ffmpeg -f lavfi -i "aevalsrc='0.3*sin(2*PI*440*t)*(1+2*lt(mod(t\,1)\,0.05))|0.3*sin(2*PI*330*t)*(1+2*lt(mod(t\,1)\,0.05))':s=44100:d=8" -b:a 256k decomp/link/songs/loud.mp3
a library line for it (Bursts, Test Signals, Limiter, ..., /sdcard/Music/loud.mp3), play it with
android/taps/play.txt and ZRUN_ENV="ZGAIN=1500 ZSOUNDDUMP=/data/local/tmp/zrun/sound.raw",
python tools/zrun.py ... --keep, pull the dump with adb, then run this with MB the level the
log's "dshow: volume" line gives. It prints the peak against the ceiling (0.966), the level
between bursts (the gain, less the limiter's release) and in them (held at the ceiling).
Run it with python -I if a folder on the path has a dis.py."""
import subprocess
import sys

import numpy as np

src, dump, mb = sys.argv[1], sys.argv[2], int(sys.argv[3])
lin = 10 ** (mb / 2000)
pcm = subprocess.run(["ffmpeg", "-v", "error", "-i", src, "-f", "f32le", "-"], capture_output=True).stdout
s = np.frombuffer(pcm, np.float32).reshape(-1, 2)
d = np.fromfile(dump, np.float32).reshape(-1, 2)
rate = 44100
print(f"source {len(s)} frames, dump {len(d)} frames; peak source {np.abs(s).max():.4f}, dump {np.abs(d).max():.4f} "
      f"(ceiling 0.966); over 0.9661: {int((np.abs(d) > 0.9661).sum())} samples")
# Android's decoder and ffmpeg's may start the song at different frames (the encoder's delay):
# find the offset by the bursts' first loud frame
def first_loud(x, level):
    return int(np.argmax(np.abs(x[:, 0]) > level))
off = first_loud(d, 0.8) - first_loud(s * lin, 0.8)
print(f"offset (dump - source) {off} frames")
for sec in range(1, 7):
    quiet = slice(sec * rate + int(0.3 * rate), sec * rate + int(0.9 * rate))   # well after a burst
    q = d[quiet.start + off:quiet.stop + off]
    e = s[quiet] * lin
    burst = slice(sec * rate + 400, sec * rate + int(0.05 * rate) - 400)
    b = d[burst.start + off:burst.stop + off]
    print(f"  second {sec}: between bursts rms {np.sqrt((q**2).mean()):.4f} (expected {np.sqrt((e**2).mean()):.4f}), "
          f"burst peak {np.abs(b).max():.4f}")
