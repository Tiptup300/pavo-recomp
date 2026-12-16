/* A song decoded here and played through AAudio, so its level can go above full (1028):
 * the gain, then a brickwall limiter so a boost never clips (the owner: "a brickwall limiter
 * and gain ... I dont mind subtle distortion or loss of dynamic range").
 *
 * Android's OpenSL ES player decodes a file itself, and OpenSL can't raise a level above
 * 0 mB; its Android effect interface (a LoudnessEnhancer) refuses a player that plays a
 * file, as such a player has no AudioTrack of its own (IAndroidEffect_CreateEffect:
 * SL_RESULT_RESOURCE_ERROR). So the song goes through Android's media extractor and
 * decoder (as a video's pictures do in dshow.c) to 32-bit float samples, gets the gain and
 * the limiter, and plays on an AAudio stream (usage media, power saving: Android's deep
 * buffer for music). dshow.c plays a song this way and falls back to OpenSL's player when
 * this can't start (no sound track, no decoder, no stream); a video keeps OpenSL's, whose
 * clock its pictures follow.
 *
 * The limiter looks ahead LOOK frames: each frame's needed gain (the ceiling over its
 * loudest channel, at most 1), the least of those in the window, released slowly back up,
 * then averaged over the window, so the gain is down by the time a peak comes out, and
 * moves without a step. One thread per song decodes, limits and writes; the position is
 * the stream's frames played since the last seek. With $ZSOUNDDUMP naming a file, the
 * limited samples (32-bit floats, interleaved) are added to it too, for tests. */
#include <aaudio/AAudio.h>
#include <errno.h>
#include <math.h>
#include <media/NdkMediaCodec.h>
#include <media/NdkMediaExtractor.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "shim.h"
#include "sound.h"

int32_t z_wave_gain(void);                   /* wave.c: the gain on top, millibels */

#define LOOK 256                             /* frames looked ahead (5.3 ms at 48 kHz) */
#define CHANNELS 8
#define CEILING 0.966f                       /* -0.3 dBFS */
#define BLOCK 4096                           /* frames limited at a time */

struct limiter {
    float delay[LOOK][CHANNELS];             /* the frames on their way out */
    float window[LOOK];                      /* the released gain, for the average */
    double sum;
    float need[LOOK];                        /* the needed gains, a queue of the least ones */
    uint32_t when[LOOK];
    int head, count;
    float release, rate;                     /* the released gain and its pace */
    uint32_t t;                              /* frames in */
};

struct sound {
    pthread_mutex_t lock;
    pthread_cond_t wake;
    pthread_t thread;
    AMediaExtractor *x;
    AMediaCodec *c;
    AAudioStream *out;
    int rate, channels, float_out;          /* the decoder's samples: rate, channels, floats or 16-bit */
    int running, quit, ended;
    int64_t seek;                            /* a seek asked for (ms), -1 none */
    int64_t base_ms, base_frame;             /* the position at the stream's frame base_frame */
    uint32_t ms;                             /* the length, 0 unknown */
    int32_t gain_mb;                         /* the gain asked for */
    float gain;                              /* and the one in use (linear) */
    void (*ended_fn)(void *, struct sound *);
    void *ctx;
    struct limiter lim;
    ssize_t held;                            /* the decoder's buffer being limited, -1 none */
    int held_offset, held_at, held_frames, held_end, eos;   /* its start (bytes), frames done, frames, the last */
    float in[BLOCK * CHANNELS];              /* its samples as floats */
    float block[BLOCK * CHANNELS];           /* limited, not yet written */
    int nblock, oblock;
    FILE *dump;                              /* $ZSOUNDDUMP */
};

static void lim_reset(struct limiter *l, int rate) {
    memset(l, 0, sizeof *l);
    for (int i = 0; i < LOOK; i++)
        l->window[i] = 1;
    l->sum = LOOK, l->release = 1;
    l->rate = 1 - expf(-1.0f / (0.15f * (float)rate));   /* back up over about 150 ms */
}

/* n frames of ch channels from in (each times the gain, which moves from g0 to g1 across
 * them) to out, LOOK - 1 frames later */
static void lim_run(struct limiter *l, const float *in, float *out, int n, int ch, float g0, float g1) {
    for (int i = 0; i < n; i++) {
        float g = g0 + (g1 - g0) * (float)i / (float)n, peak = 0;
        int at = (int)(l->t % LOOK);
        for (int k = 0; k < ch; k++) {
            float v = in[i * ch + k] * g;
            l->delay[at][k] = v;
            if (fabsf(v) > peak)
                peak = fabsf(v);
        }
        float need = peak > CEILING ? CEILING / peak : 1;
        if (l->count && l->t - l->when[l->head] >= LOOK)
            l->head = (l->head + 1) % LOOK, l->count--;   /* out of the window */
        while (l->count && l->need[(l->head + l->count - 1) % LOOK] >= need)
            l->count--;                       /* a later, lower need outlasts it */
        l->need[(l->head + l->count) % LOOK] = need, l->when[(l->head + l->count) % LOOK] = l->t, l->count++;
        float least = l->need[l->head];
        l->release = least < l->release ? least : l->release + (least - l->release) * l->rate;
        l->sum += l->release - l->window[at];
        l->window[at] = l->release;
        float gain = (float)(l->sum / LOOK);
        const float *d = l->delay[(at + 1) % LOOK];   /* the frame LOOK - 1 before */
        for (int k = 0; k < ch; k++)
            out[i * ch + k] = d[k] * gain;
        l->t++;
    }
}

static int open_out(struct sound *s) {
    AAudioStreamBuilder *b;
    if (AAudio_createStreamBuilder(&b) != AAUDIO_OK)
        return 0;
    AAudioStreamBuilder_setFormat(b, AAUDIO_FORMAT_PCM_FLOAT);
    AAudioStreamBuilder_setSampleRate(b, s->rate);
    AAudioStreamBuilder_setChannelCount(b, s->channels);
    AAudioStreamBuilder_setUsage(b, AAUDIO_USAGE_MEDIA);
    AAudioStreamBuilder_setContentType(b, AAUDIO_CONTENT_TYPE_MUSIC);
    AAudioStreamBuilder_setPerformanceMode(b, AAUDIO_PERFORMANCE_MODE_POWER_SAVING);
    aaudio_result_t r = AAudioStreamBuilder_openStream(b, &s->out);
    AAudioStreamBuilder_delete(b);
    if (r != AAUDIO_OK) {
        fprintf(stderr, "zrt: sound: no stream at %d Hz, %d channels (%s)\n", s->rate, s->channels,
                AAudio_convertResultToText(r));
        s->out = 0;
        return 0;
    }
    s->base_frame = AAudioStream_getFramesRead(s->out);
    return 1;
}

/* the position (ms); s is locked */
static int64_t at_ms(struct sound *s) {
    if (!s->out || s->seek >= 0)
        return s->seek >= 0 ? s->seek : s->base_ms;
    int64_t f = AAudioStream_getFramesRead(s->out) - s->base_frame;
    int64_t ms = s->base_ms + (f > 0 ? f * 1000 / s->rate : 0);
    return s->ms && ms > s->ms ? s->ms : ms;
}

/* a new stream for a new sample rate or channel count, or after the old one's device went
 * (headphones out), the position carried on; s is locked */
static int reopen(struct sound *s) {
    s->base_ms = at_ms(s);
    if (s->out)
        AAudioStream_close(s->out);
    if (!open_out(s))
        return 0;
    if (s->running)
        AAudioStream_requestStart(s->out);
    return 1;
}

static void wait_state(AAudioStream *o, aaudio_stream_state_t from) {
    aaudio_stream_state_t now = from;
    for (int i = 0; i < 20 && now == from; i++)
        AAudioStream_waitForStateChange(o, from, &now, 50 * 1000000LL);
}

/* the seek asked for; s is locked */
static void do_seek(struct sound *s) {
    int64_t ms = s->seek;
    if (s->out) {
        aaudio_stream_state_t st = AAudioStream_getState(s->out);
        if (st == AAUDIO_STREAM_STATE_STOPPING)   /* the end, playing out */
            wait_state(s->out, st);
        else if (st == AAUDIO_STREAM_STATE_STARTED || st == AAUDIO_STREAM_STATE_STARTING) {
            AAudioStream_requestPause(s->out);
            wait_state(s->out, AAudioStream_getState(s->out));
        }
        AAudioStream_requestFlush(s->out);
        wait_state(s->out, AAUDIO_STREAM_STATE_FLUSHING);
        s->base_frame = AAudioStream_getFramesRead(s->out);
    }
    if (s->held >= 0)
        AMediaCodec_releaseOutputBuffer(s->c, (size_t)s->held, 0), s->held = -1;
    AMediaExtractor_seekTo(s->x, ms * 1000, AMEDIAEXTRACTOR_SEEK_PREVIOUS_SYNC);
    AMediaCodec_flush(s->c);
    s->eos = 0;
    lim_reset(&s->lim, s->rate);
    s->nblock = s->oblock = 0, s->ended = 0;
    s->base_ms = ms, s->seek = -1;
    if (s->out && s->running)
        AAudioStream_requestStart(s->out);
}

/* the next piece of the decoder's buffer, limited into s->block: 1, or -1 at the end */
static int limit(struct sound *s) {
    int ch = s->channels, size = s->float_out ? 4 : 2;
    size_t cap;
    uint8_t *buf = AMediaCodec_getOutputBuffer(s->c, (size_t)s->held, &cap);
    int frames = s->held_frames - s->held_at;
    if (frames > BLOCK)
        frames = BLOCK;
    if (buf && frames > 0) {
        const uint8_t *from = buf + s->held_offset + (size_t)s->held_at * ch * size;
        if (s->float_out)
            memcpy(s->in, from, (size_t)frames * ch * 4);
        else
            for (int i = 0; i < frames * ch; i++)
                s->in[i] = ((const int16_t *)from)[i] / 32768.0f;
        pthread_mutex_lock(&s->lock);
        float g0 = s->gain, g1 = powf(10, (s->gain_mb + z_wave_gain()) / 2000.0f);   /* the gain now (1028) */
        s->gain = g1;
        pthread_mutex_unlock(&s->lock);
        lim_run(&s->lim, s->in, s->block, frames, ch, g0, g1);
        if (s->dump)
            fwrite(s->block, sizeof(float), (size_t)frames * ch, s->dump);
        s->held_at += frames;
    } else
        frames = 0;
    s->nblock = frames, s->oblock = 0;
    if (s->held_at >= s->held_frames || !buf) {
        AMediaCodec_releaseOutputBuffer(s->c, (size_t)s->held, 0);
        s->held = -1;
        if (s->held_end)
            s->eos = 1;
    }
    return frames ? 1 : s->eos ? -1 : 0;
}

/* frames out of the decoder, limited into s->block: 1 some, 0 none yet, -1 the end */
static int decode(struct sound *s, int *in_done) {
    if (s->held >= 0)
        return limit(s);
    if (s->eos)
        return -1;
    if (!*in_done) {
        ssize_t i = AMediaCodec_dequeueInputBuffer(s->c, 2000);
        if (i >= 0) {
            size_t cap;
            uint8_t *buf = AMediaCodec_getInputBuffer(s->c, (size_t)i, &cap);
            ssize_t n = buf ? AMediaExtractor_readSampleData(s->x, buf, cap) : -1;
            if (n < 0) {
                AMediaCodec_queueInputBuffer(s->c, (size_t)i, 0, 0, 0, AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM);
                *in_done = 1;
            } else {
                AMediaCodec_queueInputBuffer(s->c, (size_t)i, 0, (size_t)n, (uint64_t)AMediaExtractor_getSampleTime(s->x), 0);
                AMediaExtractor_advance(s->x);
            }
        }
    }
    AMediaCodecBufferInfo info;
    ssize_t o = AMediaCodec_dequeueOutputBuffer(s->c, &info, 5000);
    if (o == AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED) {
        AMediaFormat *m = AMediaCodec_getOutputFormat(s->c);
        int32_t rate = s->rate, ch = s->channels, enc = 2;
        AMediaFormat_getInt32(m, AMEDIAFORMAT_KEY_SAMPLE_RATE, &rate);
        AMediaFormat_getInt32(m, AMEDIAFORMAT_KEY_CHANNEL_COUNT, &ch);
        AMediaFormat_getInt32(m, "pcm-encoding", &enc);
        AMediaFormat_delete(m);
        s->float_out = enc == 4;
        if (ch < 1 || ch > CHANNELS || rate < 8000) {
            fprintf(stderr, "zrt: sound: the decoder gives %d Hz, %d channels; the song stops\n", rate, ch);
            return -1;
        }
        if (rate != s->rate || ch != s->channels) {
            fprintf(stderr, "zrt: sound: the decoder gives %d Hz, %d channels\n", rate, ch);
            pthread_mutex_lock(&s->lock);
            s->rate = rate, s->channels = ch;
            lim_reset(&s->lim, rate);
            int ok = reopen(s);
            pthread_mutex_unlock(&s->lock);
            if (!ok)
                return -1;
        }
        return 0;
    }
    if (o < 0)
        return 0;
    int ch = s->channels;
    s->held = o, s->held_offset = info.offset, s->held_at = 0;
    s->held_end = (info.flags & AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM) != 0;
    s->held_frames = info.size > 0 ? info.size / (ch * (s->float_out ? 4 : 2)) : 0;
    return limit(s);
}

/* write s->block's rest, a little at a time so a pause or a seek isn't kept waiting */
static void put(struct sound *s) {
    aaudio_result_t n = AAudioStream_write(s->out, s->block + s->oblock * s->channels, s->nblock - s->oblock,
                                           20 * 1000000LL);
    if (n > 0)
        s->oblock += n;
    else if (n == AAUDIO_ERROR_DISCONNECTED) {
        fprintf(stderr, "zrt: sound: the stream's device went; a new stream\n");
        pthread_mutex_lock(&s->lock);
        int ok = reopen(s);
        pthread_mutex_unlock(&s->lock);
        if (!ok)
            s->nblock = s->oblock = 0;
    } else if (n < 0)
        s->oblock = s->nblock;                /* lost; go on */
}

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void *play(void *arg) {
    struct sound *s = arg;
    int in_done = 0, draining = 0;           /* 1 all decoded, 2 the stream asked to stop */
    int64_t stop_at = 0;                     /* when the stream should have played it all */
    for (;;) {
        pthread_mutex_lock(&s->lock);
        while (!s->quit && s->seek < 0 && (!s->running || s->ended))
            pthread_cond_wait(&s->wake, &s->lock);
        if (s->quit) {
            pthread_mutex_unlock(&s->lock);
            break;
        }
        if (s->seek >= 0)
            do_seek(s), in_done = 0, draining = 0;
        pthread_mutex_unlock(&s->lock);
        if (!s->out)
            break;
        if (s->oblock < s->nblock) {
            put(s);
            continue;
        }
        if (!draining) {
            if (decode(s, &in_done) >= 0)
                continue;
            float zero[LOOK * CHANNELS] = {0};   /* the end: the frames still in the limiter */
            lim_run(&s->lim, zero, s->block, LOOK - 1, s->channels, s->gain, s->gain);
            if (s->dump)
                fwrite(s->block, sizeof(float), (size_t)(LOOK - 1) * s->channels, s->dump), fflush(s->dump);
            s->nblock = LOOK - 1, s->oblock = 0, draining = 1;
            continue;
        }
        /* all written: stopping the stream plays what it holds first (and a stream that never
         * filled enough to start plays it too); the end is when it has stopped, or a second
         * after it should have, whatever it says */
        pthread_mutex_lock(&s->lock);
        if (draining == 1) {
            int64_t left = AAudioStream_getFramesWritten(s->out) - AAudioStream_getFramesRead(s->out);
            AAudioStream_requestStop(s->out);
            stop_at = now_ms() + (left > 0 ? left * 1000 / s->rate : 0) + 1000, draining = 2;
        }
        int done = s->seek < 0 && s->running &&
                   (AAudioStream_getState(s->out) == AAUDIO_STREAM_STATE_STOPPED || now_ms() > stop_at);
        if (done)
            s->ended = 1;
        void (*fn)(void *, struct sound *) = s->ended_fn;
        pthread_mutex_unlock(&s->lock);
        if (done) {
            fprintf(stderr, "zrt: sound: the song ended\n");
            fn(s->ctx, s);
        } else {
            struct timespec ts = {0, 10 * 1000000L};
            nanosleep(&ts, 0);
        }
    }
    return 0;
}

struct sound *sound_open(int fd, int64_t size, void (*ended)(void *, struct sound *), void *ctx) {
    AMediaExtractor *x = AMediaExtractor_new();
    if (!x)
        return 0;
    int track = -1;
    int32_t rate = 0, ch = 0;
    int64_t us = 0;
    AMediaCodec *c = 0;
    if (AMediaExtractor_setDataSourceFd(x, fd, 0, size) == AMEDIA_OK)
        for (size_t i = 0; i < AMediaExtractor_getTrackCount(x) && track < 0; i++) {
            AMediaFormat *f = AMediaExtractor_getTrackFormat(x, i);
            const char *mime = 0;
            if (AMediaFormat_getString(f, AMEDIAFORMAT_KEY_MIME, &mime) && !strncmp(mime, "audio/", 6) &&
                AMediaFormat_getInt32(f, AMEDIAFORMAT_KEY_SAMPLE_RATE, &rate) &&
                AMediaFormat_getInt32(f, AMEDIAFORMAT_KEY_CHANNEL_COUNT, &ch) && ch >= 1 && ch <= CHANNELS &&
                (c = AMediaCodec_createDecoderByType(mime))) {
                if (AMediaCodec_configure(c, f, 0, 0, 0) == AMEDIA_OK && AMediaCodec_start(c) == AMEDIA_OK) {
                    track = (int)i;
                    AMediaFormat_getInt64(f, AMEDIAFORMAT_KEY_DURATION, &us);
                } else
                    AMediaCodec_delete(c), c = 0;
            }
            AMediaFormat_delete(f);
        }
    if (track < 0) {
        AMediaExtractor_delete(x);
        return 0;
    }
    AMediaExtractor_selectTrack(x, (size_t)track);
    struct sound *s = calloc(1, sizeof *s);
    s->x = x, s->c = c, s->rate = rate, s->channels = ch, s->seek = -1, s->gain = 1, s->held = -1;
    s->ms = us > 0 ? (uint32_t)(us / 1000) : 0;
    s->ended_fn = ended, s->ctx = ctx;
    if (getenv("ZSOUNDDUMP"))
        s->dump = fopen(getenv("ZSOUNDDUMP"), "ab");
    lim_reset(&s->lim, rate);
    pthread_mutex_init(&s->lock, 0);
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&s->wake, &ca);
    if (!open_out(s) || pthread_create(&s->thread, 0, play, s)) {
        if (s->out)
            AAudioStream_close(s->out);
        AMediaCodec_stop(c), AMediaCodec_delete(c), AMediaExtractor_delete(x);
        free(s);
        return 0;
    }
    return s;
}

void sound_close(struct sound *s) {
    if (!s)
        return;
    pthread_mutex_lock(&s->lock);
    s->quit = 1;
    pthread_cond_signal(&s->wake);
    pthread_mutex_unlock(&s->lock);
    pthread_join(s->thread, 0);
    if (s->out)
        AAudioStream_requestStop(s->out), AAudioStream_close(s->out);
    AMediaCodec_stop(s->c), AMediaCodec_delete(s->c), AMediaExtractor_delete(s->x);
    if (s->dump)
        fclose(s->dump);
    pthread_cond_destroy(&s->wake);
    pthread_mutex_destroy(&s->lock);
    free(s);
}

void sound_run(struct sound *s, int running) {
    pthread_mutex_lock(&s->lock);
    if (running != s->running && s->out) {
        if (running)
            AAudioStream_requestStart(s->out);
        else
            AAudioStream_requestPause(s->out);
    }
    s->running = running;
    pthread_cond_signal(&s->wake);
    pthread_mutex_unlock(&s->lock);
}

void sound_seek(struct sound *s, uint32_t ms) {
    pthread_mutex_lock(&s->lock);
    s->seek = s->ms && ms > s->ms ? s->ms : ms;
    pthread_cond_signal(&s->wake);
    pthread_mutex_unlock(&s->lock);
}

uint32_t sound_position(struct sound *s) {
    pthread_mutex_lock(&s->lock);
    int64_t ms = at_ms(s);
    pthread_mutex_unlock(&s->lock);
    return (uint32_t)ms;
}

uint32_t sound_length(struct sound *s) { return s->ms; }

int sound_ended(struct sound *s) {
    pthread_mutex_lock(&s->lock);
    int e = s->ended;
    pthread_mutex_unlock(&s->lock);
    return e;
}

void sound_gain(struct sound *s, int32_t mb) {
    pthread_mutex_lock(&s->lock);
    s->gain_mb = mb;
    pthread_mutex_unlock(&s->lock);
}
