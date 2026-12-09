/* sound.c: a song decoded here and played through AAudio, with a gain above full and a
 * limiter (1028). Times in ms; the gain in millibels (a level, 0 as decoded). */
#ifndef SOUND_H
#define SOUND_H
#include <stdint.h>

struct sound;
/* 0 when the file has no sound track it can decode or no stream opens; ended(ctx, s) is
 * called on the song's thread when the stream has played it all (so close s from another) */
struct sound *sound_open(int fd, int64_t size, void (*ended)(void *, struct sound *), void *ctx);
void sound_close(struct sound *s);
void sound_run(struct sound *s, int running);
void sound_seek(struct sound *s, uint32_t ms);
uint32_t sound_position(struct sound *s);
uint32_t sound_length(struct sound *s);      /* 0 unknown */
int sound_ended(struct sound *s);
void sound_gain(struct sound *s, int32_t mb);
#endif
