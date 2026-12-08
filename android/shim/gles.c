/* OpenGL ES 2 over Android's (PLAN.md step 6): zd3d's calls, with firmware addresses made
 * host pointers, Direct3D texture formats made ES ones, and Tegra shader binaries made
 * GLSL (shaders.c).
 *
 * zd3d never binds a buffer object, so every vertex, index and pixel pointer is firmware
 * memory. Tegra blends in the fragment shader, so each of zd3d's fragment binaries is
 * built for one Direct3D blend state (FUN_419390e0 picks it) while zd3d sets glBlendFunc
 * once; here the blend goes back into GL's state, set when a program whose fragment shader
 * stands for such a binary is used. */
#include <GLES2/gl2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shim.h"

#define GL_BGR      0x80e0u   /* Tegra's names for Direct3D's byte orders */
#define GL_BGRA_EXT 0x80e1u
#define MAX_NAMES   4096

/* Per GL name: a shader's blend (-1: none), a program's (from its fragment shader). */
static signed char shader_blend[MAX_NAMES], program_blend[MAX_NAMES];
static int blend_now = -1;
static int unpack = 4;

static void set_blend(int b) {
    static const GLenum src[4] = {GL_ONE, GL_SRC_ALPHA, GL_SRC_ALPHA, GL_CONSTANT_COLOR};
    static const GLenum dst[4] = {GL_ZERO, GL_ONE_MINUS_SRC_ALPHA, GL_ONE, GL_ONE_MINUS_SRC_ALPHA};
    if (b < 0 || b == blend_now)
        return;
    blend_now = b;
    int c = b & 3;
    if (b & 4)                        /* separate alpha: ONE, INVSRCALPHA */
        glBlendFuncSeparate(src[c], dst[c], GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
    else
        glBlendFunc(src[c], dst[c]);
}

/* ---- programs and shaders ---- */

uint32_t shim_glCreateProgram(void) {
    GLuint p = glCreateProgram();
    if (p < MAX_NAMES)
        program_blend[p] = -1;
    return p;
}

uint32_t shim_glCreateShader(uint32_t type) {
    GLuint s = glCreateShader(type);
    if (s < MAX_NAMES)
        shader_blend[s] = -1;
    return s;
}

void shim_glDeleteProgram(uint32_t p) { glDeleteProgram(p); }
void shim_glDeleteShader(uint32_t s) { glDeleteShader(s); }

void shim_glAttachShader(uint32_t p, uint32_t s) {
    glAttachShader(p, s);
    if (p < MAX_NAMES && s < MAX_NAMES && shader_blend[s] >= 0)
        program_blend[p] = shader_blend[s];
}

void shim_glShaderBinary(uint32_t n, uint32_t shaders, uint32_t format, uint32_t binary, uint32_t length) {
    for (uint32_t i = 0; i < n; i++) {
        GLuint s = U32(shaders)[i];
        int kind = 0, blend = -1;
        GLint type = 0, ok = 0;
        const char *src = z_glsl(binary, length, &kind, &blend);
        glGetShaderiv(s, GL_SHADER_TYPE, &type);
        if (!src || type != kind) {
            fprintf(stderr, "zrt: glShaderBinary(0x%08x, %u bytes): not one of zd3d's shaders\n", binary, length);
            continue;
        }
        glShaderSource(s, 1, &src, 0);
        glCompileShader(s);
        glGetShaderiv(s, GL_COMPILE_STATUS, &ok);
        if (!ok) {
            char log[1024] = "";
            glGetShaderInfoLog(s, sizeof log, 0, log);
            fprintf(stderr, "zrt: glShaderBinary(0x%08x): the GLSL didn't compile: %s\n%s\n", binary, log, src);
        }
        if (s < MAX_NAMES)
            shader_blend[s] = (signed char)blend;
    }
}

void shim_glLinkProgram(uint32_t p) {
    GLint ok = 0;
    glLinkProgram(p);
    glGetProgramiv(p, GL_LINK_STATUS, &ok);
    if (!ok) {
        char log[1024] = "";
        glGetProgramInfoLog(p, sizeof log, 0, log);
        fprintf(stderr, "zrt: glLinkProgram(%u) failed: %s\n", p, log);
    }
}

unsigned z_gl_programs, z_gl_binds, z_gl_attribs;   /* egl.c logs them with the draws */

void shim_glUseProgram(uint32_t p) {
    z_gl_programs++;
    glUseProgram(p);
    if (p && p < MAX_NAMES)
        set_blend(program_blend[p]);
}

void shim_glGetProgramiv(uint32_t p, uint32_t pname, uint32_t params) {
    GLint v = 0;
    glGetProgramiv(p, pname, &v);
    U32(params)[0] = v;
}

uint32_t shim_glGetUniformLocation(uint32_t p, uint32_t name) { return glGetUniformLocation(p, Z_MEM(name)); }
void shim_glBindAttribLocation(uint32_t p, uint32_t i, uint32_t name) { glBindAttribLocation(p, i, Z_MEM(name)); }

void shim_glUniform1fv(uint32_t l, uint32_t n, uint32_t v) { glUniform1fv(l, n, Z_MEM(v)); }
void shim_glUniform1iv(uint32_t l, uint32_t n, uint32_t v) { glUniform1iv(l, n, Z_MEM(v)); }
/* zd3d's only vec2 is u_vecEffectMagnitude (its table at 0x41911118): the blur's step
 * (shaders.c, type 6); the first uses get a line. */
void shim_glUniform2fv(uint32_t l, uint32_t n, uint32_t v) {
    static int told;
    const float *f = Z_MEM(v);
    if (told < 30 && (f[0] != 0 || f[1] != 0))
        told++, fprintf(stderr, "zrt: gl: blur step %g, %g\n", f[0], f[1]);
    glUniform2fv(l, n, f);
}
void shim_glUniform3fv(uint32_t l, uint32_t n, uint32_t v) { glUniform3fv(l, n, Z_MEM(v)); }
void shim_glUniform4fv(uint32_t l, uint32_t n, uint32_t v) {
    static int told;
    static float last[4];
    const float *f = Z_MEM(v);
    if (told < 40 && memcmp(last, f, sizeof last)) {
        told++;
        memcpy(last, f, sizeof last);
        GLint prog = 0;
        glGetIntegerv(GL_CURRENT_PROGRAM, &prog);
        fprintf(stderr, "zrt: gl: program %d uniform %u (%u vec4): %g %g %g %g%s\n", prog, l, n, f[0], f[1], f[2], f[3],
                n > 1 ? " ..." : "");
    }
    glUniform4fv(l, n, Z_MEM(v));
}
void shim_glUniformMatrix4fv(uint32_t l, uint32_t n, uint32_t t, uint32_t v) {
    static int told;
    if (told++ < 8) {
        const float *f = Z_MEM(v);
        GLint prog = 0;
        glGetIntegerv(GL_CURRENT_PROGRAM, &prog);
        fprintf(stderr, "zrt: gl: program %d matrix %u%s: %g %g %g %g | %g %g %g %g | %g %g %g %g | %g %g %g %g\n", prog,
                l, t ? " (transposed)" : "", f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8], f[9], f[10], f[11],
                f[12], f[13], f[14], f[15]);
    }
    glUniformMatrix4fv(l, n, t, Z_MEM(v));
}

/* ---- drawing ---- */

/* The first draws, for bring-up: each attribute's pointer and its first vertices. */
static struct { uint32_t size, type, stride, p; } attrib[8];

/* egl.c sets it for the frame after a tap script's step frame: each of that frame's draws
 * gets a line (program, scissor, the first vertex of each attribute), to find where a
 * missing element went. */
int z_gl_trace;

static void trace_draw(uint32_t mode, uint32_t n, uint32_t first, uint32_t ix, uint32_t type) {
    GLint prog = 0, sc[4] = {0};
    glGetIntegerv(GL_CURRENT_PROGRAM, &prog);
    glGetIntegerv(GL_SCISSOR_BOX, sc);
    char line[320];
    GLint tex = 0, minf = 0, magf = 0;          /* the texture on unit 0 and its filters */
    glGetIntegerv(GL_TEXTURE_BINDING_2D, &tex);
    if (tex)
        glGetTexParameteriv(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, &minf), glGetTexParameteriv(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, &magf);
    int k = snprintf(line, sizeof line, "zrt: gl: draw mode %u, %u vertices%s, program %d, scissor %s %d,%d %dx%d, texture %d (0x%x/0x%x):",
                     mode, n, ix ? " (indexed)" : "", prog,
                     glIsEnabled(GL_SCISSOR_TEST) ? "on" : "off", sc[0], sc[1], sc[2], sc[3], tex, minf, magf);
    uint32_t vi = ix ? (type == GL_UNSIGNED_SHORT ? ((uint16_t *)Z_MEM(ix))[0] : ((uint8_t *)Z_MEM(ix))[0]) : first;
    for (int a = 0; a < 4 && k < 300; a++) {
        if (!attrib[a].p)
            continue;
        uint32_t at = attrib[a].p + vi * attrib[a].stride;
        k += snprintf(line + k, sizeof line - k, " [%d]", a);
        for (uint32_t c = 0; c < attrib[a].size && k < 300; c++)
            k += attrib[a].type == GL_FLOAT ? snprintf(line + k, sizeof line - k, " %g", ((float *)Z_MEM(at))[c])
                                            : snprintf(line + k, sizeof line - k, " %u", ((uint8_t *)Z_MEM(at))[c]);
    }
    fprintf(stderr, "%s\n", line);
    for (uint32_t v = 0; n <= 32 && v < n; v++) {      /* a small draw's every vertex */
        uint32_t j = ix ? (type == GL_UNSIGNED_SHORT ? ((uint16_t *)Z_MEM(ix))[v] : ((uint8_t *)Z_MEM(ix))[v]) : first + v;
        k = snprintf(line, sizeof line, "zrt: gl:     %u:", j);
        for (int a = 0; a < 2; a++)
            if (attrib[a].p && attrib[a].type == GL_FLOAT)
                for (uint32_t c = 0; c < attrib[a].size && c < 2; c++)
                    k += snprintf(line + k, sizeof line - k, " %g", ((float *)Z_MEM(attrib[a].p + j * attrib[a].stride))[c]);
        fprintf(stderr, "%s\n", line);
    }
    static int last_prog;
    if (prog == last_prog)
        return;
    last_prog = prog;                        /* a program's uniforms, when it changes */
    GLint count = 0;
    glGetProgramiv(prog, GL_ACTIVE_UNIFORMS, &count);
    for (GLint u = 0; u < count; u++) {
        char nm[64];
        GLint size = 0;
        GLenum t = 0;
        float f[16] = {0};
        glGetActiveUniform(prog, u, sizeof nm, 0, &size, &t, nm);
        if (t != GL_FLOAT_VEC4 && t != GL_FLOAT_MAT4)
            continue;
        glGetUniformfv(prog, glGetUniformLocation(prog, nm), f);
        k = snprintf(line, sizeof line, "zrt: gl:   %s:", nm);
        for (int c = 0; c < (t == GL_FLOAT_MAT4 ? 16 : 4); c++)
            k += snprintf(line + k, sizeof line - k, " %g%s", f[c], c % 4 == 3 && c < 15 ? " |" : "");
        fprintf(stderr, "%s\n", line);
    }
}

static void probe(const char *what, uint32_t mode, uint32_t n, uint32_t first, uint32_t ix, uint32_t type) {
    static int count, others;
    GLint prog = 0, vp[4] = {0};
    if (z_gl_trace)
        trace_draw(mode, n, first, ix, type);
    glGetIntegerv(GL_CURRENT_PROGRAM, &prog);
    if (count++ >= 6 && (prog == 3 || others++ >= 6))   /* the first 6, then 6 not with program 3 (text) */
        return;
    glGetIntegerv(GL_VIEWPORT, vp);
    fprintf(stderr, "zrt: gl: %s mode %u, %u vertices, program %d, viewport %d,%d %dx%d, blend %s, error 0x%x\n", what,
            mode, n, prog, vp[0], vp[1], vp[2], vp[3], glIsEnabled(GL_BLEND) ? "on" : "off", glGetError());
    for (int a = 0; a < 4; a++) {
        if (!attrib[a].p)
            continue;
        char line[256];
        int k = snprintf(line, sizeof line, "zrt: gl:   attribute %d (%u x type 0x%x, stride %u):", a, attrib[a].size,
                         attrib[a].type, attrib[a].stride);
        for (uint32_t v = 0; v < 3 && v < n; v++) {
            uint32_t vi = ix ? (type == GL_UNSIGNED_SHORT ? ((uint16_t *)Z_MEM(ix))[v] : ((uint8_t *)Z_MEM(ix))[v]) : first + v;
            uint32_t at = attrib[a].p + vi * attrib[a].stride;
            for (uint32_t c = 0; c < attrib[a].size && k < 240; c++)
                k += attrib[a].type == GL_FLOAT ? snprintf(line + k, sizeof line - k, " %g", ((float *)Z_MEM(at))[c])
                                                : snprintf(line + k, sizeof line - k, " %u", ((uint8_t *)Z_MEM(at))[c]);
            k += snprintf(line + k, sizeof line - k, " |");
        }
        fprintf(stderr, "%s\n", line);
    }
}

void shim_glVertexAttribPointer(uint32_t i, uint32_t size, uint32_t type, uint32_t norm, uint32_t stride, uint32_t p) {
    if (i < 8)
        attrib[i].size = size, attrib[i].type = type, attrib[i].stride = stride ? stride : size * (type == GL_FLOAT ? 4 : 1),
        attrib[i].p = p;
    z_gl_attribs++;
    glVertexAttribPointer(i, size, type, norm, stride, Z_MEM(p));
}

void shim_glEnableVertexAttribArray(uint32_t i) { glEnableVertexAttribArray(i); }
void shim_glDisableVertexAttribArray(uint32_t i) { glDisableVertexAttribArray(i); }
/* per process, since the last frame saved (egl.c logs them): what a black frame did */
unsigned z_gl_draws, z_gl_clears;
uint32_t z_gl_clear_color;

/* Draws since the last clear of all the colour (a clear with the scissor test on, or some
 * channels masked, counts as a draw), for z_gl_empty. */
static __thread unsigned drawn;

void shim_glDrawArrays(uint32_t mode, uint32_t first, uint32_t n) {
    probe("glDrawArrays", mode, n, first, 0, 0);
    z_gl_draws++;
    drawn++;
    glDrawArrays(mode, first, n);
}
void shim_glDrawElements(uint32_t mode, uint32_t n, uint32_t type, uint32_t ix) {
    probe("glDrawElements", mode, n, 0, ix, type);
    z_gl_draws++;
    drawn++;
    glDrawElements(mode, n, type, Z_MEM(ix));
}

void shim_glBlendColor(float r, float g, float b, float a) { glBlendColor(r, g, b, a); }

void shim_glBlendFunc(uint32_t s, uint32_t d) {
    glBlendFunc(s, d);
    blend_now = -1;
}

static __thread int scissor_on, masked;

void shim_glClear(uint32_t m) {
    static int shown;
    if (!shown++ && z_on_stop)
        z_on_stop();                         /* the first one's frames: which path clears */
    z_gl_clears++;
    if ((m & GL_COLOR_BUFFER_BIT) && !scissor_on && !masked)
        drawn = 0;
    else
        drawn++;
    glClear(m);
}

int z_gl_empty(void) { return !drawn && !z_gl_clear_color; }
void shim_glClearColor(float r, float g, float b, float a) {
    z_gl_clear_color = (uint32_t)(a * 255) << 24 | (uint32_t)(r * 255) << 16 | (uint32_t)(g * 255) << 8 | (uint32_t)(b * 255);
    glClearColor(r, g, b, a);
}
void shim_glColorMask(uint32_t r, uint32_t g, uint32_t b, uint32_t a) {
    masked = !(r && g && b && a);
    glColorMask(r, g, b, a);
}
void shim_glDepthMask(uint32_t f) { glDepthMask(f); }
void shim_glDepthRangef(float n, float f) { glDepthRangef(n, f); }
void shim_glStencilMask(uint32_t m) { glStencilMask(m); }
void shim_glEnable(uint32_t c) {
    if (c == GL_SCISSOR_TEST)
        scissor_on = 1;
    glEnable(c);
}
void shim_glDisable(uint32_t c) {
    if (c == GL_SCISSOR_TEST)
        scissor_on = 0;
    glDisable(c);
}
/* The framebuffer the firmware drew to last: 0 is the window surface, egl.c's, which is
 * z_scale times the window, so rectangles on it grow by that much. A texture the firmware
 * renders to is made z_scale times bigger too when it is attached (XUI attaches it empty,
 * right after making it), and that framebuffer's rectangles grow the same way; its quads
 * sample it by its own size, so it draws as before with z_scale times the detail. */
static __thread GLuint bound_fb;

struct tex { GLuint name; uint32_t w, h, fmt, type; int big; };
#define MAX_TEX 4096                         /* by name: glGenTextures counts up */
static struct tex texs[MAX_TEX];
struct fb { GLuint name, tex; };
#define MAX_FB 64
static struct fb fbs[MAX_FB];

static struct tex *tex_of(GLuint name) {
    struct tex *t = &texs[name % MAX_TEX];
    return name && t->name == name ? t : 0;
}

static GLuint bound_tex(void) {
    GLint t = 0;
    glGetIntegerv(GL_TEXTURE_BINDING_2D, &t);
    return (GLuint)t;
}

/* Rectangles on the bound framebuffer are at the drawing scale. */
static int scaled_now(void) {
    if (z_scale == 1)
        return 0;
    if (!bound_fb)
        return 1;
    for (int i = 0; i < MAX_FB; i++)
        if (fbs[i].name == bound_fb) {
            struct tex *t = tex_of(fbs[i].tex);
            return t && t->big;
        }
    return 0;
}

#define SCALED(x, y, w, h) z_scaled((int)(x)), z_scaled((int)(y)), z_scaled((int)((x) + (w))) - z_scaled((int)(x)), \
                           z_scaled((int)((y) + (h))) - z_scaled((int)(y))

void shim_glScissor(uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    if (!scaled_now())
        glScissor(x, y, w, h);
    else
        glScissor(SCALED(x, y, w, h));
}

void shim_glViewport(uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    if (!scaled_now())
        glViewport(x, y, w, h);
    else
        glViewport(SCALED(x, y, w, h));
}
void shim_glFinish(void) { glFinish(); }

/* ---- framebuffers ---- */

void shim_glGenFramebuffers(uint32_t n, uint32_t names) { glGenFramebuffers(n, Z_MEM(names)); }
/* The firmware's framebuffer 0 is the window: with the app's buffers (egl.c, present.c) the
 * current one's framebuffer. Deleting the bound framebuffer binds 0, the window again. */
void shim_glDeleteFramebuffers(uint32_t n, uint32_t names) {
    int was = 0;
    for (uint32_t i = 0; i < n; i++)
        was |= bound_fb && U32(names)[i] == bound_fb;
    glDeleteFramebuffers(n, Z_MEM(names));
    if (was) {
        bound_fb = 0;
        glBindFramebuffer(GL_FRAMEBUFFER, z_window_fb());
    }
}
void shim_glBindFramebuffer(uint32_t t, uint32_t f) {
    bound_fb = f;
    glBindFramebuffer(t, f ? f : z_window_fb());
}

void z_gl_window(void) {
    if (!bound_fb)
        glBindFramebuffer(GL_FRAMEBUFFER, z_window_fb());
}
uint32_t shim_glCheckFramebufferStatus(uint32_t t) { return glCheckFramebufferStatus(t); }

void shim_glFramebufferTexture2D(uint32_t t, uint32_t at, uint32_t tt, uint32_t tex, uint32_t level) {
    struct tex *x = tex_of(tex);
    if (z_scale != 1 && x && !x->big && !level) {
        GLuint was = bound_tex();
        glBindTexture(GL_TEXTURE_2D, tex);
        glTexImage2D(GL_TEXTURE_2D, 0, x->fmt, z_scaled(x->w), z_scaled(x->h), 0, x->fmt, x->type, 0);
        glBindTexture(GL_TEXTURE_2D, was);
        x->big = 1;
        static int told;
        if (told++ < 8)
            fprintf(stderr, "zrt: gl: render target %u, %ux%u drawn %dx%d\n", tex, x->w, x->h, z_scaled(x->w),
                    z_scaled(x->h));
    }
    int i = 0;
    while (i < MAX_FB - 1 && fbs[i].name && fbs[i].name != bound_fb)
        i++;
    fbs[i] = (struct fb){bound_fb, tex};
    glFramebufferTexture2D(t, at, tt, tex, level);
}

/* RGBA of a rectangle of the firmware's pixels: on the window surface at the drawing scale,
 * read at its size and taken back to the firmware's by the nearest pixel. */
static void read_rgba(uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint8_t *rgba) {
    if (!scaled_now()) {
        glReadPixels(x, y, w, h, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
        return;
    }
    int sx = z_scaled((int)x), sy = z_scaled((int)y);
    int sw = z_scaled((int)(x + w)) - sx, sh = z_scaled((int)(y + h)) - sy;
    uint32_t *big = malloc((size_t)sw * sh * 4), *to = (uint32_t *)rgba;
    glReadPixels(sx, sy, sw, sh, GL_RGBA, GL_UNSIGNED_BYTE, big);
    for (uint32_t r = 0; r < h; r++)
        for (uint32_t c = 0; c < w; c++) {
            int br = (int)(((float)r + 0.5f) * sh / h), bc = (int)(((float)c + 0.5f) * sw / w);
            to[(size_t)r * w + c] = big[(size_t)br * sw + bc];
        }
    free(big);
}

/* GetRenderTargetData reads in the texture's format: BGRA or BGR bytes. */
void shim_glReadPixels(uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t fmt, uint32_t type, uint32_t px) {
    if (type != GL_UNSIGNED_BYTE || (fmt != GL_BGRA_EXT && fmt != GL_BGR && fmt != GL_RGBA) ||
        (fmt == GL_RGBA && !scaled_now())) {
        glReadPixels(x, y, w, h, fmt, type, Z_MEM(px));
        return;
    }
    uint8_t *rgba = malloc((size_t)w * h * 4), *out = Z_MEM(px);
    GLint align = 4;
    glGetIntegerv(GL_PACK_ALIGNMENT, &align);
    glPixelStorei(GL_PACK_ALIGNMENT, 4);
    read_rgba(x, y, w, h, rgba);
    glPixelStorei(GL_PACK_ALIGNMENT, align);
    if (fmt == GL_RGBA) {                    /* a scaled read in the firmware's own format */
        size_t stride = ((size_t)w * 4 + align - 1) / align * align;
        for (uint32_t r = 0; r < h; r++)
            memcpy(out + r * stride, rgba + (size_t)r * w * 4, (size_t)w * 4);
        free(rgba);
        return;
    }
    size_t k = fmt == GL_BGR ? 3 : 4, stride = (w * k + align - 1) / align * align;
    for (uint32_t r = 0; r < h; r++)
        for (uint32_t c = 0; c < w; c++) {
            const uint8_t *s = rgba + 4 * ((size_t)r * w + c);
            uint8_t *d = out + r * stride + k * c;
            d[0] = s[2], d[1] = s[1], d[2] = s[0];
            if (k == 4)
                d[3] = s[3];
        }
    free(rgba);
}

/* ---- textures ---- */

void shim_glGenTextures(uint32_t n, uint32_t names) { glGenTextures(n, Z_MEM(names)); }
void shim_glDeleteTextures(uint32_t n, uint32_t names) {
    for (uint32_t i = 0; i < n; i++) {
        z_glyph_deleted(U32(names)[i]);
        struct tex *t = tex_of(U32(names)[i]);
        if (t)
            memset(t, 0, sizeof *t);
    }
    glDeleteTextures(n, Z_MEM(names));
}
void shim_glBindTexture(uint32_t t, uint32_t tex) { z_gl_binds++; glBindTexture(t, tex); }
void shim_glTexParameteri(uint32_t t, uint32_t p, uint32_t v) { glTexParameteri(t, p, v); }

void shim_glPixelStorei(uint32_t p, uint32_t v) {
    if (p == GL_UNPACK_ALIGNMENT)
        unpack = v;
    glPixelStorei(p, v);
}

/* zd3d's formats (FUN_4193a2b0, FUN_4193a308) are Direct3D's under Tegra's names: BGRA bytes
 * (A8R8G8B8, X8R8G8B8), BGR bytes (R8G8B8), BGR 5:6:5 (R5G6B5, which is ES's RGB 5:6:5 bit
 * for bit), BGRA 5:5:5:1 (A1R5G5B5: alpha in the top bit) and alpha bytes (A8). ES 2 takes
 * RGBA, RGB and ALPHA: the pixels are converted into a copy (the caller frees it when it
 * isn't the firmware's own). */
static const void *convert(uint32_t *fmt, uint32_t type, uint32_t w, uint32_t h, uint32_t px) {
    if (*fmt == GL_BGR && type == GL_UNSIGNED_SHORT_5_6_5)
        *fmt = GL_RGB;
    if (!px || (*fmt != GL_BGRA_EXT && *fmt != GL_BGR)) {
        if (*fmt == GL_BGRA_EXT)
            *fmt = GL_RGBA;
        return px ? Z_MEM(px) : 0;
    }
    const uint8_t *s = Z_MEM(px);
    size_t k = *fmt == GL_BGR ? 3 : type == GL_UNSIGNED_BYTE ? 4 : 2;
    size_t stride = (w * k + unpack - 1) / unpack * unpack, size = stride * h;
    uint8_t *d = malloc(size ? size : 1);
    memcpy(d, s, size);
    for (uint32_t r = 0; r < h; r++) {
        uint8_t *p = d + r * stride;
        for (uint32_t c = 0; c < w; c++, p += k)
            if (k >= 3) {
                uint8_t t = p[0];
                p[0] = p[2], p[2] = t;
            } else {
                uint16_t v = (uint16_t)(p[0] | p[1] << 8);
                v = (uint16_t)((v << 1) | (v >> 15));   /* ARGB 1:5:5:5 -> RGBA 5:5:5:1 */
                p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8);
            }
    }
    *fmt = *fmt == GL_BGR ? GL_RGB : GL_RGBA;
    return d;
}

/* The first uploads, for bring-up: format, size and how many bytes aren't zero (the
 * first 8 alpha ones, text, and the first 16 others, pictures). */
static void tell_upload(const char *what, uint32_t fmt, uint32_t type, uint32_t w, uint32_t h, uint32_t px) {
    static int text, other;
    if (fmt == GL_ALPHA ? text++ >= 8 : other++ >= 16)
        return;
    unsigned nz = 0, bytes = w * h * (fmt == GL_ALPHA ? 1 : fmt == GL_RGB ? 3 : 4);
    for (unsigned i = 0; px && i < bytes; i++)
        nz += ((uint8_t *)Z_MEM(px))[i] != 0;
    fprintf(stderr, "zrt: gl: %s format 0x%x type 0x%x %ux%u: %u of %u bytes not zero\n", what, fmt, type, w, h, nz,
            px ? bytes : 0);
}

void shim_glTexImage2D(uint32_t t, uint32_t level, uint32_t ifmt, uint32_t w, uint32_t h, uint32_t border,
                       uint32_t fmt, uint32_t type, uint32_t px) {
    tell_upload("glTexImage2D", fmt, type, w, h, px);
    if (type == GL_UNSIGNED_BYTE && z_glyph_image(level, fmt, w, h, px ? Z_MEM(px) : 0, (int)((w + unpack - 1) / unpack * unpack)))
        return;
    const void *p = convert(&fmt, type, w, h, px);
    GLuint name = bound_tex();
    struct tex *x = &texs[name % MAX_TEX];
    int big = !level && !px && x->name == name && x->big;   /* a render target made again */
    if (!level && name)
        *x = (struct tex){name, w, h, fmt, type, big};
    if (big)
        glTexImage2D(t, 0, fmt, z_scaled(w), z_scaled(h), border, fmt, type, 0);
    else
        glTexImage2D(t, level, fmt, w, h, border, fmt, type, p);
    if (px && p != Z_MEM(px))
        free((void *)p);
}

/* A rectangle of pixels k bytes each (rows stride apart) enlarged by the nearest pixel to
 * the drawing scale, rows packed. */
static uint8_t *enlarge(const uint8_t *p, uint32_t x, uint32_t y, uint32_t w, uint32_t h, size_t stride, size_t k,
                        int *bw, int *bh) {
    int x0 = z_scaled((int)x), y0 = z_scaled((int)y);
    *bw = z_scaled((int)(x + w)) - x0, *bh = z_scaled((int)(y + h)) - y0;
    uint8_t *d = malloc((size_t)*bw * *bh * k + 1);
    for (int r = 0; r < *bh; r++)
        for (int c = 0; c < *bw; c++) {
            uint32_t sr = (uint32_t)((r + 0.5f) * h / *bh), sc = (uint32_t)((c + 0.5f) * w / *bw);
            memcpy(d + ((size_t)r * *bw + c) * k, p + sr * stride + sc * k, k);
        }
    return d;
}

void shim_glTexSubImage2D(uint32_t t, uint32_t level, uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t fmt,
                          uint32_t type, uint32_t px) {
    tell_upload("glTexSubImage2D", fmt, type, w, h, px);
    if (type == GL_UNSIGNED_BYTE && px && z_glyph_subimage(level, x, y, w, h, fmt, Z_MEM(px), (int)((w + unpack - 1) / unpack * unpack)))
        return;
    const void *p = convert(&fmt, type, w, h, px);
    struct tex *b = tex_of(bound_tex());
    if (b && b->big && !level && p) {        /* into a render target: at its scale */
        size_t k = fmt == GL_ALPHA ? 1 : type != GL_UNSIGNED_BYTE ? 2 : fmt == GL_RGB ? 3 : 4;
        int bw, bh;
        uint8_t *d = enlarge(p, x, y, w, h, (w * k + unpack - 1) / unpack * unpack, k, &bw, &bh);
        glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
        glTexSubImage2D(t, 0, z_scaled((int)x), z_scaled((int)y), bw, bh, fmt, type, d);
        glPixelStorei(GL_UNPACK_ALIGNMENT, unpack);
        free(d);
    } else
        glTexSubImage2D(t, level, x, y, w, h, fmt, type, p);
    if (px && p != Z_MEM(px))
        free((void *)p);
}
