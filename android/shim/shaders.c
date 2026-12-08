/* GLSL for zd3d's shaders. zd3d loads NVIDIA Tegra binaries (glShaderBinary, format 0x890b,
 * chip "AR20") from two tables in its data, of {pointer, length} entries:
 *
 *   vertex shaders at 0x41935ad0, entry type * 2 + clip (FUN_41939964): type 1 is position
 *     only, the texture coordinate made from it (u_matLocalTex, then u_vecTexCoordTrans);
 *     type 2 has a texture coordinate (and a second one, for a text shadow); type 3 a
 *     texture coordinate and a color.
 *   fragment shaders at 0x419356d0, entry ((type * 4 + blend) * 2 + alpha) * 2 + clip
 *     (FUN_41939710, FUN_419390e0), types 1-7, 112 binaries.
 *
 * The names each binary carries (its uniforms, attributes and varyings) are the names
 * here. The rest comes from how xuidll and zd3d fill them:
 *   - u_matWorldViewProj (c0) is the world-view matrix and u_matViewportInv (c4) maps
 *     screen pixels to clip space (xuidll FUN_418105c8, FUN_41810578); both are uploaded
 *     transposed, so a row vector times them is Direct3D's product.
 *   - u_vecViewportScale (c54) is (1, 1, 1, 1), or (1, -1, 1, 1) into a texture (zd3d
 *     FUN_41938e9c).
 *   - u_matLocalTex (c10) and u_vecTexCoordTrans (c9) are a texture transform split into
 *     its 3x3 part and its translation (xuidll FUN_41811004).
 *   - u_matClipPlanes (c48-c51) holds four clip planes (D3DDevice_SetClipPlane), in
 *     Direct3D's clip space (after u_matViewportInv, before the texture flip): a list's
 *     rows come with its box, e.g. x >= -0.98 and y <= 0.64 under settings' title. A
 *     pixel outside any is dropped.
 *   - fragment types (xuidll's slots, FUN_4180e390 n = type - 1): 1 a solid color
 *     (u_vecSolidColor), 2 a texture, 3 a radial gradient, 4 text (an alpha texture in
 *     the color u_vecColorFactor, FUN_41814a00), 5 text with a shadow (u_vecShadowColor),
 *     6 a texture with an effect (u_vecEffectMagnitude, c3), 7 a texture times the vertex
 *     color. u_vecColorFactor (c33) tints everything but 7.
 *   - type 6 is XUI's Blur (an element property, 0 to 10, xuidll FUN_4183f814; a blurred
 *     element is drawn to a buffer, FUN_4183f1c4): FUN_4183ef2c draws the buffer through
 *     two texture brushes with effect 1 (vtable slot 5, FUN_4180f85c), the first with
 *     parameter 1 (c3.x) the blur over the width, the second with parameter 2 (c3.y) the
 *     blur over the height (slot 7, FUN_4180f870): a blur across, then one down, each
 *     reaching the blur's pixels to each side. The skin's press glows are blurred copies
 *     of the pressed text (a main menu item's, 272 by 64, blurs 10 pixels, then 6): drawn
 *     as a plain texture they were a hard second copy, the text made bold and bright at
 *     once (the owner: "the glow ... looks overly strong").
 *   - type 3 is the radial gradient brush's (xuidll FUN_41811004, the brush of
 *     XuiCreateRadialGradientBrush): its texture is the gradient as a 128 by 1 strip
 *     (XuiCreateGradientTexture), clamped, and its coordinate is the fill's [0, 1] box less
 *     0.5 (u_vecTexCoordTrans), so the strip is read at twice the distance from the box's
 *     centre: the first stop at the centre, the last at the box's edge. The skin's round
 *     buttons are squares filled this way (the ring and its press glow are the stops); a
 *     straight texture read made them a smear on one side.
 *   - "blend" is Direct3D's blend state, which Tegra does in the shader (FUN_419390e0
 *     from D3DRS_SRCBLEND and D3DRS_DESTBLEND): 0 ONE/ZERO, 1 SRCALPHA/INVSRCALPHA, 2
 *     SRCALPHA/ONE, 3 BLENDFACTOR/INVSRCALPHA; "alpha" is a separate ONE/INVSRCALPHA for
 *     alpha. gles.c sets them as GL's blend state instead; the GLSL gives the source color.
 *
 * Not from the binaries' code (Tegra's instruction set isn't known here): the blur's taps and
 * weights (9, a Gaussian whose sigma is half the reach) and the shadow's offset are guesses;
 * to check against pictures. */
#include <GLES2/gl2.h>
#include <stdio.h>
#include <string.h>
#include "shim.h"

#define VERTEX_TABLE   0x41935ad0u
#define FRAGMENT_TABLE 0x419356d0u

static int entry(uint32_t table, int n, uint32_t binary, uint32_t length) {
    for (int i = 0; i < n; i++)
        if (U32(table)[2 * i] == binary && U32(table)[2 * i + 1] == length)
            return i;
    return -1;
}

static __thread char src[4096];

static void add(const char *s) {
    size_t n = strlen(src);
    snprintf(src + n, sizeof src - n, "%s", s);
}

static void vertex(int type, int clip) {
    add("attribute vec4 a_vecPosition;\n");
    if (type >= 2)
        add("attribute vec2 a_vecTexCoord;\n");
    if (type == 3)
        add("attribute vec4 a_vecColor;\nvarying vec4 v_vecColor;\nvarying vec2 v_vecTexCoord;\n");
    else
        add("uniform vec4 u_vecTexCoordTrans;\nvarying vec2 v_vecTexCoord0;\n");
    if (type == 1)
        add("uniform mat4 u_matLocalTex;\n");
    if (type == 2)
        add("varying vec2 v_vecTexCoord1;\n");
    if (clip)
        add("uniform mat4 u_matClipPlanes;\nvarying vec4 v_vecClip;\n");
    add("uniform mat4 u_matWorldViewProj;\nuniform mat4 u_matViewportInv;\nuniform vec4 u_vecViewportScale;\n"
        "void main() {\n"
        "  vec4 p = a_vecPosition * u_matWorldViewProj;\n"
        "  vec4 d = p * u_matViewportInv;\n"
        "  vec4 c = d * u_vecViewportScale;\n"
        /* XUI's 3D camera leaves z at its distance (about 113 with w about 1.1: gemstone's
         * text), outside GL's clip range; zd3d draws with no depth test, so z goes */
        "  gl_Position = vec4(c.xy, 0.0, c.w);\n");
    if (clip)
        add("  v_vecClip = d * u_matClipPlanes;\n");
    if (type == 1)
        add("  v_vecTexCoord0 = (a_vecPosition * u_matLocalTex).xy + u_vecTexCoordTrans.xy;\n");
    if (type == 2)
        add("  v_vecTexCoord0 = a_vecTexCoord;\n  v_vecTexCoord1 = a_vecTexCoord - u_vecTexCoordTrans.xy;\n");
    if (type == 3)   /* D3DCOLOR's bytes are B, G, R, A */
        add("  v_vecTexCoord = a_vecTexCoord;\n  v_vecColor = a_vecColor.bgra;\n");
    add("}\n");
}

static void fragment(int type, int clip) {
    add("precision mediump float;\n");
    if (type == 7)
        add("uniform sampler2D u_sampTex0;\nvarying vec2 v_vecTexCoord;\nvarying vec4 v_vecColor;\n");
    else
        add("uniform vec4 u_vecColorFactor;\n");
    if (type == 1)
        add("uniform vec4 u_vecSolidColor;\n");
    if (type >= 2 && type <= 6)
        add("uniform sampler2D u_sampTex0;\nvarying vec2 v_vecTexCoord0;\n");
    if (type == 5)
        add("uniform vec4 u_vecShadowColor;\nvarying vec2 v_vecTexCoord1;\n");
    if (type == 6)
        add("uniform vec2 u_vecEffectMagnitude;\n");   /* zd3d sets it with glUniform2fv */
    if (clip)
        add("varying vec4 v_vecClip;\n");
    add("void main() {\n");
    if (clip)
        add("  if (any(lessThan(v_vecClip, vec4(0.0)))) discard;\n");
    switch (type) {
    case 1:
        add("  gl_FragColor = u_vecSolidColor * u_vecColorFactor;\n");
        break;
    case 3:   /* the radial gradient: the strip at twice the distance from the centre */
        add("  gl_FragColor = texture2D(u_sampTex0, vec2(2.0 * length(v_vecTexCoord0), 0.5)) * u_vecColorFactor;\n");
        break;
    case 4:
        add("  gl_FragColor = vec4(u_vecColorFactor.rgb, u_vecColorFactor.a * texture2D(u_sampTex0, v_vecTexCoord0).a);\n");
        break;
    case 5:   /* the text over its shadow */
        add("  float t = u_vecColorFactor.a * texture2D(u_sampTex0, v_vecTexCoord0).a;\n"
            "  float s = u_vecShadowColor.a * texture2D(u_sampTex0, v_vecTexCoord1).a * (1.0 - t);\n"
            "  float a = t + s;\n"
            "  gl_FragColor = vec4((u_vecColorFactor.rgb * t + u_vecShadowColor.rgb * s) / max(a, 0.0001), a);\n");
        break;
    case 6:   /* one pass of the blur: 9 taps of a Gaussian (sigma half the reach) along the step */
        add("  vec2 d = u_vecEffectMagnitude * 0.25;\n"
            "  vec2 t = v_vecTexCoord0;\n"
            "  vec4 s = texture2D(u_sampTex0, t) * 0.2042;\n"
            "  s += (texture2D(u_sampTex0, t + d) + texture2D(u_sampTex0, t - d)) * 0.1802;\n"
            "  s += (texture2D(u_sampTex0, t + 2.0 * d) + texture2D(u_sampTex0, t - 2.0 * d)) * 0.1238;\n"
            "  s += (texture2D(u_sampTex0, t + 3.0 * d) + texture2D(u_sampTex0, t - 3.0 * d)) * 0.0663;\n"
            "  s += (texture2D(u_sampTex0, t + 4.0 * d) + texture2D(u_sampTex0, t - 4.0 * d)) * 0.0276;\n"
            "  gl_FragColor = s * u_vecColorFactor;\n");
        break;
    case 7:
        add("  gl_FragColor = texture2D(u_sampTex0, v_vecTexCoord) * v_vecColor;\n");
        break;
    default:
        add("  gl_FragColor = texture2D(u_sampTex0, v_vecTexCoord0) * u_vecColorFactor;\n");
    }
    add("}\n");
}

const char *z_glsl(uint32_t binary, uint32_t length, int *kind, int *blend) {
    int i;
    src[0] = 0;
    *blend = -1;
    if ((i = entry(VERTEX_TABLE, 8, binary, length)) >= 2) {
        *kind = GL_VERTEX_SHADER;
        vertex(i / 2, i & 1);
        return src;
    }
    if ((i = entry(FRAGMENT_TABLE, 128, binary, length)) >= 16) {
        *kind = GL_FRAGMENT_SHADER;
        *blend = (i >> 2 & 3) | (i & 2) << 1;
        fragment(i / 16, i & 1);
        return src;
    }
    return 0;
}
