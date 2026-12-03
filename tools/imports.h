/* imports.h: prototypes for imports Ghidra has no signature for.
 *
 * ZuneFixProtos (rename.ps1 -Fix) applies these by name to each module's external
 * functions before decompiling, so the decompiler passes every argument at each call
 * site. It puts the arguments where the Zune's compiler did: r0-r3 then the stack, with
 * floats and doubles in integer registers ("softfp"). Imports from another module of the
 * project take that module's own prototype instead, and imports Ghidra already knows keep
 * its prototype (with softfp storage).
 *
 * Written from the public API documentation (Khronos GLES2 and EGL headers, MSDN for
 * Windows CE), and for the ARM runtime helpers from their code in coredll.dll
 * (tools/dis.py). Types are ghidra.h's; one prototype per line. Imports whose signature
 * isn't public (CeDRM_*, Acsapi_*) are left out, and Ghidra guesses their arguments. */

/* ---- ARM runtime helpers (coredll) ---- */
/* 32-bit division: divisor first; the quotient comes back in r0 and the remainder in r1,
 * so the result is (remainder << 32) | quotient. A zero divisor raises an exception. */
ulonglong __rt_udiv(uint divisor, uint dividend);
ulonglong __rt_sdiv(int divisor, int dividend);
/* 64-bit division: dividend first; the quotient in r0:r1 (the remainder in r2:r3 is
 * what __rt_srem64by64 and __rt_urem64by64 return). */
longlong __rt_sdiv64by64(longlong dividend, longlong divisor);
ulonglong __rt_udiv64by64(ulonglong dividend, ulonglong divisor);
longlong __rt_srem64by64(longlong dividend, longlong divisor);
ulonglong __rt_urem64by64(ulonglong dividend, ulonglong divisor);
longlong __rt_srsh(longlong value, int shift);
double __i64tod(longlong value);
double __u64tod(ulonglong value);
uint __security_gen_cookie2(void);
int _purecall(void);
int __C_specific_handler(void *record, void *frame, void *context, void *dispatcher);  /* SEH; never called directly */

/* ---- C runtime ---- */
float sqrtf(float x);
float fabsf(float x);
float fmodf(float x, float y);

/* ---- kernel and core (coredll) ---- */
void *HeapAlloc(void *heap, uint flags, uint bytes);
void *HeapReAlloc(void *heap, uint flags, void *mem, uint bytes);
uint HeapSize(void *heap, uint flags, void *mem);
int InterlockedIncrement(int *addend);
int InterlockedDecrement(int *addend);
uint TlsCall(uint function, uint index);                 /* TlsAlloc/TlsFree */
int EventModify(void *event, uint function);              /* SetEvent/ResetEvent/PulseEvent */
void *GetProcAddressW(void *module, wchar16 *name);
int CeSetThreadPriority(void *thread, int priority);
uint __GetUserKData(uint offset);
int KernelIoControl(uint code, void *in, uint inSize, void *out, uint outSize, uint *returned);
int SetUserDefaultLCID(uint locale);
void NKDbgPrintfW(wchar16 *format, ...);
void *CreateMsgQueue(wchar16 *name, void *options);
void *OpenMsgQueue(void *sourceProcess, void *queue, void *options);
int ReadMsgQueue(void *queue, void *buffer, uint size, uint *read, uint timeout, uint *flags);
int WriteMsgQueue(void *queue, void *buffer, uint size, uint timeout, uint flags);
int CloseMsgQueue(void *queue);
int GetMsgQueueInfo(void *queue, void *info);
/* A service's view of its caller (WinCE 6 kernel marshalling, HRESULTs) */
int CeOpenCallerBuffer(void **dest, void *src, uint size, uint descriptor, int duplicate);
int CeCloseCallerBuffer(void *dest, void *src, uint size, uint descriptor);
int CeAllocAsynchronousBuffer(void **dest, void *src, uint size, uint descriptor);
int CeFreeAsynchronousBuffer(void *dest, void *src, uint size, uint descriptor);
void *GetCallerProcess(void);
uint GetCallerVMProcessId(void);
void *RequestDeviceNotifications(void *deviceClass, void *queue, int all);
int StopDeviceNotifications(void *notifications);
uint GetSystemPowerStatusEx2(void *status, uint length, int update);
uint GetDevicePower(void *device, uint flags, int *state);
void *SetPowerRequirement(void *device, int state, uint deviceFlags, void *systemState, uint stateFlags);
uint ReleasePowerRequirement(void *request);

/* ---- storage manager ---- */
void *OpenStore(wchar16 *device);
void *OpenPartition(void *store, wchar16 *partition);
int MountPartition(void *partition);
int DismountPartition(void *partition);
void *FindFirstPartition(void *store, void *info);
int FindNextPartition(void *search, void *info);
int FindClosePartition(void *search);
void *FindFirstStore(void *info);
int FindNextStore(void *search, void *info);
int FindCloseStore(void *search);
uint FormatVolumeEx(void *volume, void *params);

/* ---- URL cache (wininet) ---- */
void *FindFirstUrlCacheEntryW(wchar16 *pattern, void *info, uint *size);
int FindNextUrlCacheEntryW(void *search, void *info, uint *size);
int DeleteUrlCacheEntryW(wchar16 *url);
int FindCloseUrlCache(void *search);

/* ---- GDI ---- */
int GetCharABCWidths(void *dc, uint first, uint last, void *widths);

/* ---- EGL 1.x (pointers are EGLDisplay, EGLConfig, EGLSurface, EGLContext) ---- */
void *eglGetDisplay(void *nativeDisplay);
uint eglInitialize(void *display, int *major, int *minor);
uint eglTerminate(void *display);
uint eglBindAPI(uint api);
uint eglChooseConfig(void *display, int *attribs, void **configs, int size, int *count);
void *eglCreateWindowSurface(void *display, void *config, void *window, int *attribs);
void *eglCreateContext(void *display, void *config, void *share, int *attribs);
uint eglDestroySurface(void *display, void *surface);
uint eglDestroyContext(void *display, void *context);
uint eglMakeCurrent(void *display, void *draw, void *read, void *context);
uint eglSwapBuffers(void *display, void *surface);
uint eglReleaseThread(void);
int eglGetError(void);

/* ---- OpenGL ES 2.0 ---- */
void glAttachShader(uint program, uint shader);
void glBindAttribLocation(uint program, uint index, char *name);
void glBindFramebuffer(uint target, uint framebuffer);
void glBindTexture(uint target, uint texture);
void glBlendColor(float red, float green, float blue, float alpha);
void glBlendFunc(uint sfactor, uint dfactor);
uint glCheckFramebufferStatus(uint target);
void glClear(uint mask);
void glClearColor(float red, float green, float blue, float alpha);
void glColorMask(uchar red, uchar green, uchar blue, uchar alpha);
uint glCreateProgram(void);
uint glCreateShader(uint type);
void glDeleteFramebuffers(int n, uint *framebuffers);
void glDeleteProgram(uint program);
void glDeleteShader(uint shader);
void glDeleteTextures(int n, uint *textures);
void glDepthMask(uchar flag);
void glDepthRangef(float zNear, float zFar);
void glDisable(uint cap);
void glDisableVertexAttribArray(uint index);
void glDrawArrays(uint mode, int first, int count);
void glDrawElements(uint mode, int count, uint type, void *indices);
void glEnable(uint cap);
void glEnableVertexAttribArray(uint index);
void glFinish(void);
void glFramebufferTexture2D(uint target, uint attachment, uint textarget, uint texture, int level);
void glGenFramebuffers(int n, uint *framebuffers);
void glGenTextures(int n, uint *textures);
void glGetProgramiv(uint program, uint pname, int *params);
int glGetUniformLocation(uint program, char *name);
void glLinkProgram(uint program);
void glPixelStorei(uint pname, int param);
void glReadPixels(int x, int y, int width, int height, uint format, uint type, void *pixels);
void glScissor(int x, int y, int width, int height);
void glShaderBinary(int n, uint *shaders, uint binaryformat, void *binary, int length);
void glStencilMask(uint mask);
void glTexImage2D(uint target, int level, int internalformat, int width, int height, int border, uint format, uint type, void *pixels);
void glTexParameteri(uint target, uint pname, int param);
void glTexSubImage2D(uint target, int level, int xoffset, int yoffset, int width, int height, uint format, uint type, void *pixels);
void glUniform1fv(int location, int count, float *v);
void glUniform1i(int location, int x);
void glUniform1iv(int location, int count, int *v);
void glUniform2f(int location, float x, float y);
void glUniform2fv(int location, int count, float *v);
void glUniform3fv(int location, int count, float *v);
void glUniform4f(int location, float x, float y, float z, float w);
void glUniform4fv(int location, int count, float *v);
void glUniformMatrix4fv(int location, int count, uchar transpose, float *value);
void glUseProgram(uint program);
void glVertexAttribPointer(uint index, int size, uint type, uchar normalized, int stride, void *ptr);
void glViewport(int x, int y, int width, int height);
