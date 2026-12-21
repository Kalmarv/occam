#include <cuda_fp16.h>
// Elementwise: bounds exit, descriptor spine, scoreboard grouping, FFMA fusion, HFMA2 constants.
extern "C" __global__ void fma3(const float* a, const float* b, const float* c, float* d, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    d[i] = a[i] * b[i] + c[i];
}
extern "C" __global__ void fixed_loop(const float* a, float* d, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    float x = a[i];
#pragma unroll
    for (int k = 0; k < 8; ++k) x = x * 1.001f + 0.5f;
    d[i] = x;
}
extern "C" __global__ void vec4(const float4* a, float4* d, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    float4 v = a[i];
    v.x += 1.f; v.y += 2.f; v.z += 3.f; v.w += 4.f;
    d[i] = v;
}
extern "C" __global__ void dyn_loop(const float* __restrict__ a, float* d, int n, int m) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    float s = 0.f;
#pragma unroll 1
    for (int k = 0; k < m; ++k) { s += __ldg(&a[i + k]); if (s > 100.f) break; }
    d[i] = s;
}
extern "C" __global__ void smem_stage(const float* a, float* d) {
    __shared__ float s[256];
    __shared__ float t[256];
    int tid = threadIdx.x;
    s[tid] = a[blockIdx.x * 256 + tid];
    t[tid] = a[blockIdx.x * 256 + tid] * 2.f;
    __syncthreads();
    d[blockIdx.x * 256 + tid] = s[255 - tid] + t[(tid + 1) & 255];
}
extern "C" __global__ void warp_reduce(const float* a, const int* b, float* d, int* e, unsigned* f, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    float v = 0.f; int w = 0;
    if (i < n) { v = a[i]; w = b[i]; }
    for (int o = 16; o > 0; o >>= 1) v += __shfl_xor_sync(0xffffffff, v, o);
    int r = __reduce_add_sync(0xffffffff, w);
    unsigned bal = __ballot_sync(0xffffffff, v > 1.f);
    unsigned mt = __match_any_sync(0xffffffff, w);
    float up = __shfl_up_sync(0xffffffff, v, 4);
    float dn = __shfl_down_sync(0xffffffff, v, 4);
    float bc = __shfl_sync(0xffffffff, v, 0);
    if ((threadIdx.x & 31) == 0) { d[i >> 5] = v + up + dn + bc; e[i >> 5] = r; f[i >> 5] = bal ^ mt; }
}
extern "C" __global__ void math_slow(const float* a, const unsigned long long* b, float* d, unsigned long long* e, double* g, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    float x = a[i];
    d[i] = sinf(x) + expf(x) + __log2f(x) + rsqrtf(x) + sqrtf(x) + __fdividef(x, x + 1.f);
    e[i] = b[i] / (b[i ^ 1] + 3);
    g[i] = (double)x * 1.000001;
}
extern "C" __global__ void atomics_trap(const float* a, float* d, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    float v = a[i];
    if (v < -1e30f) __trap();
    atomicAdd(d, v);
}
template <int N, int M>
__global__ void tmpl(float* d) {
    float s = d[threadIdx.x];
#pragma unroll
    for (int i = 0; i < N; ++i)
#pragma unroll
        for (int j = 0; j < M; ++j) s = s * 1.5f + (float)(i * j);
    d[threadIdx.x] = s;
}
template __global__ void tmpl<4, 2>(float*);
template __global__ void tmpl<8, 2>(float*);
__device__ __noinline__ float helper(float a, float b) { return a * b + sinf(a); }
extern "C" __global__ void divergent_call(const float* a, float* d, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    float v = a[i];
    if (threadIdx.x & 1) v = helper(v, a[i + 1]);
    d[i] = v;
}

struct __align__(32) f8 { float v[8]; };
extern "C" __global__ void wide(const f8* a, f8* d, const float2* b, float2* e, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    f8 x = a[i];
#pragma unroll
    for (int k = 0; k < 8; ++k) x.v[k] *= 2.f;
    d[i] = x;
    float2 y = b[i]; y.x += y.y; e[i] = y;
}
