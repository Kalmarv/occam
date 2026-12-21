#include <cuda_pipeline.h>
extern "C" __global__ void hmma_chain(const unsigned* a, const unsigned* b, float* d, int steps) {
    unsigned a0 = a[threadIdx.x], a1 = a[threadIdx.x + 32], a2 = a[threadIdx.x + 64], a3 = a[threadIdx.x + 96];
    unsigned b0 = b[threadIdx.x], b1 = b[threadIdx.x + 32];
    float c0 = 0, c1 = 0, c2 = 0, c3 = 0;
#pragma unroll
    for (int k = 0; k < 4; ++k)
        asm volatile("mma.sync.aligned.m16n8k16.row.col.f32.f16.f16.f32 {%0,%1,%2,%3}, {%4,%5,%6,%7}, {%8,%9}, {%0,%1,%2,%3};"
                     : "+f"(c0), "+f"(c1), "+f"(c2), "+f"(c3) : "r"(a0), "r"(a1), "r"(a2), "r"(a3), "r"(b0), "r"(b1));
    d[threadIdx.x * 4 + 0] = c0; d[threadIdx.x * 4 + 1] = c1; d[threadIdx.x * 4 + 2] = c2; d[threadIdx.x * 4 + 3] = c3;
}
extern "C" __global__ void async_ldsm_hmma_stsm(const int4* g, float* out) {
    __shared__ __align__(128) int4 sm[2][256];
    __shared__ __align__(128) unsigned short st[1024];
    int tid = threadIdx.x;
    __pipeline_memcpy_async(&sm[0][tid], &g[tid], 16);
    __pipeline_commit();
    __pipeline_memcpy_async(&sm[1][tid], &g[256 + tid], 16);
    __pipeline_commit();
    __pipeline_wait_prior(1);
    __syncthreads();
    unsigned a0, a1, a2, a3, b0, b1;
    unsigned sa = (unsigned)__cvta_generic_to_shared(&sm[0][(tid & 15) * 2]);
    unsigned sb = (unsigned)__cvta_generic_to_shared(&sm[0][64 + (tid & 15)]);
    asm volatile("ldmatrix.sync.aligned.m8n8.x4.shared.b16 {%0,%1,%2,%3}, [%4];" : "=r"(a0), "=r"(a1), "=r"(a2), "=r"(a3) : "r"(sa));
    asm volatile("ldmatrix.sync.aligned.m8n8.x2.shared.b16 {%0,%1}, [%2];" : "=r"(b0), "=r"(b1) : "r"(sb));
    float c0 = 0, c1 = 0, c2 = 0, c3 = 0;
    asm volatile("mma.sync.aligned.m16n8k16.row.col.f32.f16.f16.f32 {%0,%1,%2,%3}, {%4,%5,%6,%7}, {%8,%9}, {%0,%1,%2,%3};"
                 : "+f"(c0), "+f"(c1), "+f"(c2), "+f"(c3) : "r"(a0), "r"(a1), "r"(a2), "r"(a3), "r"(b0), "r"(b1));
    __pipeline_wait_prior(0);
    unsigned p0, p1;
    asm("cvt.rn.f16x2.f32 %0, %1, %2;" : "=r"(p0) : "f"(c1), "f"(c0));
    asm("cvt.rn.f16x2.f32 %0, %1, %2;" : "=r"(p1) : "f"(c3), "f"(c2));
    unsigned ss = (unsigned)__cvta_generic_to_shared(&st[(tid & 15) * 8]);
    asm volatile("stmatrix.sync.aligned.m8n8.x2.shared.b16 [%0], {%1,%2};" :: "r"(ss), "r"(p0), "r"(p1));
    __syncthreads();
    out[blockIdx.x * 256 + tid] = (float)st[tid] + __int_as_float(sm[1][tid].x);
}
extern "C" __global__ void qmma_chain(const unsigned* a, const unsigned* b, float* d) {
    unsigned a0 = __ldg(&a[threadIdx.x]), a1 = __ldg(&a[threadIdx.x + 32]), a2 = __ldg(&a[threadIdx.x + 64]), a3 = __ldg(&a[threadIdx.x + 96]);
    unsigned b0 = __ldg(&b[threadIdx.x]), b1 = __ldg(&b[threadIdx.x + 32]);
    float c0 = 0, c1 = 0, c2 = 0, c3 = 0;
#pragma unroll
    for (int k = 0; k < 2; ++k)
        asm volatile("mma.sync.aligned.m16n8k32.row.col.kind::f8f6f4.f32.e4m3.e4m3.f32 {%0,%1,%2,%3}, {%4,%5,%6,%7}, {%8,%9}, {%0,%1,%2,%3};"
                     : "+f"(c0), "+f"(c1), "+f"(c2), "+f"(c3) : "r"(a0), "r"(a1), "r"(a2), "r"(a3), "r"(b0), "r"(b1));
    asm volatile("mma.sync.aligned.m16n8k32.row.col.kind::f8f6f4.f32.e2m1.e2m1.f32 {%0,%1,%2,%3}, {%4,%5,%6,%7}, {%8,%9}, {%0,%1,%2,%3};"
                 : "+f"(c0), "+f"(c1), "+f"(c2), "+f"(c3) : "r"(a0), "r"(a1), "r"(a2), "r"(a3), "r"(b0), "r"(b1));
    d[threadIdx.x * 4 + 0] = c0; d[threadIdx.x * 4 + 1] = c1; d[threadIdx.x * 4 + 2] = c2; d[threadIdx.x * 4 + 3] = c3;
}
extern "C" __global__ void omma_sparse(const unsigned* a, const unsigned* b, const unsigned* meta, float* d) {
    unsigned a0 = a[threadIdx.x], a1 = a[threadIdx.x + 32], a2 = a[threadIdx.x + 64], a3 = a[threadIdx.x + 96];
    unsigned b0 = b[threadIdx.x], b1 = b[threadIdx.x + 32], b2 = b[threadIdx.x + 64], b3 = b[threadIdx.x + 96];
    unsigned sfa = meta[0], sfb = meta[1], md = __ldg(&meta[2 + threadIdx.x]);
    float c0 = 0, c1 = 0, c2 = 0, c3 = 0;
    unsigned short bid = 0, tid = 0;
    asm volatile("mma.sync.aligned.m16n8k64.row.col.kind::mxf4nvf4.block_scale.scale_vec::4X.f32.e2m1.e2m1.f32.ue4m3 {%0,%1,%2,%3}, {%4,%5,%6,%7}, {%8,%9}, {%0,%1,%2,%3}, {%10}, {%12,%13}, {%11}, {%12,%13};"
                 : "+f"(c0), "+f"(c1), "+f"(c2), "+f"(c3) : "r"(a0), "r"(a1), "r"(a2), "r"(a3), "r"(b0), "r"(b1), "r"(sfa), "r"(sfb), "h"(bid), "h"(tid));
    asm volatile("mma.sp::ordered_metadata.sync.aligned.m16n8k64.row.col.kind::f8f6f4.f32.e4m3.e4m3.f32 {%0,%1,%2,%3}, {%4,%5,%6,%7}, {%8,%9,%10,%11}, {%0,%1,%2,%3}, %12, 0x0;"
                 : "+f"(c0), "+f"(c1), "+f"(c2), "+f"(c3) : "r"(a0), "r"(a1), "r"(a2), "r"(a3), "r"(b0), "r"(b1), "r"(b2), "r"(b3), "r"(md));
    d[threadIdx.x * 4 + 0] = c0; d[threadIdx.x * 4 + 1] = c1; d[threadIdx.x * 4 + 2] = c2; d[threadIdx.x * 4 + 3] = c3;
}
