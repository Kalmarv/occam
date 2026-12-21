extern "C" __global__ void spill32(const float* a, float* d, int n, int steps) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    float acc[32];
#pragma unroll
    for (int k = 0; k < 32; ++k) acc[k] = a[i + k];
    for (int s = 0; s < steps; ++s) {
#pragma unroll
        for (int k = 0; k < 32; ++k) acc[k] = acc[k] * acc[(k + 7) & 31] + acc[(k + 13) & 31];
    }
    float r = 0.f;
#pragma unroll
    for (int k = 0; k < 32; ++k) r += acc[k] * (float)k;
    d[i] = r;
}
extern "C" __global__ void local_array(const int* a, int* d, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    int arr[64];
#pragma unroll 4
    for (int k = 0; k < 64; ++k) arr[k] = a[k] + i;
    d[i] = arr[a[i] & 63];
}
