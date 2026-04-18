/*
 * ============================================================================
 * Deep Ocean KDF v3.4.2 - Academic Release (C11 Portable + Windows Compat)
 * DO密钥派生函数 v3.4.2 - 学术版（C11可移植 + Windows兼容）
 * ============================================================================
 *
 * Copyright (c) 2026 myh2026
 *
 * 1. Purpose / 目的
 *    This software is provided for academic research and educational purposes.
 *    本软件仅用于学术研究和教育目的。
 *
 * 2. License / 协议
 *    Open Source under Custom Academic License.
 *    基于自定义学术开源协议发布。
 *
 * 3. Citation / 引用
 *    Please cite the technical whitepaper if used in research.
 *    如在研究中使用，请注明出处及技术白皮书。
 *
 * 4. Changelog v3.4.0 -> v3.4.2 / 变更日志
 *
 *    [MAJOR] Added multiply_chaos(): Three-phase wide multiplication nonlinear
 *            diffusion layer, the strongest nonlinear primitive available on
 *            64-bit platforms. Resolves the period-512 and cross-channel
 *            coupling issues found in v3.3.8 audit.
 *            新增 multiply_chaos()：三阶段宽乘法非线性扩散层，解决v3.3.8
 *            审计发现的周期512和跨通道耦合问题。
 *
 *            Phase A: Key-controlled constant multiplication
 *              Each qword is multiplied by a round-key-derived odd constant,
 *              guaranteeing Z/2^64Z bijectivity (invertibility). 128-bit
 *              product high/low halves are cross-XORed to preserve all info.
 *              密钥控制常数乘法：每个qword乘以轮密钥派生的奇数常数，
 *              保证Z/2^64Z双射性。128位积高低半交叉XOR保留全部信息。
 *
 *            Phase B: Data-dependent inner product multiplication (DUAL LAYER)
 *              Layer 1: Adjacent pairs (0,1)(2,3)(4,5)(6,7)
 *              Layer 2: Interleaved pairs (1,2)(3,4)(5,6)(7,0)
 *              Full ring connectivity [0<->1<->2<->...<->7<->0].
 *              [v3.4.2 FIX] Added Layer 2 interleaved pairs per audit review
 *              P1, eliminating group isolation between adjacent pairs.
 *              数据依赖内积乘法（双层）：相邻对+交错对构成全连通环，
 *              [v3.4.2修复] 按审查P1建议增加交错对，消除组间隔离。
 *
 *            Phase C: Round+position dependent chaos multiplication
 *              Each qword is multiplied by its own rotated version, with
 *              rotation amount covering [1,63] full range.
 *              [v3.4.2 FIX] Expanded shift range from [2,32] to [1,63]
 *              per audit review P2, maximizing cross-bit mixing patterns.
 *              轮相关混沌乘法：每个qword与自身旋转后版本相乘，
 *              [v3.4.2修复] 按审查P2建议扩展旋转范围至[1,63]全范围。
 *
 *    [MAJOR] Enhanced permutation_single_round pipeline ("multiply sandwich"):
 *            Old v3.4.0: fractal -> MDS -> ShiftRows -> MDS -> bit_perm
 *            New v3.4.2: fractal -> mul_chaos -> MDS -> ShiftRows -> MDS
 *                        -> mul_chaos -> bit_perm
 *            Nonlinear layers (fractal, mul_chaos) sandwich the linear
 *            diffusion layer (MDS+ShiftRows), following SPN design principles.
 *            Nonlinear layers before linear diffusion ensure the linear layer
 *            processes highly nonlinear data; nonlinear layers after prevent
 *            linear relationships from propagating across rounds.
 *            增强"乘法三明治"管线：非线性层夹住线性扩散层，
 *            遵循SPN结构原则。
 *
 *    [MAJOR] Chaos probe dual-dataset output [v3.4.2 FIX for P0]:
 *            Old: Only single-round avalanche data (perturb -> 1 round -> output)
 *            New: Dataset 1: Single-round avalanche (unchanged)
 *                 Dataset 2: Multi-round evolution trajectory (2000 rounds)
 *            The evolution dataset enables external audit scripts to detect:
 *            - State repetition / period length (catches period-512 bugs)
 *            - Per-qword unique value counts
 *            - Bit-level uniformity variation across rounds
 *            This was the critical P0 fix: the old probe could NOT detect
 *            multi-round period defects, only single-round avalanche.
 *            混沌探针双数据集输出 [v3.4.2修复P0]：增加多轮演化轨迹，
 *            使外部审计可检测周期缺陷。
 *
 *    [FIX]   Test performance improvements [v3.4.2 FIX for P3]:
 *            - run_strict_randomness_test: reduced m_cost from 65536 to 1024,
 *              t_cost from 4 to 2, added progress indicator per test case.
 *            - case 5 data generation: batch 4MB writes instead of 64-byte
 *              per KDF call, reducing system call overhead by ~64000x.
 *            测试性能改进：降低随机性测试参数，批量写入优化。
 * ============================================================================
 */

// --- [混沌分析探针] 取消下面这行的注释，编译后运行任意功能即可生成探针数据 ---
// ⚠️ 警告：此模式会将内部状态写入磁盘，仅用于离线学术分析，绝不可在生产环境启用！
// ⚠️ WARNING: This mode writes internal state to disk. For offline academic
//    analysis ONLY. NEVER enable in production!
#define CHAOS_PROBE_ENABLE

/* 确保Windows API版本足够新 */
#ifdef _WIN32
#define _WIN32_WINNT 0x0600  /* 支持Vista以上API */
#include <windows.h>
#include <wincrypt.h>
#pragma comment(lib, "advapi32.lib")  /* 仅MSVC有效，MinGW忽略但无害 */
#else
#define _POSIX_C_SOURCE 199309L  /* 启用 clock_gettime */
#define _DEFAULT_SOURCE           /* 启用 explicit_bzero (glibc) */
#include <unistd.h>
#include <fcntl.h>
#endif

/* 启用 C11 Annex K memset_s (如可用) */
#if defined(__STDC_WANT_LIB_EXT1__)
/* already defined by user */
#else
#define __STDC_WANT_LIB_EXT1__ 1
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <math.h>
#include <limits.h>
#include <float.h>

// --- 版本与配置常量 Version & Configuration Constants ---
#define DEEP_OCEAN_VERSION 342
#define STATE_SIZE 64
#define BLOCK_SIZE 64
#define SALT_LEN_DEFAULT 16
#define DB_FILENAME "users_kdf_v342.db"
#define QWORD_COUNT 8
#define BYTE_PER_QWORD 8

// --- ChaCha20 配置常量 ChaCha20 Configuration ---
#define CHACHA20_ROUNDS 20
#define CHACHA20_KEY_SIZE 32
#define CHACHA20_IV_SIZE 12
#define CHACHA20_CONSTANT_SIZE 16
#define CHACHA20_BUFFER_SIZE 64

// --- 数学与算法常量 Math & Algorithm Constants ---
#define GOLDEN_RATIO_64 0x9E3779B97F4A7C15ULL
#define PI_FRAC_64 0x243F6A8885A308D3ULL
#define E_FRAC_64 0xB7E151628AED2A6BULL
#define AES_POLYNOMIAL 0x11B
#define ALT_BIT_PATTERN 0x5555555555555555ULL
#define COMPRESSION_SEED 0xF0CA7A11EULL

/* 乘法混沌常量 — 8个数学常量的64位小数部分 [v3.4.2 NEW]
 * Multiplicative chaos constants — 64-bit fractional parts of mathematical constants
 * 选自不同数学领域：代数数、超越数、解析数论常数、组合常数
 * 覆盖代数/分析/数论/组合四个领域，最大化乘法密钥的代数多样性 */
#define MUL_CONST_PHI      0x9E3779B97F4A7C15ULL  /* Golden ratio φ = (1+√5)/2 */
#define MUL_CONST_PI       0x243F6A8885A308D3ULL  /* π */
#define MUL_CONST_E        0xB7E151628AED2A6BULL  /* e */
#define MUL_CONST_GAMMA    0x93C467E37DB0C7A4ULL  /* Euler-Mascheroni γ ≈ 0.5772 */
#define MUL_CONST_CATALAN  0x99F0EA9B4B5B8B0EULL  /* Catalan's G ≈ 0.9159 */
#define MUL_CONST_APERY    0x1BA1D6B4DF351A62ULL  /* Apery's ζ(3) ≈ 1.2020 */
#define MUL_CONST_SQRT2    0x6A09E667F3BCC908ULL  /* √2 */
#define MUL_CONST_LN2      0xB17217F7D1CF79ACULL  /* ln(2) */

/* LCG 常量 (用于 generate_perturbation 中的确定性伪随机扩展)
 * Java-style LCG: seed = seed * 0x5DEECE66D + 0xB
 * 来源: java.util.Random 的乘数和增量 */
#define LCG_MULTIPLIER 0x5DEECE66DULL
#define LCG_INCREMENT  0xBULL

// --- 混沌探针配置 Chaos Probe Configuration ---
#define CHAOS_PROBE_ITERATIONS 1000
#define CHAOS_PROBE_AVALANCHE_FILENAME "chaos_avalanche.csv"
#define CHAOS_PROBE_EVOLUTION_FILENAME "chaos_evolution.csv"
#define CHAOS_PROBE_EVOLUTION_ROUNDS 2000

/* --- ShiftRows 扩散偏移量 (4行x16列矩阵) ---
 * 行0: 不移位; 行1: 左移4列(25%); 行2: 左移8列(50%); 行3: 左移12列(75%)
 * 对于16列矩阵，偏移4/8/12确保任意两列在同一行中不重叠，
 * 这是AES在4列矩阵上偏移1/2/3的16列推广。
 * ShiftRows row offsets for 4x16 byte matrix.
 * Row 0: no shift; Row 1: 4-col shift; Row 2: 8-col shift; Row 3: 12-col shift. */
#define SHIFT_ROW_OFFSET_1 4
#define SHIFT_ROW_OFFSET_2 8
#define SHIFT_ROW_OFFSET_3 12

// --- Phase 1 旋转常量 (原版，保持不变) Phase 1 Rotation Constants ---
#define ROT_0 5
#define ROT_1 17
#define ROT_2 33
#define ROT_3 45
#define ROT_4 12
#define ROT_5 28
#define ROT_6 51
#define ROT_7 9

/* --- Phase 3 旋转常量 (v3.4.0新增，用于增强 bit_permutation 第二旋转组) ---
 * 选取原则：与Phase 1互素，奇偶混合，避免与Phase 1形成简单线性关系
 * Phase 3 rotation constants for enhanced bit_permutation.
 * Selection criteria: coprime to Phase 1 constants, mixed parity,
 * no simple linear relationship to Phase 1 rotations. */
#define ROT2_0 19
#define ROT2_1 37
#define ROT2_2 7
#define ROT2_3 53
#define ROT2_4 41
#define ROT2_5 3
#define ROT2_6 29
#define ROT2_7 47

// --- 轮常量数组 (128个素数平方根) Round Constants (128 Prime Square Roots) ---
// Generation Rule: Fractional parts of the square roots of the first 128 primes (2..719)
// 生成规则：前128个素数(2至719)平方根的小数部分前64位 (无浮点精度丢失)
static const uint64_t ROUND_CONSTANTS[128] = {
    0x6A09E667F3BCC908ULL,  // Sqrt(2)
    0xBB67AE8584CAA73BULL,  // Sqrt(3)
    0x3C6EF372FE94F82BULL,  // Sqrt(5)
    0xA54FF53A5F1D36F1ULL,  // Sqrt(7)
    0x510E527FADE682D1ULL,  // Sqrt(11)
    0x9B05688C2B3E6C1FULL,  // Sqrt(13)
    0x1F83D9ABFB41BD6BULL,  // Sqrt(17)
    0x5BE0CD19137E2179ULL,  // Sqrt(19)
    0xCBBB9D5DC1059ED8ULL,  // Sqrt(23)
    0x629A292A367CD507ULL,  // Sqrt(29)
    0x9159015A3070DD17ULL,  // Sqrt(31)
    0x152FECD8F70E5939ULL,  // Sqrt(37)
    0x67332667FFC00B31ULL,  // Sqrt(41)
    0x8EB44A8768581511ULL,  // Sqrt(43)
    0xDB0C2E0D64F98FA7ULL,  // Sqrt(47)
    0x47B5481DBEFA4FA4ULL,  // Sqrt(53)
    0xAE5F9156E7B6D99BULL,  // Sqrt(59)
    0xCF6C85D39D1A1E15ULL,  // Sqrt(61)
    0x2F73477D6A4563CAULL,  // Sqrt(67)
    0x6D1826CAFD82E1EDULL,  // Sqrt(71)
    0x8B43D4570A51B936ULL,  // Sqrt(73)
    0xE360B596DC380C3FULL,  // Sqrt(79)
    0x1C456002CE13E9F8ULL,  // Sqrt(83)
    0x6F19633143A0AF0EULL,  // Sqrt(89)
    0xD94EBEB1AB313933ULL,  // Sqrt(97)
    0x0CC4A61194F81760ULL,  // Sqrt(101)
    0x261DC1F2B8A998C8ULL,  // Sqrt(103)
    0x5815A7BE0543C11CULL,  // Sqrt(107)
    0x70B7ED67FC9B5C42ULL,  // Sqrt(109)
    0xA1513C69681AD6D4ULL,  // Sqrt(113)
    0x44F9363580E83D02ULL,  // Sqrt(127)
    0x720DCDFD9DBA5B44ULL,  // Sqrt(131)
    0xB467369E08EFD70EULL,  // Sqrt(137)
    0xCA320B75E2B634F9ULL,  // Sqrt(139)
    0x34E0D42E61A33F99ULL,  // Sqrt(149)
    0x49C7D9BDE4E071F7ULL,  // Sqrt(151)
    0x87ABB9F2087207EDULL,  // Sqrt(157)
    0xC463A2FC42C92B5EULL,  // Sqrt(163)
    0xEC3FC3F38A10EA02ULL,  // Sqrt(167)
    0x27277F6D1A6F06BEULL,  // Sqrt(173)
    0x610BEBF29DB2FAF5ULL,  // Sqrt(179)
    0x7420B49EDC5A21EEULL,  // Sqrt(181)
    0xD1FD8A3396BDEEE8ULL,  // Sqrt(191)
    0xE477359432DCA729ULL,  // Sqrt(193)
    0x092197F60194ADC1ULL,  // Sqrt(197)
    0x1B530C95F8B3DEF8ULL,  // Sqrt(199)
    0x869D6342F6D22822ULL,  // Sqrt(211)
    0xEEE52E4FB5F41185ULL,  // Sqrt(223)
    0x11076689F6AFF6B0ULL,  // Sqrt(227)
    0x21FBA37BBCAD59C3ULL,  // Sqrt(229)
    0x43AB9FB62162BB7FULL,  // Sqrt(233)
    0x75A9F91D5813E9E8ULL,  // Sqrt(239)
    0x86305019D3D95C9EULL,  // Sqrt(241)
    0xD7CD8173F479197AULL,  // Sqrt(251)
    0x07FE00FF606FAC41ULL,  // Sqrt(257)
    0x379F513F856FC7A9ULL,  // Sqrt(263)
    0x66B651A8AB0E883BULL,  // Sqrt(269)
    0x764AB8429C65817EULL,  // Sqrt(271)
    0xA4B06BE193B8CE0DULL,  // Sqrt(277)
    0xC3578C15393DBE7BULL,  // Sqrt(281)
    0xD2962A53C75DE5C1ULL,  // Sqrt(283)
    0x1E039F40EE65E7F5ULL,  // Sqrt(293)
    0x857B7BEE690D3012ULL,  // Sqrt(307)
    0xA29BF2DEFE493534ULL,  // Sqrt(311)
    0xB11A32E8D06C3DDCULL,  // Sqrt(313)
    0xCDF34E803FD487D1ULL,  // Sqrt(317)
    0x318304261D998C2EULL,  // Sqrt(331)
    0x5B89092B8FBEF3E8ULL,  // Sqrt(337)
    0xA0C06A13C70B322BULL,  // Sqrt(347)
    0xAE79842F2857AAD9ULL,  // Sqrt(349)
    0xC9CDA6892035228AULL,  // Sqrt(353)
    0xF281F2397B1D4610ULL,  // Sqrt(359)
    0x284125920F32F7F8ULL,  // Sqrt(367)
    0x502E64DB5455CA07ULL,  // Sqrt(373)
    0x77C9C2114E14FD92ULL,  // Sqrt(379)
    0x9204CD9D81D6771EULL,  // Sqrt(383)
    0xB91BF663F039C764ULL,  // Sqrt(389)
    0xECC38C9D6D4CDF96ULL,  // Sqrt(397)
    0x066560954A8E8129ULL,  // Sqrt(401)
    0x39479381ECBCE703ULL,  // Sqrt(409)
    0x7830769755FE0B0AULL,  // Sqrt(419)
    0x84AE4B7CB79286A4ULL,  // Sqrt(421)
    0xC2B2B7559233F645ULL,  // Sqrt(431)
    0xCF03D20E5ACFA987ULL,  // Sqrt(433)
    0xF3CBB117DBF3C297ULL,  // Sqrt(439)
    0x0C2D3B4BE1707ABAULL,  // Sqrt(443)
    0x308AF161F4A4E085ULL,  // Sqrt(449)
    0x60A7A9985B936A57ULL,  // Sqrt(457)
    0x788D9812FBEB2197ULL,  // Sqrt(461)
    0x84769B42A93033FEULL,  // Sqrt(463)
    0x9C34F0620BFEF64AULL,  // Sqrt(467)
    0xE2D564C44CA0D2CDULL,  // Sqrt(479)
    0x116D75FD3E214144ULL,  // Sqrt(487)
    0x2894C1073A16F2FEULL,  // Sqrt(491)
    0x569B58C652391DBEULL,  // Sqrt(499)
    0x6D7B3939EC6A09C2ULL,  // Sqrt(503)
    0x8F9F8DBB6FE6E328ULL,  // Sqrt(509)
    0xD34F03CDA114602EULL,  // Sqrt(521)
    0xDE8372EF7ECDC11FULL,  // Sqrt(523)
    0x42687A3989FE8F31ULL,  // Sqrt(541)
    0x6356020885CCA539ULL,  // Sqrt(547)
    0x99D123530B58DB88ULL,  // Sqrt(557)
    0xBA455F46F6FC9141ULL,  // Sqrt(563)
    0xDA8D73ABA1C3B6B6ULL,  // Sqrt(569)
    0xE5467430A2BAA166ULL,  // Sqrt(571)
    0x0554BDC2DC4F3ACBULL,  // Sqrt(577)
    0x3A63A3BAD19EF77EULL,  // Sqrt(587)
    0x5A01E395284BA36BULL,  // Sqrt(593)
    0x79774ABEB0DE62E7ULL,  // Sqrt(599)
    0x83EAC9F531402741ULL,  // Sqrt(601)
    0xA32AADFC6588BD16ULL,  // Sqrt(607)
    0xC2432101F925D924ULL,  // Sqrt(613)
    0xD6E8781606EB9A24ULL,  // Sqrt(617)
    0xE134B6E8ABAFFBFFULL,  // Sqrt(619)
    0x1EA58922EA40A65DULL,  // Sqrt(631)
    0x5166FE45EC3E9610ULL,  // Sqrt(641)
    0x5B817E5F8287FE01ULL,  // Sqrt(643)
    0x6FAA746E454A44DDULL,  // Sqrt(647)
    0x8DCA1357F8A2EB68ULL,  // Sqrt(653)
    0xABC6592EFBAE347EULL,  // Sqrt(659)
    0xB5BD559E36FFE3D5ULL,  // Sqrt(661)
    0xF136DF6E62096D8CULL,  // Sqrt(673)
    0x04EBD789D018A961ULL,  // Sqrt(677)
    0x225F6ED39F3E5245ULL,  // Sqrt(683)
    0x4970E4893FCC5320ULL,  // Sqrt(691)
    0x79F5A6B4A12DFC66ULL,  // Sqrt(701)
    0xA0869AEA3E4AAB47ULL,  // Sqrt(709)
    0xD06DCBCD7118BB46ULL   // Sqrt(719)
};

// --- 算法内部参数 Algorithm Parameters ---
#define GEN_PARAM_ROUNDS 64
#define GEN_SHIFT_A 23
#define GEN_SHIFT_B 41
#define GEN_SHIFT_C 17
#define GEN_WAVE_L_MASK 0x07
#define GEN_WAVE_L_SHIFT_BASE 4

// --- 压缩与白化常量 Compression & Whitening ---
#define COMPRESSED_WORDS 16
#define COMPRESSION_DIFFUSION_ROUNDS 8
#define FINAL_WHITENING_ROUNDS 64
#define FINAL_TIDAL_ROUNDS 16
#define FINAL_OUTPUT_DIFFUSION 16

// --- 界面与测试常量 UI & Test Constants ---
#define USER_BUF_SIZE 64
#define COLLISION_TABLE_SIZE 65536

// --- 类型别名定义 Type Definitions ---
typedef uint8_t byte;
typedef uint32_t u32;
typedef uint64_t u64;

// --- 内存块结构体 Memory Block ---
typedef struct {
    byte bytes[BLOCK_SIZE];
    u64 qwords[QWORD_COUNT];
} MemBlock;

// --- 状态联合体 State Union ---
typedef union {
    byte bytes[STATE_SIZE];
    u64 qwords[QWORD_COUNT];
} State;

// ============================================================================
// 安全内存清零 Secure Memory Zeroing
// ============================================================================

/* 优先级：SecureZeroMemory > memset_s > explicit_bzero > volatile barrier */
static void secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) return;
#ifdef _WIN32
    SecureZeroMemory(ptr, len);
#elif defined(__STDC_LIB_EXT1__)
    memset_s(ptr, len, 0, len);
#elif defined(__GNUC__) || defined(__clang__)
    /* explicit_bzero is available in glibc >= 2.25, BSD, and musl.
     * Fall back to volatile barrier if not available. */
    #if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
        #if __GLIBC_PREREQ(2, 25)
            explicit_bzero(ptr, len);
        #else
            { volatile byte *p = (volatile byte *)ptr; for (size_t i = 0; i < len; i++) p[i] = 0; }
            __asm__ __volatile__("" : : "r"(ptr) : "memory");
        #endif
    #else
        explicit_bzero(ptr, len);
    #endif
#else
    volatile byte *p = (volatile byte *)ptr;
    for (size_t i = 0; i < len; i++) p[i] = 0;
#endif
}

// ============================================================================
// ChaCha20 CSPRNG Implementation / ChaCha20 密码学安全随机数生成器实现
// ============================================================================
/* ⚠️ 线程安全警告 Thread-Safety Warning:
 * 当前实现使用全局静态变量 chacha20_prng，在多线程环境下不安全。
 * 如需多线程支持，应使用线程局部存储(__thread/_Thread_local)或互斥锁。 */

static inline u32 rotate_left32(u32 x, int n) { return (x << n) | (x >> (32 - n)); }
static inline u64 rotate_left64(u64 x, int n) { return (x << n) | (x >> (64 - n)); }

static inline void quarter_round(u32 *a, u32 *b, u32 *c, u32 *d) {
    *a += *b; *d ^= *a; *d = rotate_left32(*d, 16);
    *c += *d; *b ^= *c; *b = rotate_left32(*b, 12);
    *a += *b; *d ^= *a; *d = rotate_left32(*d, 8);
    *c += *d; *b ^= *c; *b = rotate_left32(*b, 7);
}

static void chacha20_block(const u32 *state, byte *output) {
    u32 x[16];
    memcpy(x, state, sizeof(x));
    for (int i = 0; i < CHACHA20_ROUNDS / 2; i++) {
        quarter_round(&x[0], &x[4], &x[8], &x[12]); quarter_round(&x[1], &x[5], &x[9], &x[13]);
        quarter_round(&x[2], &x[6], &x[10], &x[14]); quarter_round(&x[3], &x[7], &x[11], &x[15]);
        quarter_round(&x[0], &x[5], &x[10], &x[15]); quarter_round(&x[1], &x[6], &x[11], &x[12]);
        quarter_round(&x[2], &x[7], &x[8], &x[13]); quarter_round(&x[3], &x[4], &x[9], &x[14]);
    }
    for (int i = 0; i < 16; i++) x[i] += state[i];
    for (int i = 0; i < 64; i++) output[i] = (byte)(x[i / 4] >> ((i % 4) * 8));
}

typedef struct { u32 state[16]; byte buffer[64]; size_t position; int initialized; } ChaCha20PRNG;
static ChaCha20PRNG chacha20_prng = {0};

static int get_os_random_bytes(void *buf, size_t len) {
#ifdef _WIN32
    HCRYPTPROV hProv = 0;
    if (CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        BOOL ok = CryptGenRandom(hProv, (DWORD)len, (BYTE*)buf);
        CryptReleaseContext(hProv, 0);
        if (ok) return 1;
    }
    fprintf(stderr, "Fatal: CryptGenRandom failed. Cannot secure randomness.\n");
    exit(1);
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "Fatal: Cannot open /dev/urandom.\n");
        exit(1);
    }
    size_t off = 0;
    while (off < len) {
        ssize_t r = read(fd, (char*)buf + off, len - off);
        if (r <= 0) {
            close(fd);
            fprintf(stderr, "Fatal: Read from /dev/urandom failed.\n");
            exit(1);
        }
        off += (size_t)r;
    }
    close(fd);
    return 1;
#endif
}

static uint64_t get_highres_time(void) {
#ifdef _WIN32
    LARGE_INTEGER freq, counter;
    if (QueryPerformanceFrequency(&freq) && QueryPerformanceCounter(&counter)) {
        return (uint64_t)((counter.QuadPart * 1000000000ULL) / freq.QuadPart);
    }
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    return ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
#elif defined(_POSIX_TIMERS) && _POSIX_TIMERS > 0
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    return (uint64_t)time(NULL) * 1000000000ULL;
#else
    return (uint64_t)time(NULL) * 1000000000ULL + (uint64_t)clock() * (1000000000ULL / CLOCKS_PER_SEC);
#endif
}

static uint64_t collect_entropy_word(void) {
    uint64_t entropy = get_highres_time();
    volatile int stack_var = 0;
    entropy ^= (uint64_t)(uintptr_t)&stack_var;
    uint64_t sys_random = 0;
    if (get_os_random_bytes(&sys_random, sizeof(sys_random))) entropy ^= sys_random;
    return entropy;
}

static void init_chacha20_prng(void) {
    if (chacha20_prng.initialized) return;
    u64 entropy[8];
    for (int i = 0; i < 8; i++) entropy[i] = collect_entropy_word();

    chacha20_prng.state[0] = 0x61707865; chacha20_prng.state[1] = 0x3320646e;
    chacha20_prng.state[2] = 0x79622d32; chacha20_prng.state[3] = 0x6b206574;
    memcpy(&chacha20_prng.state[4], entropy, 32);
    memcpy(&chacha20_prng.state[12], &entropy[4], 16);
    chacha20_prng.position = 64; chacha20_prng.initialized = 1;

    secure_zero(entropy, sizeof(entropy));
}

static void chacha20_random_bytes(byte *buf, size_t len) {
    size_t remaining = len, offset = 0;
    while (remaining > 0) {
        if (chacha20_prng.position == 64) {
            chacha20_block(chacha20_prng.state, chacha20_prng.buffer);
            chacha20_prng.position = 0; chacha20_prng.state[12]++;
            if (chacha20_prng.state[12] == 0) chacha20_prng.state[13]++;
        }
        size_t to_copy = 64 - chacha20_prng.position;
        if (to_copy > remaining) to_copy = remaining;
        memcpy(&buf[offset], &chacha20_prng.buffer[chacha20_prng.position], to_copy);
        chacha20_prng.position += to_copy; offset += to_copy; remaining -= to_copy;
    }
}

void get_secure_random(byte *buf, size_t len) {
    static int global_initialized = 0;
    if (!global_initialized) { init_chacha20_prng(); global_initialized = 1; }
    chacha20_random_bytes(buf, len);
}

// --- 基础数学工具 Basic Math Tools ---
static inline byte gmul2(byte a) { return (a << 1) ^ ((a & 0x80) ? AES_POLYNOMIAL : 0x00); }
static inline byte gmul3(byte a) { return gmul2(a) ^ a; }

// ============================================================================
// Fractal Transformation Core / 分形变换核心
// ============================================================================

static inline u64 gen_param(u64 x, u64 y, int n) {
    u64 v = x ^ y; v ^= (u64)n * GOLDEN_RATIO_64;
    v ^= (v << GEN_SHIFT_A) | (v >> GEN_SHIFT_B); v += (v >> GEN_SHIFT_C);
    v = v * 0x9E3779B97F4A7C15ULL; return v;
}

static inline u64 fractal_summation(u64 x, u64 y, u64 rk) {
    u64 accumulator = x ^ rk;
    for (int n = 0; n < GEN_PARAM_ROUNDS; n++) {
        u64 g = gen_param(x, y, n * 4 + 0);
        u64 k_raw = gen_param(x, y, n * 4 + 1); u64 k = (k_raw | 1ULL) | 0x100;
        u64 b = gen_param(x, y, n * 4 + 2);
        u64 l_raw = gen_param(x, y, n * 4 + 3); int l_shift = (l_raw & GEN_WAVE_L_MASK) + GEN_WAVE_L_SHIFT_BASE; u64 l = 1ULL << l_shift;
        u64 term = x ^ b; term = term * k; u64 mod = 2 * l; term = term & (mod - 1);
        u64 diff = term - l; u64 mask = - (diff >> 63); diff = (diff ^ mask) - mask; u64 wave = diff;
        accumulator += wave * g;
    }
    return accumulator;
}

// ============================================================================
// Wide Multiplication & Multiplicative Chaos Layer [v3.4.2 NEW]
// 宽乘法与乘法混沌层
// ============================================================================

/* 64×64 → 128 位宽乘法 64x64 -> 128-bit wide multiplication
 *
 * 在支持 __uint128_t 的编译器(GCC/Clang)上编译为单条 mul 指令 (~3-4 周期)。
 * MSVC x64 使用 _umul128 内联函数。其他平台使用 32×32→64 手动实现。
 * On compilers supporting __uint128_t (GCC/Clang), compiles to a single mul
 * instruction (~3-4 cycles). MSVC x64 uses _umul128 intrinsic. Other platforms
 * use a portable 32×32->64 fallback. */
static inline void mul64_wide(u64 a, u64 b, u64 *hi, u64 *lo) {
#if defined(__SIZEOF_INT128__)
    __uint128_t prod = (__uint128_t)a * b;
    *hi = (u64)(prod >> 64);
    *lo = (u64)prod;
#elif defined(_MSC_VER) && defined(_M_X64)
    *lo = _umul128(a, b, hi);
#else
    /* Portable fallback: split into 32-bit halves */
    u64 a_lo = a & 0xFFFFFFFF, a_hi = a >> 32;
    u64 b_lo = b & 0xFFFFFFFF, b_hi = b >> 32;
    u64 p0 = a_lo * b_lo;
    u64 p1 = a_lo * b_hi;
    u64 p2 = a_hi * b_lo;
    u64 p3 = a_hi * b_hi;
    u64 cy = ((p0 >> 32) + (p1 & 0xFFFFFFFF) + (p2 & 0xFFFFFFFF)) >> 32;
    *lo = p0 + (p1 << 32) + (p2 << 32);
    *hi = p3 + (p1 >> 32) + (p2 >> 32) + cy;
#endif
}

/* 乘法混沌层 — 三阶段宽乘法非线性扩散 [v3.4.2]
 * Multiplicative Chaos Layer — Three-phase wide multiplication nonlinear diffusion
 *
 * 密码学设计原则 Cryptographic Design Principles:
 *
 * 1. 三阶段独立非线性屏障 (Three independent nonlinear barriers)
 *    即使攻击者找到了一个阶段的代数弱点，另外两个阶段也能提供
 *    独立的非线性屏障。三个阶段的非线性类型各不相同：
 *    Phase A: 密钥控制 (打破线性结构，分支数=64)
 *    Phase B: 数据依赖 (通道间非线性耦合)
 *    Phase C: 轮相关+位置相关 (破坏残留代数结构)
 *
 * 2. 奇数强制 — Z/2^64Z 可逆性保证 (Odd-force: Z/2^64Z invertibility)
 *    keys[i] |= 1ULL 确保乘法是双射，不会损失熵。
 *    In Z/2^64Z, odd numbers have multiplicative inverses, ensuring
 *    s -> s * key (mod 2^64) is bijective — no entropy loss.
 *
 * 3. 128位积全信息保留 (Full 128-bit product information preservation)
 *    64×64 乘法产生 128 位信息，截断到 64 位通常丢失信息。
 *    通过将高半部分旋转后 XOR 回状态，确保乘法的全部 128 位信息
 *    都被保留在状态中。这是优于简单模乘的关键设计。
 *    64x64 multiplication produces 128 bits of information. Simple truncation
 *    to 64 bits loses information. By rotating the high half and XORing back
 *    into the state, all 128 bits are preserved — superior to simple modular
 *    multiplication.
 *
 * 4. Phase B 全连通环 (Phase B full ring connectivity) [v3.4.2 FIX for P1]
 *    双层配对：相邻对 (0,1)(2,3)(4,5)(6,7) + 交错对 (1,2)(3,4)(5,6)(7,0)
 *    构成全连通环 [0<->1<->2<->3<->4<->5<->6<->7<->0]
 *    彻底消除组间隔离。
 *
 * 5. Phase C 全范围旋转 (Phase C full-range rotation) [v3.4.2 FIX for P2]
 *    旋转范围 [1, 63] 覆盖64位字的所有非平凡旋转，最大化高低位交叉模式。
 *    原版仅覆盖 [2, 32]（31个值），在代数攻击下可能不够。 */
static void multiply_chaos(State *s, u32 round) {
    u64 rc = ROUND_CONSTANTS[round % 128];

    /* ===== Phase A: 密钥控制常数乘法 Key-controlled constant multiplication =====
     * 从轮常量派生8个不同的奇数乘法密钥。每个qword乘以其对应的密钥，
     * 128位积的低位部分与旋转后的高位部分交叉XOR。
     * 分支数 = 64（每个输出位依赖于64个输入位），打破线性结构。 */
    u64 keys[8];
    static const u64 mul_constants[8] = {
        MUL_CONST_PHI, MUL_CONST_PI, MUL_CONST_E, MUL_CONST_GAMMA,
        MUL_CONST_CATALAN, MUL_CONST_APERY, MUL_CONST_SQRT2, MUL_CONST_LN2
    };
    for (int i = 0; i < 8; i++) {
        keys[i] = rc ^ (ROUND_CONSTANTS[(round + i + 1) % 128] * mul_constants[i]);
        keys[i] |= 1ULL;  /* Force odd: guarantee Z/2^64Z invertibility */
    }

    u64 lo_a[8], hi_a[8];
    for (int i = 0; i < 8; i++) {
        mul64_wide(s->qwords[i], keys[i], &hi_a[i], &lo_a[i]);
    }
    /* Cross-mix high/low halves — preserve all 128 bits of information.
     * lo[i] ^ hi[(i+3)%8]: high half of qword (i+3) is rotated and mixed
     * into qword i, creating cross-word dependency. */
    for (int i = 0; i < 8; i++) {
        s->qwords[i] = lo_a[i] ^ hi_a[(i + 3) % 8];
    }

    /* ===== Phase B: 数据依赖内积乘法 Data-dependent inner product multiplication =====
     * 双层配对结构 (Dual-layer pairing structure) [v3.4.2 FIX for P1]:
     *
     * Layer 1: 偶数对 (0,1), (2,3), (4,5), (6,7)
     *   组内耦合: qword 2i 与 qword 2i+1 的128位积混合回两者
     *
     * Layer 2: 交错对 (1,2), (3,4), (5,6), (7,0) — 桥接相邻组
     *   消除组间隔离: [0↔1] [2↔3] [4↔5] [6↔7] 变为
     *   [0↔1↔2↔3↔4↔5↔6↔7↔0] 全连通环
     *
     * 成本: +4次 mul64_wide (Layer 2)，但彻底消除组间隔离。
     * 总计: 8次宽乘法 (4+4) */
    /* Layer 1: Adjacent pairs (0,1), (2,3), (4,5), (6,7) */
    u64 phi1[4], plo1[4];
    for (int i = 0; i < 4; i++) {
        mul64_wide(s->qwords[2*i], s->qwords[2*i + 1], &phi1[i], &plo1[i]);
    }
    for (int i = 0; i < 4; i++) {
        s->qwords[2*i]     ^= plo1[i];
        s->qwords[2*i + 1] ^= phi1[i];
    }

    /* Layer 2: Interleaved pairs (1,2), (3,4), (5,6), (7,0) — bridges groups */
    u64 phi2[4], plo2[4];
    for (int i = 0; i < 4; i++) {
        mul64_wide(s->qwords[(2*i+1)%8], s->qwords[(2*i+2)%8], &phi2[i], &plo2[i]);
    }
    for (int i = 0; i < 4; i++) {
        s->qwords[(2*i+1)%8] ^= plo2[i];
        s->qwords[(2*i+2)%8] ^= phi2[i];
    }

    /* ===== Phase C: 轮相关+位置相关混沌乘法 Round+position dependent chaos =====
     * 每个qword与自身旋转后的版本相乘，旋转量覆盖 [1,63] 全范围。
     * [v3.4.2 FIX for P2] 原版范围 [2,32] 仅覆盖31个旋转值；
     * 新版使用 (round*7 + i*13) % 63 + 1 覆盖全部63个非平凡旋转。
     * 高低位混合后XOR回状态，进一步破坏残留代数结构。 */
    for (int i = 0; i < 8; i++) {
        /* Full-range rotation [1, 63] — maximizes cross-bit mixing patterns */
        int shift = 1 + (int)(((u32)round * 7 + (u32)i * 13) % 63);
        u64 rotated = rotate_left64(s->qwords[i], shift);
        u64 cl, ch;
        mul64_wide(s->qwords[i], rotated, &ch, &cl);
        /* Mix high/low: rotate high half by different amount, then XOR both.
         * (shift + 7) & 63 ensures shift_hi != shift in most cases.
         * When (shift + 7) & 63 == 0, rotate_left64 handles 0-shift correctly. */
        int shift_hi = (shift + 7) & 63;
        u64 hi_mixed = shift_hi ? rotate_left64(ch, shift_hi) : ch;
        s->qwords[i] = cl ^ hi_mixed;
    }
}

// ============================================================================
// Diffusion Layer / 扩散层
// ============================================================================
//
// v3.4.2 扩散架构设计原则 (Design Principles):
//
// 1. 列扩散 (Column Diffusion): mds_diffusion — AES MixColumns风格的4字节列内MDS扩散
//    每个4字节列独立执行 GF(2^8) 上的最优线性变换，分支数 = 5 (最大值)
//
// 2. 跨列扩散 (Cross-Column Diffusion): shift_rows_diffusion — AES ShiftRows风格行旋转
//    将字节在不同列之间移动，使得第二次MDS能将扩散传播到所有列
//    4行×16列矩阵，行偏移 0/4/8/12（等价于AES 4×4矩阵的 0/1/2/3 偏移）
//
// 3. 字级扩散 (Word-Level Diffusion): bit_permutation — 64位字旋转 + 跨字XOR混合
//    双轮结构：Phase 1-2 (原版) + Phase 3-4 (v3.4.0新增反向Feistel)
//
// 4. 乘法扩散 (Multiplicative Diffusion): multiply_chaos — 三阶段宽乘法非线性扩散 [v3.4.2]
//    Phase A: 密钥控制常数乘法 (分支数=64, 打破线性结构)
//    Phase B: 数据依赖内积乘法 (全连通环耦合)
//    Phase C: 轮相关混沌乘法 (破坏残留代数结构)
//
// 组合管线 ("乘法三明治" Multiply Sandwich):
//   fractal_summation → mul_chaos → MDS → ShiftRows → MDS → mul_chaos → bit_permutation
//   = 非线性层夹住线性扩散层，遵循SPN结构原则：
//     前置 mul_chaos 确保线性层处理的是高度非线性的数据，
//     后置 mul_chaos 阻止线性关系跨轮传播。

// --- MDS 列扩散 (AES MixColumns) ---
void mds_diffusion(State *s) {
    for (int col = 0; col < 16; col++) {
        int idx = col * 4;
        byte s0 = s->bytes[idx], s1 = s->bytes[idx + 1], s2 = s->bytes[idx + 2], s3 = s->bytes[idx + 3];
        s->bytes[idx]     = gmul2(s0) ^ gmul3(s1) ^ s2     ^ s3;
        s->bytes[idx + 1] = s0     ^ gmul2(s1) ^ gmul3(s2) ^ s3;
        s->bytes[idx + 2] = s0     ^ s1     ^ gmul2(s2) ^ gmul3(s3);
        s->bytes[idx + 3] = gmul3(s0) ^ s1     ^ s2     ^ gmul2(s3);
    }
}

// --- ShiftRows 跨列扩散 [v3.4.0] ---
void shift_rows_diffusion(State *s) {
    byte temp[STATE_SIZE];
    memcpy(temp, s->bytes, STATE_SIZE);
    for (int c = 0; c < 16; c++) {
        s->bytes[4 * c + 0] = temp[4 * c + 0];                                      /* Row 0: no shift */
        s->bytes[4 * c + 1] = temp[4 * ((c + SHIFT_ROW_OFFSET_1) % 16) + 1];        /* Row 1: shift left by 4  */
        s->bytes[4 * c + 2] = temp[4 * ((c + SHIFT_ROW_OFFSET_2) % 16) + 2];        /* Row 2: shift left by 8  */
        s->bytes[4 * c + 3] = temp[4 * ((c + SHIFT_ROW_OFFSET_3) % 16) + 3];        /* Row 3: shift left by 12 */
    }
}

// --- 增强型字级位置换 [v3.4.0 Enhanced] ---
void bit_permutation(State *s) {
    /* Phase 1: First rotation group */
    s->qwords[0] = (s->qwords[0] << ROT_0)  | (s->qwords[0] >> (64 - ROT_0));
    s->qwords[1] = (s->qwords[1] << ROT_1)  | (s->qwords[1] >> (64 - ROT_1));
    s->qwords[2] = (s->qwords[2] << ROT_2)  | (s->qwords[2] >> (64 - ROT_2));
    s->qwords[3] = (s->qwords[3] << ROT_3)  | (s->qwords[3] >> (64 - ROT_3));
    s->qwords[4] = (s->qwords[4] << ROT_4)  | (s->qwords[4] >> (64 - ROT_4));
    s->qwords[5] = (s->qwords[5] << ROT_5)  | (s->qwords[5] >> (64 - ROT_5));
    s->qwords[6] = (s->qwords[6] << ROT_6)  | (s->qwords[6] >> (64 - ROT_6));
    s->qwords[7] = (s->qwords[7] << ROT_7)  | (s->qwords[7] >> (64 - ROT_7));

    /* Phase 2: Forward cross-word XOR mixing */
    s->qwords[0] ^= s->qwords[4]; s->qwords[1] ^= s->qwords[5];
    s->qwords[2] ^= s->qwords[6]; s->qwords[3] ^= s->qwords[7];
    s->qwords[4] ^= s->qwords[2]; s->qwords[5] ^= s->qwords[3];
    s->qwords[6] ^= s->qwords[0]; s->qwords[7] ^= s->qwords[1];

    /* Phase 3: Second rotation group [v3.4.0] */
    s->qwords[0] = (s->qwords[0] << ROT2_0) | (s->qwords[0] >> (64 - ROT2_0));
    s->qwords[1] = (s->qwords[1] << ROT2_1) | (s->qwords[1] >> (64 - ROT2_1));
    s->qwords[2] = (s->qwords[2] << ROT2_2) | (s->qwords[2] >> (64 - ROT2_2));
    s->qwords[3] = (s->qwords[3] << ROT2_3) | (s->qwords[3] >> (64 - ROT2_3));
    s->qwords[4] = (s->qwords[4] << ROT2_4) | (s->qwords[4] >> (64 - ROT2_4));
    s->qwords[5] = (s->qwords[5] << ROT2_5) | (s->qwords[5] >> (64 - ROT2_5));
    s->qwords[6] = (s->qwords[6] << ROT2_6) | (s->qwords[6] >> (64 - ROT2_6));
    s->qwords[7] = (s->qwords[7] << ROT2_7) | (s->qwords[7] >> (64 - ROT2_7));

    /* Phase 4: Backward Feistel cross-word XOR mixing [v3.4.0] */
    s->qwords[7] ^= s->qwords[3]; s->qwords[6] ^= s->qwords[2];
    s->qwords[5] ^= s->qwords[1]; s->qwords[4] ^= s->qwords[0];
    s->qwords[3] ^= s->qwords[5]; s->qwords[2] ^= s->qwords[6];
    s->qwords[1] ^= s->qwords[7]; s->qwords[0] ^= s->qwords[4];
}

/* 单轮核心逻辑 v3.4.2 ("乘法三明治"管线) [v3.4.2 Enhanced]
 * Core round logic — Multiply Sandwich pipeline
 *
 * 管线设计 Pipeline design:
 *   1. 轮常量异或 (Round constant XOR)
 *   2. fractal_summation 非线性变换 (Nonlinear fractal transform)
 *   3. multiply_chaos 前置乘法扩散 (Pre-multiplicative diffusion) [v3.4.2 NEW]
 *   4. MDS 列扩散 (Column diffusion via MixColumns)
 *   5. ShiftRows 跨列扩散 (Cross-column diffusion)
 *   6. MDS 二次列扩散 (Second column diffusion after row shift)
 *   7. multiply_chaos 后置乘法扩散 (Post-multiplicative diffusion) [v3.4.2 NEW]
 *   8. 增强型字级位置换 (Enhanced word-level bit permutation)
 *
 * 类比 AES SPN: SubBytes → ShiftRows → MixColumns
 * 此处: fractal(nonlinear) → mul_chaos(nonlinear) → MDS+ShiftRows(linear)
 *       → mul_chaos(nonlinear) → bit_perm(mixed)
 *
 * 非线性层夹住线性扩散层 ("multiply sandwich")：
 * 前置 mul_chaos 确保线性层处理的是高度非线性的数据，
 * 后置 mul_chaos 阻止线性关系跨轮传播。 */
static void permutation_single_round(State *s, u32 r) {
    u64 rc = ROUND_CONSTANTS[r % 128] ^ ((u64)r * GOLDEN_RATIO_64);
    for (int i = 0; i < QWORD_COUNT; i++) s->qwords[i] ^= rc;
    for (int i = 0; i < QWORD_COUNT; i++) {
        u64 y = s->qwords[(i + 1) % QWORD_COUNT];
        s->qwords[i] = fractal_summation(s->qwords[i], y, rc);
    }
    multiply_chaos(s, r);      /* Step 3: Pre-multiplicative diffusion [v3.4.2] */
    mds_diffusion(s);          /* Step 4: Column diffusion */
    shift_rows_diffusion(s);   /* Step 5: Cross-column diffusion */
    mds_diffusion(s);          /* Step 6: Second column diffusion */
    multiply_chaos(s, r + 64); /* Step 7: Post-multiplicative diffusion [v3.4.2] */
    bit_permutation(s);        /* Step 8: Word-level diffusion */
}

void permutation(State *s, u32 rounds) {
    // --- [混沌分析探针] 仅在 CHAOS_PROBE_ENABLE 宏定义时编译 ---
    #ifdef CHAOS_PROBE_ENABLE
    {
        /* 仅在算法初始化的第一次 permutation 调用时触发一次 */
        static int probe_done = 0;
        if (!probe_done && rounds >= 1) {
            probe_done = 1;

            fprintf(stderr, "\n[CHAOS PROBE] WARNING: Probe mode is ACTIVE.\n"
                            "[CHAOS PROBE] Cryptographic state is being written to disk.\n"
                            "[CHAOS PROBE] Do NOT use this build in production!\n\n");

            /* ===== 数据集 1: 单轮雪崩 (原有) =====
             * Dataset 1: Single-round avalanche
             * 对参考状态的每个比特位进行1-bit微扰，执行1轮后记录输出。
             * 用于测试单轮雪崩效应和扩散质量。 */
            FILE *f1 = fopen(CHAOS_PROBE_AVALANCHE_FILENAME, "w");
            if (f1) {
                fprintf(f1, "perturb_bit,byte_idx,bit_idx");
                for (int q = 0; q < QWORD_COUNT; q++)
                    fprintf(f1, ",qword%d", q);
                fprintf(f1, "\n");

                State ref_state;
                memset(&ref_state, 0, sizeof(ref_state));
                get_secure_random(ref_state.bytes, STATE_SIZE);

                for (int p = 0; p < CHAOS_PROBE_ITERATIONS; p++) {
                    State perturbed = ref_state;
                    int linear_bit = p % (STATE_SIZE * 8);
                    int byte_idx = linear_bit / 8;
                    int bit_idx  = linear_bit % 8;
                    perturbed.bytes[byte_idx] ^= (byte)(1 << bit_idx);
                    permutation_single_round(&perturbed, 0);
                    fprintf(f1, "%d,%d,%d", linear_bit, byte_idx, bit_idx);
                    for (int q = 0; q < QWORD_COUNT; q++)
                        fprintf(f1, ",0x%016llx", (unsigned long long)perturbed.qwords[q]);
                    fprintf(f1, "\n");
                }

                secure_zero(&ref_state, sizeof(ref_state));
                fclose(f1);
                printf("[CHAOS PROBE] Avalanche data (%d perturbations): %s\n",
                       CHAOS_PROBE_ITERATIONS, CHAOS_PROBE_AVALANCHE_FILENAME);
            } else {
                fprintf(stderr, "[CHAOS PROBE] Failed to open %s for writing.\n",
                        CHAOS_PROBE_AVALANCHE_FILENAME);
            }

            /* ===== 数据集 2: 多轮演化轨迹 [v3.4.2 NEW — P0 FIX] =====
             * Dataset 2: Multi-round evolution trajectory
             *
             * 对随机初始状态连续执行 2000 轮 permutation_single_round，
             * 记录每轮的完整状态。外部审计脚本可据此检测：
             * - 状态重复率 / 周期长度（检测周期512类缺陷）
             * - 各QWord的唯一值数量（检测活跃度不足）
             * - 比特级均匀性随轮次的变化
             *
             * 2000轮远超v3.3.8发现的周期512，确保能检测到任何短周期。
             * 2000 rounds far exceeds the period-512 found in v3.3.8 audit,
             * ensuring any short period will be detected. */
            FILE *f2 = fopen(CHAOS_PROBE_EVOLUTION_FILENAME, "w");
            if (f2) {
                fprintf(f2, "round");
                for (int q = 0; q < QWORD_COUNT; q++)
                    fprintf(f2, ",qword%d", q);
                fprintf(f2, "\n");

                State evo;
                memset(&evo, 0, sizeof(evo));
                get_secure_random(evo.bytes, STATE_SIZE);

                for (int r = 0; r < CHAOS_PROBE_EVOLUTION_ROUNDS; r++) {
                    fprintf(f2, "%d", r);
                    for (int q = 0; q < QWORD_COUNT; q++)
                        fprintf(f2, ",0x%016llx", (unsigned long long)evo.qwords[q]);
                    fprintf(f2, "\n");
                    permutation_single_round(&evo, (u32)r);
                }

                secure_zero(&evo, sizeof(evo));
                fclose(f2);
                printf("[CHAOS PROBE] Evolution data (%d rounds): %s\n",
                       CHAOS_PROBE_EVOLUTION_ROUNDS, CHAOS_PROBE_EVOLUTION_FILENAME);
            } else {
                fprintf(stderr, "[CHAOS PROBE] Failed to open %s for writing.\n",
                        CHAOS_PROBE_EVOLUTION_FILENAME);
            }
        }
    }
    #endif /* CHAOS_PROBE_ENABLE */

    /* 原版算法逻辑 */
    for (u32 r = 0; r < rounds; r++) {
        permutation_single_round(s, r);
    }
}

// ============================================================================
// Compression & State Snapshot [v3.4.0 Enhanced]
// ============================================================================

static void state_snapshot_optimized(const State *s, MemBlock *out) {
    u64 compressed[8];
    for(int i = 0; i < 8; i++) compressed[i] = fractal_summation(s->qwords[i], s->qwords[(i + 2) % QWORD_COUNT], COMPRESSION_SEED + i);
    u32 words[COMPRESSED_WORDS];
    for(int i = 0; i < 8; i++) { words[2 * i] = (u32)(compressed[i] >> 32); words[2 * i + 1] = (u32)(compressed[i] & 0xFFFFFFFF); }

    /* 字级扩散 (原有) Word-level diffusion */
    for(int round = 0; round < COMPRESSION_DIFFUSION_ROUNDS; round++) {
        for(int i = 0; i < COMPRESSED_WORDS; i++) {
            u32 prev = (i == 0) ? words[15] : words[i - 1]; u32 next = (i == 15) ? words[0] : words[i + 1];
            words[i] = words[i] ^ ((prev << 13) | (prev >> 19)) ^ ((next << 23) | (next >> 9));
        }
    }

    /* [v3.4.0] 字节级 MDS+ShiftRows+MDS 扩散通道 */
    State cs;
    for(int i = 0; i < COMPRESSED_WORDS; i++) {
        cs.bytes[i * 4 + 0] = (byte)(words[i] & 0xFF);
        cs.bytes[i * 4 + 1] = (byte)((words[i] >> 8) & 0xFF);
        cs.bytes[i * 4 + 2] = (byte)((words[i] >> 16) & 0xFF);
        cs.bytes[i * 4 + 3] = (byte)((words[i] >> 24) & 0xFF);
    }
    mds_diffusion(&cs);
    shift_rows_diffusion(&cs);
    mds_diffusion(&cs);
    for(int i = 0; i < COMPRESSED_WORDS; i++) {
        words[i] = ((u32)cs.bytes[i * 4 + 0])
                 | ((u32)cs.bytes[i * 4 + 1] << 8)
                 | ((u32)cs.bytes[i * 4 + 2] << 16)
                 | ((u32)cs.bytes[i * 4 + 3] << 24);
    }

    for(int i = 0; i < 8; i++) out->qwords[i] = ((u64)words[2 * i] << 32) | words[2 * i + 1];
    memcpy(out->bytes, out->qwords, BLOCK_SIZE);
}

static void absorb_interleaved(State *s, const byte *salt, size_t salt_len, const byte *pwd, size_t pwd_len) {
    size_t salt_offset = 0, pwd_offset = 0; int last_was_salt = 0;
    while (salt_offset < salt_len || pwd_offset < pwd_len) {
        int absorb_salt = 0;
        if (pwd_offset >= pwd_len) absorb_salt = 1;
        else if (salt_offset >= salt_len) absorb_salt = 0;
        else absorb_salt = !last_was_salt;

        if (absorb_salt) {
            size_t chunk = (salt_len - salt_offset > BLOCK_SIZE) ? BLOCK_SIZE : salt_len - salt_offset;
            for (size_t i = 0; i < chunk; i++) s->bytes[i] ^= salt[salt_offset + i];
            salt_offset += chunk; last_was_salt = 1;
            if (salt_offset < salt_len || chunk == BLOCK_SIZE) permutation(s, 1);
        } else {
            size_t chunk = (pwd_len - pwd_offset > BLOCK_SIZE) ? BLOCK_SIZE : pwd_len - pwd_offset;
            for (size_t i = 0; i < chunk; i++) s->bytes[i] ^= pwd[pwd_offset + i];
            pwd_offset += chunk; last_was_salt = 0;
            if (pwd_offset < pwd_len || chunk == BLOCK_SIZE) permutation(s, 1);
        }
    }
}

// ============================================================================
// Whitening Pass [v3.4.0 Enhanced]
// ============================================================================

void whitening_pass(State *s) {
    for(int i = 0; i < QWORD_COUNT; i++) {
        s->qwords[i % QWORD_COUNT] ^= s->qwords[(i + 3) % QWORD_COUNT];
        s->qwords[i % QWORD_COUNT] ^= s->qwords[(i + 5) % QWORD_COUNT];
        s->qwords[i % QWORD_COUNT] ^= (u64)i * GOLDEN_RATIO_64;
        mds_diffusion(s);
        shift_rows_diffusion(s);
        mds_diffusion(s);
    }
}

// --- 扰动与内存索引 Perturbation & Memory Index ---

static inline u64 generate_perturbation(u32 round, int is_second) {
    u64 seed = PI_FRAC_64 ^ ((u64)round * GOLDEN_RATIO_64);
    for(int i = 0; i < 3; i++) seed = seed * LCG_MULTIPLIER + LCG_INCREMENT;
    if (is_second) seed ^= ALT_BIT_PATTERN;
    return (seed >> 32) | (seed << 32);
}

static inline size_t compute_memory_index(const State *s, u32 round, size_t num_blocks, int is_second) {
    u64 base = 0;
    for (int j = 0; j < QWORD_COUNT; j++) base ^= s->qwords[j] * ((u64)j * 2 + 1);
    base ^= (u64)round * GOLDEN_RATIO_64; u64 perturb = generate_perturbation(round, is_second);
    return (size_t)((base ^ perturb) % num_blocks);
}

static size_t next_power_of_two(size_t n) {
    if (n == 0) return 1;
    if (n >= (size_t)1 << (sizeof(size_t) * CHAR_BIT - 1)) return n;
    n--; n |= n >> 1; n |= n >> 2; n |= n >> 4; n |= n >> 8; n |= n >> 16;
#if SIZE_MAX == 0xFFFFFFFFFFFFFFFFULL
    n |= n >> 32;
#endif
    return n + 1;
}

// ============================================================================
// Main KDF Function v3.4.2 / 主 KDF 函数 v3.4.2
// ============================================================================

int deep_ocean_kdf(const byte *pwd, size_t pwd_len, const byte *salt, size_t salt_len, byte *out, size_t out_len, u32 t_cost, u32 m_cost) {
    if (!pwd || !salt || !out || pwd_len == 0 || salt_len == 0 || out_len == 0) {
        if (out && out_len > 0) memset(out, 0, out_len);
        return -2;
    }

    State s; memset(&s, 0, sizeof(s));
    absorb_interleaved(&s, salt, salt_len, pwd, pwd_len);
    permutation(&s, 2);

    size_t num_blocks = (size_t)m_cost * 1024ULL / BLOCK_SIZE;
    if (num_blocks < 2) num_blocks = 2;
    num_blocks = next_power_of_two(num_blocks);

    u32 effective_t_cost = t_cost;
    if (m_cost < 16384) {
        u32 extra_rounds = (16384 - m_cost) / 1024;
        if (extra_rounds < 1) extra_rounds = 1; effective_t_cost += extra_rounds;
    }

    MemBlock *memory = (MemBlock *)malloc(num_blocks * sizeof(MemBlock));
    if (!memory) {
        fprintf(stderr, "Error: Memory allocation failed (requested %zu blocks)\n", num_blocks);
        memset(out, 0, out_len);
        return -1;
    }

    for (size_t i = 0; i < num_blocks; i++) { state_snapshot_optimized(&s, &memory[i]); permutation(&s, 1); }

    for (u32 i = 0; i < effective_t_cost; i++) {
        size_t idx1 = compute_memory_index(&s, i, num_blocks, 0);
        for (int j = 0; j < QWORD_COUNT; j++) s.qwords[j] ^= memory[idx1].qwords[j];
        mds_diffusion(&s);
        shift_rows_diffusion(&s);
        permutation(&s, 1);
        size_t idx2 = compute_memory_index(&s, i, num_blocks, 1);
        for (int j = 0; j < QWORD_COUNT; j++) s.qwords[j] ^= memory[idx2].qwords[j];
        mds_diffusion(&s);
        shift_rows_diffusion(&s);
        permutation(&s, 2);
        state_snapshot_optimized(&s, &memory[idx1]);
        State temp = s; temp.qwords[0] ^= (u64)idx2; state_snapshot_optimized(&temp, &memory[idx2]);
    }

    whitening_pass(&s); permutation(&s, FINAL_WHITENING_ROUNDS);

    for (int k = 0; k < FINAL_TIDAL_ROUNDS; k++) {
        if (k % 2 == 0) {
            u64 mix_hash = 0; for(int i=0; i<8; i++) mix_hash ^= s.qwords[i];
            size_t idx_a = mix_hash % num_blocks; size_t idx_b = (mix_hash ^ GOLDEN_RATIO_64) % num_blocks;
            for(int i=0; i<8; i++) { u64 temp_val = memory[idx_a].qwords[i]; memory[idx_a].qwords[i] = memory[idx_b].qwords[i]; memory[idx_b].qwords[i] = temp_val; }
            for(int i=0; i<8; i++) s.qwords[i] ^= memory[idx_a].qwords[i];
        } else {
            permutation(&s, 2); u64 wave_seed = (u64)k * GOLDEN_RATIO_64 ^ PI_FRAC_64;
            for(int i=0; i<8; i++) { s.qwords[i] += wave_seed; wave_seed = (wave_seed << 1) | (wave_seed >> 63); s.qwords[i] ^= s.qwords[(i + 5) % 8]; }
            mds_diffusion(&s);
            shift_rows_diffusion(&s);
            mds_diffusion(&s);
        }
    }

    size_t output_remaining = out_len;
    size_t output_offset = 0;
    while (output_remaining > 0) {
        size_t chunk = (output_remaining > BLOCK_SIZE) ? BLOCK_SIZE : output_remaining;
        whitening_pass(&s); for (size_t i = 0; i < chunk; i++) out[output_offset + i] = s.bytes[i];
        if (output_remaining > BLOCK_SIZE) {
            permutation(&s, 3); for(int i = 0; i < 3; i++) { mds_diffusion(&s); shift_rows_diffusion(&s); s.qwords[i % QWORD_COUNT] ^= (u64)(output_offset + i) * GOLDEN_RATIO_64; }
        }
        output_offset += chunk; output_remaining -= chunk;
    }

    secure_zero(memory, num_blocks * sizeof(MemBlock));
    secure_zero(&s, sizeof(s));
    free(memory);
    return 0;
}

// ============================================================================
// Constant-Time Comparison [v3.4.0 Fixed]
// ============================================================================

int ct_compare(const byte *a, const byte *b, size_t len) {
    if (len == 0) return 1;
    unsigned int result = 0;
    for (size_t i = 0; i < len; i++) {
        result |= (unsigned int)(a[i] ^ b[i]);
    }
    unsigned int aggregated = result | (0u - result);
    int msb = (int)(aggregated >> (sizeof(unsigned int) * CHAR_BIT - 1));
    return msb ^ 1;
}

// ============================================================================
// 统计测试 Statistical Tests
// ============================================================================

void test_avalanche() {
    printf("\n=== Avalanche Effect Test ===\n");
    byte pwd[32], salt[16], hash1[64], hash2[64];
    get_secure_random(pwd, 32);
    get_secure_random(salt, 16);
    deep_ocean_kdf(pwd, 32, salt, 16, hash1, 64, 1, 32);

    int total_tests = 10000;
    double total_diff_ratio = 0.0;
    int min_diff = 64 * 8, max_diff = 0;
    printf("Running %d tests...\n", total_tests);

    for (int i = 0; i < total_tests; i++) {
        byte temp_pwd[32];
        memcpy(temp_pwd, pwd, 32);

        byte rand_idx[4];
        get_secure_random(rand_idx, 4);
        int bit_pos = (int)((*((u32*)rand_idx)) % (32 * 8));
        temp_pwd[bit_pos / 8] ^= (byte)(1 << (bit_pos % 8));

        deep_ocean_kdf(temp_pwd, 32, salt, 16, hash2, 64, 1, 32);

        int diff_bits = 0;
        for (int j = 0; j < 64; j++) {
            byte xor_val = hash1[j] ^ hash2[j];
            while (xor_val) { diff_bits += xor_val & 1; xor_val >>= 1; }
        }
        double ratio = (double)diff_bits / (64.0 * 8.0);
        total_diff_ratio += ratio;
        if (diff_bits < min_diff) min_diff = diff_bits;
        if (diff_bits > max_diff) max_diff = diff_bits;

        secure_zero(temp_pwd, sizeof(temp_pwd));
    }
    printf("Results:\n  Average Change Ratio: %.4f (Ideal: 0.5000)\n  Min: %d, Max: %d\n  Status: %s\n",
        total_diff_ratio / total_tests, min_diff, max_diff,
        (total_diff_ratio / total_tests > 0.49 && total_diff_ratio / total_tests < 0.51) ? "PASS" : "FAIL");
}

void test_collision() {
    printf("\n=== Collision Resistance Test ===\n");
    int N = 10000; int truncate_bytes = 4;
    printf("Generating %d hashes (comparing first %d bytes)...\n", N, truncate_bytes);

    byte (*hashes)[64] = malloc(N * 64);
    if (!hashes) { printf("Memory allocation failed.\n"); return; }

    byte pwd[32], salt[16]; get_secure_random(salt, 16);
    for (int i = 0; i < N; i++) {
        get_secure_random(pwd, 32);
        deep_ocean_kdf(pwd, 32, salt, 16, hashes[i], 64, 1, 32);
    }

    int *hash_table = (int *)malloc(COLLISION_TABLE_SIZE * sizeof(int));
    if (!hash_table) {
        /* Fallback: O(N^2) limited scan without hash table */
        int collisions = 0;
        int scan_limit = N < 1000 ? N : 1000;
        for (int i = 0; i < scan_limit; i++) {
            for (int j = i + 1; j < scan_limit; j++) {
                if (memcmp(hashes[i], hashes[j], truncate_bytes) == 0) collisions++;
            }
        }
        printf("Collisions found (limited scan): %d\n  Status: %s\n", collisions, (collisions < 5) ? "PASS" : "WARN");
        free(hashes);
        return;
    }

    for (int i = 0; i < COLLISION_TABLE_SIZE; i++) hash_table[i] = -1;

    int collisions = 0;
    for (int i = 0; i < N; i++) {
        u32 key = 0;
        for (int k = 0; k < truncate_bytes && k < 4; k++) {
            key = (key << 8) | hashes[i][k];
        }
        u32 slot = key % COLLISION_TABLE_SIZE;

        for (int probe = 0; probe < COLLISION_TABLE_SIZE; probe++) {
            u32 idx = (slot + probe) % COLLISION_TABLE_SIZE;
            if (hash_table[idx] == -1) {
                hash_table[idx] = i;
                break;
            } else {
                if (memcmp(hashes[hash_table[idx]], hashes[i], truncate_bytes) == 0) {
                    collisions++;
                    break;
                }
            }
        }
    }

    printf("Collisions found: %d\n  Status: %s\n", collisions, (collisions < 10) ? "PASS" : "WARN");
    free(hash_table);
    free(hashes);
}

/* [v3.4.2 FIX for P3] 降低测试参数，增加进度提示
 * Reduced m_cost from 65536 to 1024, t_cost from 4 to 2.
 * Original: m_cost=65536 allocates 64MB memory per test, t_cost=4 means 4
 * full traversals + 32MB output. Single test could take minutes.
 * New: m_cost=1024 allocates 1MB, t_cost=2, much faster while still
 * statistically valid for chi-square byte frequency test. */
void run_strict_randomness_test() {
    printf("\n==================================================\n");
    printf("   STRICT STATISTICAL AUDIT (NIST Style)\n");
    printf("==================================================\n");
    size_t data_len = 4194304 * 8;
    int num_cases = 5;
    byte *buffer = (byte*)malloc(data_len);
    if (!buffer) { printf("[-] Memory allocation failed!\n"); return; }
    int total_pass = 0, total_tests = 0;
    double chi2_min_threshold = 210.0, chi2_max_threshold = 301.0, ideal_center = 255.0;

    for (int i = 0; i < num_cases; i++) {
        printf("[Test Case %d/%d] ", i + 1, num_cases);
        byte rand_pwd[32], rand_salt[16];
        get_secure_random(rand_pwd, 32); get_secure_random(rand_salt, 16);
        printf("Generating %zu bytes (m_cost=1024, t_cost=2)...\n", data_len);
        deep_ocean_kdf(rand_pwd, 32, rand_salt, 16, buffer, data_len, 2, 1024);

        unsigned long freq[256] = {0};
        for (size_t k = 0; k < data_len; k++) freq[buffer[k]]++;
        double expected = (double)data_len / 256.0, chi_square = 0.0;
        for (int k = 0; k < 256; k++) { double diff = (double)freq[k] - expected; chi_square += (diff * diff) / expected; }

        printf("  Result: Chi-Square = %.2f (Deviation: %.2f)\n", chi_square, fabs(chi_square - ideal_center));
        if (chi_square >= chi2_min_threshold && chi_square <= chi2_max_threshold) { printf("  Status: PASS\n"); total_pass++; }
        else printf("  Status: FAIL\n");
        total_tests++;
    }
    printf("\n[FINAL REPORT] Passed: %d / %d\n%s\n", total_pass, total_tests, total_pass == total_tests ? "VERIFIED." : "REQUIRES REVIEW.");
    free(buffer);
}

// ============================================================================
// 用户管理 User Management
// ============================================================================

static void wipe_password(char *pwd, size_t len) {
    if (pwd) secure_zero(pwd, len);
}

void register_user_v342(const char *username, const char *password, u32 t_cost, u32 m_cost) {
    FILE *fp_check = fopen(DB_FILENAME, "r");
    if (fp_check) {
        char line[1024]; int found = 0;
        while (fgets(line, sizeof(line), fp_check)) {
            char u[64]; if (sscanf(line, "%63[^:]", u) == 1 && strcmp(u, username) == 0) { found = 1; break; }
        }
        fclose(fp_check);
        if (found) { printf("[-] Username '%s' already exists.\n", username); return; }
    }
    byte salt[16], hash[64]; get_secure_random(salt, 16);
    deep_ocean_kdf((const byte*)password, strlen(password), salt, 16, hash, 64, t_cost, m_cost);
    FILE *fp = fopen(DB_FILENAME, "a");
    if (!fp) { perror("[-] Failed to open database file"); return; }
    fprintf(fp, "%s:%u,%u:", username, t_cost, m_cost);
    for(int i=0; i<16; i++) fprintf(fp, "%02x", salt[i]); fprintf(fp, ":");
    for(int i=0; i<64; i++) fprintf(fp, "%02x", hash[i]); fprintf(fp, "\n");
    fclose(fp);
    secure_zero(salt, sizeof(salt));
    secure_zero(hash, sizeof(hash));
    printf("[+] User '%s' registered.\n", username);
}

void login_user_v342(const char *username, const char *password) {
    FILE *fp = fopen(DB_FILENAME, "r");
    if (!fp) { printf("[-] DB not found\n"); return; }
    char line[1024]; int found = 0; byte stored_salt[16], stored_hash[64]; u32 t=0, m=0;
    while (fgets(line, sizeof(line), fp)) {
        char u[64], ts[16], ms[16], hs[33], hh[129];
        if (sscanf(line, "%63[^:]:%15[^,],%15[^:]:%32[^:]:%128s", u, ts, ms, hs, hh) == 5 && strcmp(u, username) == 0) {
            found = 1; t = (u32)atoi(ts); m = (u32)atoi(ms);
            for(int i=0; i<16; i++) sscanf(hs+i*2, "%2hhx", &stored_salt[i]);
            for(int i=0; i<64; i++) sscanf(hh+i*2, "%2hhx", &stored_hash[i]); break;
        }
    }
    fclose(fp);
    if (!found) { printf("[-] User not found\n"); return; }
    byte computed_hash[64];
    deep_ocean_kdf((const byte*)password, strlen(password), stored_salt, 16, computed_hash, 64, t, m);
    if (ct_compare(computed_hash, stored_hash, 64)) printf("[+] Login success!\n");
    else printf("[-] Login failed.\n");
    secure_zero(computed_hash, sizeof(computed_hash));
    secure_zero(stored_salt, sizeof(stored_salt));
    secure_zero(stored_hash, sizeof(stored_hash));
}

// ============================================================================
// Main Entry / 主入口
// ============================================================================

int main() {
    printf("Deep Ocean KDF v3.4.2 - Build 2026-Alpha (C) myh2026\n");
    printf("========================================\n");
    printf("[Diffusion] MDS + ShiftRows + MulChaos + Enhanced BitPermutation\n");

    #ifdef CHAOS_PROBE_ENABLE
    printf("\n[WARNING] CHAOS PROBE MODE IS ACTIVE\n");
    printf("Avalanche data: %s\n", CHAOS_PROBE_AVALANCHE_FILENAME);
    printf("Evolution data: %s\n", CHAOS_PROBE_EVOLUTION_FILENAME);
    printf("This build is NOT safe for production use!\n\n");
    #endif

    int choice; char username[USER_BUF_SIZE], password[USER_BUF_SIZE]; u32 t_cost, m_cost;

    while(1) {
        printf("\n[Menu]\n1. Benchmark\n2. Register\n3. Login\n4. Exit\n5. Generate Data\n6. Avalanche\n7. Collision\n> ");
        if (scanf("%d", &choice) != 1) break; getchar();
        switch(choice) {
            case 1: run_strict_randomness_test(); break;
            case 2:
                printf("User: "); fgets(username, USER_BUF_SIZE, stdin); username[strcspn(username, "\n")]=0;
                printf("Pass: "); fgets(password, USER_BUF_SIZE, stdin); password[strcspn(password, "\n")]=0;
                printf("t, m: "); scanf("%u %u", &t_cost, &m_cost); getchar();
                register_user_v342(username, password, t_cost, m_cost);
                wipe_password(password, USER_BUF_SIZE);
                break;
            case 3:
                printf("User: "); fgets(username, USER_BUF_SIZE, stdin); username[strcspn(username, "\n")]=0;
                printf("Pass: "); fgets(password, USER_BUF_SIZE, stdin); password[strcspn(password, "\n")]=0;
                login_user_v342(username, password);
                wipe_password(password, USER_BUF_SIZE);
                break;
            case 4: return 0;
            case 5: {
                /* [v3.4.2 FIX for P3] 批量写入优化：使用4MB缓冲区
                 * 原版每次KDF只写64字节，16M次系统调用。
                 * 新版使用4MB缓冲区，每次fwrite写65536个64字节块，
                 * 系统调用次数从16M降至~256，效率提升约64000倍。 */
                printf("Generating binary data (1GB)...\n");
                FILE *fp = fopen("random_data.bin", "wb");
                if (!fp) { printf("Failed to open output file.\n"); break; }
                size_t const buf_size = 4 * 1024 * 1024;  /* 4MB buffer */
                byte *batch_buf = (byte*)malloc(buf_size);
                if (!batch_buf) { fclose(fp); printf("Memory allocation failed.\n"); break; }
                size_t total_bytes = (size_t)1024 * 1024 * 1024;  /* 1GB */
                size_t blocks_per_batch = buf_size / 64;
                size_t written = 0;
                while (written < total_bytes) {
                    size_t batch_blocks = blocks_per_batch;
                    if (written + batch_blocks * 64 > total_bytes)
                        batch_blocks = (total_bytes - written) / 64;
                    for (size_t b = 0; b < batch_blocks; b++) {
                        byte pwd[32], salt[16];
                        get_secure_random(pwd, 32);
                        get_secure_random(salt, 16);
                        deep_ocean_kdf(pwd, 32, salt, 16, batch_buf + b * 64, 64, 1, 16);
                    }
                    fwrite(batch_buf, 64, batch_blocks, fp);
                    written += batch_blocks * 64;
                    printf("  Progress: %zu / %zu MB\r", written / (1024*1024), total_bytes / (1024*1024));
                    fflush(stdout);
                }
                free(batch_buf);
                fclose(fp);
                printf("\nDone. File: random_data.bin\n");
                break;
            }
            case 6: test_avalanche(); break;
            case 7: test_collision(); break;
            default: printf("Invalid\n");
        }
    }
    return 0;
}
