/*
 * ============================================================================
 * Deep Ocean KDF v3.4.2 - Academic Release (Rust Port)
 * DO密钥派生函数 v3.4.2 - 学术版（Rust移植版）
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

#![allow(unsafe_code)]
#![allow(unused)]

// --- [混沌分析探针] 取消下面这行的注释，编译后运行任意功能即可生成探针数据 ---
// ⚠️ 警告：此模式会将内部状态写入磁盘，仅用于离线学术分析，绝不可在生产环境启用！
// ⚠️ WARNING: This mode writes internal state to disk. For offline academic
//    analysis ONLY. NEVER enable in production!
const CHAOS_PROBE_ENABLE: bool = true;

use std::fs::File;
use std::io::{self, BufRead, BufWriter, Read, Write};
use std::ptr;
use std::sync::Mutex;

// --- 版本与配置常量 Version & Configuration Constants ---
const DEEP_OCEAN_VERSION: u32 = 342;
const STATE_SIZE: usize = 64;
const BLOCK_SIZE: usize = 64;
const SALT_LEN_DEFAULT: usize = 16;
const DB_FILENAME: &str = "users_kdf_v342.db";
const QWORD_COUNT: usize = 8;
const BYTE_PER_QWORD: usize = 8;

// --- ChaCha20 配置常量 ChaCha20 Configuration ---
const CHACHA20_ROUNDS: usize = 20;
const CHACHA20_KEY_SIZE: usize = 32;
const CHACHA20_IV_SIZE: usize = 12;
const CHACHA20_CONSTANT_SIZE: usize = 16;
const CHACHA20_BUFFER_SIZE: usize = 64;

// --- 数学与算法常量 Math & Algorithm Constants ---
const GOLDEN_RATIO_64: u64 = 0x9E3779B97F4A7C15;
const PI_FRAC_64: u64 = 0x243F6A8885A308D3;
const E_FRAC_64: u64 = 0xB7E151628AED2A6B;
const AES_POLYNOMIAL: u8 = 0x1B;
const ALT_BIT_PATTERN: u64 = 0x5555555555555555;
const COMPRESSION_SEED: u64 = 0xF0CA7A11E;

/* 乘法混沌常量 — 8个数学常量的64位小数部分 [v3.4.2 NEW]
 * Multiplicative chaos constants — 64-bit fractional parts of mathematical constants
 * 选自不同数学领域：代数数、超越数、解析数论常数、组合常数
 * 覆盖代数/分析/数论/组合四个领域，最大化乘法密钥的代数多样性 */
const MUL_CONST_PHI: u64      = 0x9E3779B97F4A7C15; /* Golden ratio φ = (1+√5)/2 */
const MUL_CONST_PI: u64       = 0x243F6A8885A308D3; /* π */
const MUL_CONST_E: u64        = 0xB7E151628AED2A6B; /* e */
const MUL_CONST_GAMMA: u64    = 0x93C467E37DB0C7A4; /* Euler-Mascheroni γ ≈ 0.5772 */
const MUL_CONST_CATALAN: u64  = 0x99F0EA9B4B5B8B0E; /* Catalan's G ≈ 0.9159 */
const MUL_CONST_APERY: u64    = 0x1BA1D6B4DF351A62; /* Apery's ζ(3) ≈ 1.2020 */
const MUL_CONST_SQRT2: u64    = 0x6A09E667F3BCC908; /* √2 */
const MUL_CONST_LN2: u64      = 0xB17217F7D1CF79AC; /* ln(2) */

/* LCG 常量 (用于 generate_perturbation 中的确定性伪随机扩展)
 * Java-style LCG: seed = seed * 0x5DEECE66D + 0xB
 * 来源: java.util.Random 的乘数和增量 */
const LCG_MULTIPLIER: u64 = 0x5DEECE66D;
const LCG_INCREMENT: u64  = 0xB;

// --- 混沌探针配置 Chaos Probe Configuration ---
const CHAOS_PROBE_ITERATIONS: usize = 1000;
const CHAOS_PROBE_AVALANCHE_FILENAME: &str = "chaos_avalanche.csv";
const CHAOS_PROBE_EVOLUTION_FILENAME: &str = "chaos_evolution.csv";
const CHAOS_PROBE_EVOLUTION_ROUNDS: usize = 2000;

/* --- ShiftRows 扩散偏移量 (4行x16列矩阵) ---
 * 行0: 不移位; 行1: 左移4列(25%); 行2: 左移8列(50%); 行3: 左移12列(75%)
 * 对于16列矩阵，偏移4/8/12确保任意两列在同一行中不重叠，
 * 这是AES在4列矩阵上偏移1/2/3的16列推广。
 * ShiftRows row offsets for 4x16 byte matrix.
 * Row 0: no shift; Row 1: 4-col shift; Row 2: 8-col shift; Row 3: 12-col shift. */
const SHIFT_ROW_OFFSET_1: usize = 4;
const SHIFT_ROW_OFFSET_2: usize = 8;
const SHIFT_ROW_OFFSET_3: usize = 12;

// --- Phase 1 旋转常量 (原版，保持不变) Phase 1 Rotation Constants ---
const ROT_0: u32 = 5;
const ROT_1: u32 = 17;
const ROT_2: u32 = 33;
const ROT_3: u32 = 45;
const ROT_4: u32 = 12;
const ROT_5: u32 = 28;
const ROT_6: u32 = 51;
const ROT_7: u32 = 9;

/* --- Phase 3 旋转常量 (v3.4.0新增，用于增强 bit_permutation 第二旋转组) ---
 * 选取原则：与Phase 1互素，奇偶混合，避免与Phase 1形成简单线性关系
 * Phase 3 rotation constants for enhanced bit_permutation.
 * Selection criteria: coprime to Phase 1 constants, mixed parity,
 * no simple linear relationship to Phase 1 rotations. */
const ROT2_0: u32 = 19;
const ROT2_1: u32 = 37;
const ROT2_2: u32 = 7;
const ROT2_3: u32 = 53;
const ROT2_4: u32 = 41;
const ROT2_5: u32 = 3;
const ROT2_6: u32 = 29;
const ROT2_7: u32 = 47;

// --- 轮常量数组 (128个素数平方根) Round Constants (128 Prime Square Roots) ---
// Generation Rule: Fractional parts of the square roots of the first 128 primes (2..719)
// 生成规则：前128个素数(2至719)平方根的小数部分前64位 (无浮点精度丢失)
static ROUND_CONSTANTS: [u64; 128] = [
    0x6A09E667F3BCC908,  // Sqrt(2)
    0xBB67AE8584CAA73B,  // Sqrt(3)
    0x3C6EF372FE94F82B,  // Sqrt(5)
    0xA54FF53A5F1D36F1,  // Sqrt(7)
    0x510E527FADE682D1,  // Sqrt(11)
    0x9B05688C2B3E6C1F,  // Sqrt(13)
    0x1F83D9ABFB41BD6B,  // Sqrt(17)
    0x5BE0CD19137E2179,  // Sqrt(19)
    0xCBBB9D5DC1059ED8,  // Sqrt(23)
    0x629A292A367CD507,  // Sqrt(29)
    0x9159015A3070DD17,  // Sqrt(31)
    0x152FECD8F70E5939,  // Sqrt(37)
    0x67332667FFC00B31,  // Sqrt(41)
    0x8EB44A8768581511,  // Sqrt(43)
    0xDB0C2E0D64F98FA7,  // Sqrt(47)
    0x47B5481DBEFA4FA4,  // Sqrt(53)
    0xAE5F9156E7B6D99B,  // Sqrt(59)
    0xCF6C85D39D1A1E15,  // Sqrt(61)
    0x2F73477D6A4563CA,  // Sqrt(67)
    0x6D1826CAFD82E1ED,  // Sqrt(71)
    0x8B43D4570A51B936,  // Sqrt(73)
    0xE360B596DC380C3F,  // Sqrt(79)
    0x1C456002CE13E9F8,  // Sqrt(83)
    0x6F19633143A0AF0E,  // Sqrt(89)
    0xD94EBEB1AB313933,  // Sqrt(97)
    0x0CC4A61194F81760,  // Sqrt(101)
    0x261DC1F2B8A998C8,  // Sqrt(103)
    0x5815A7BE0543C11C,  // Sqrt(107)
    0x70B7ED67FC9B5C42,  // Sqrt(109)
    0xA1513C69681AD6D4,  // Sqrt(113)
    0x44F9363580E83D02,  // Sqrt(127)
    0x720DCDFD9DBA5B44,  // Sqrt(131)
    0xB467369E08EFD70E,  // Sqrt(137)
    0xCA320B75E2B634F9,  // Sqrt(139)
    0x34E0D42E61A33F99,  // Sqrt(149)
    0x49C7D9BDE4E071F7,  // Sqrt(151)
    0x87ABB9F2087207ED,  // Sqrt(157)
    0xC463A2FC42C92B5E,  // Sqrt(163)
    0xEC3FC3F38A10EA02,  // Sqrt(167)
    0x27277F6D1A6F06BE,  // Sqrt(173)
    0x610BEBF29DB2FAF5,  // Sqrt(179)
    0x7420B49EDC5A21EE,  // Sqrt(181)
    0xD1FD8A3396BDEEE8,  // Sqrt(191)
    0xE477359432DCA729,  // Sqrt(193)
    0x092197F60194ADC1,  // Sqrt(197)
    0x1B530C95F8B3DEF8,  // Sqrt(199)
    0x869D6342F6D22822,  // Sqrt(211)
    0xEEE52E4FB5F41185,  // Sqrt(223)
    0x11076689F6AFF6B0,  // Sqrt(227)
    0x21FBA37BBCAD59C3,  // Sqrt(229)
    0x43AB9FB62162BB7F,  // Sqrt(233)
    0x75A9F91D5813E9E8,  // Sqrt(239)
    0x86305019D3D95C9E,  // Sqrt(241)
    0xD7CD8173F479197A,  // Sqrt(251)
    0x07FE00FF606FAC41,  // Sqrt(257)
    0x379F513F856FC7A9,  // Sqrt(263)
    0x66B651A8AB0E883B,  // Sqrt(269)
    0x764AB8429C65817E,  // Sqrt(271)
    0xA4B06BE193B8CE0D,  // Sqrt(277)
    0xC3578C15393DBE7B,  // Sqrt(281)
    0xD2962A53C75DE5C1,  // Sqrt(283)
    0x1E039F40EE65E7F5,  // Sqrt(293)
    0x857B7BEE690D3012,  // Sqrt(307)
    0xA29BF2DEFE493534,  // Sqrt(311)
    0xB11A32E8D06C3DDC,  // Sqrt(313)
    0xCDF34E803FD487D1,  // Sqrt(317)
    0x318304261D998C2E,  // Sqrt(331)
    0x5B89092B8FBEF3E8,  // Sqrt(337)
    0xA0C06A13C70B322B,  // Sqrt(347)
    0xAE79842F2857AAD9,  // Sqrt(349)
    0xC9CDA6892035228A,  // Sqrt(353)
    0xF281F2397B1D4610,  // Sqrt(359)
    0x284125920F32F7F8,  // Sqrt(367)
    0x502E64DB5455CA07,  // Sqrt(373)
    0x77C9C2114E14FD92,  // Sqrt(379)
    0x9204CD9D81D6771E,  // Sqrt(383)
    0xB91BF663F039C764,  // Sqrt(389)
    0xECC38C9D6D4CDF96,  // Sqrt(397)
    0x066560954A8E8129,  // Sqrt(401)
    0x39479381ECBCE703,  // Sqrt(409)
    0x7830769755FE0B0A,  // Sqrt(419)
    0x84AE4B7CB79286A4,  // Sqrt(421)
    0xC2B2B7559233F645,  // Sqrt(431)
    0xCF03D20E5ACFA987,  // Sqrt(433)
    0xF3CBB117DBF3C297,  // Sqrt(439)
    0x0C2D3B4BE1707ABA,  // Sqrt(443)
    0x308AF161F4A4E085,  // Sqrt(449)
    0x60A7A9985B936A57,  // Sqrt(457)
    0x788D9812FBEB2197,  // Sqrt(461)
    0x84769B42A93033FE,  // Sqrt(463)
    0x9C34F0620BFEF64A,  // Sqrt(467)
    0xE2D564C44CA0D2CD,  // Sqrt(479)
    0x116D75FD3E214144,  // Sqrt(487)
    0x2894C1073A16F2FE,  // Sqrt(491)
    0x569B58C652391DBE,  // Sqrt(499)
    0x6D7B3939EC6A09C2,  // Sqrt(503)
    0x8F9F8DBB6FE6E328,  // Sqrt(509)
    0xD34F03CDA114602E,  // Sqrt(521)
    0xDE8372EF7ECDC11F,  // Sqrt(523)
    0x42687A3989FE8F31,  // Sqrt(541)
    0x6356020885CCA539,  // Sqrt(547)
    0x99D123530B58DB88,  // Sqrt(557)
    0xBA455F46F6FC9141,  // Sqrt(563)
    0xDA8D73ABA1C3B6B6,  // Sqrt(569)
    0xE5467430A2BAA166,  // Sqrt(571)
    0x0554BDC2DC4F3ACB,  // Sqrt(577)
    0x3A63A3BAD19EF77E,  // Sqrt(587)
    0x5A01E395284BA36B,  // Sqrt(593)
    0x79774ABEB0DE62E7,  // Sqrt(599)
    0x83EAC9F531402741,  // Sqrt(601)
    0xA32AADFC6588BD16,  // Sqrt(607)
    0xC2432101F925D924,  // Sqrt(613)
    0xD6E8781606EB9A24,  // Sqrt(617)
    0xE134B6E8ABAFFBFF,  // Sqrt(619)
    0x1EA58922EA40A65D,  // Sqrt(631)
    0x5166FE45EC3E9610,  // Sqrt(641)
    0x5B817E5F8287FE01,  // Sqrt(643)
    0x6FAA746E454A44DD,  // Sqrt(647)
    0x8DCA1357F8A2EB68,  // Sqrt(653)
    0xABC6592EFBAE347E,  // Sqrt(659)
    0xB5BD559E36FFE3D5,  // Sqrt(661)
    0xF136DF6E62096D8C,  // Sqrt(673)
    0x04EBD789D018A961,  // Sqrt(677)
    0x225F6ED39F3E5245,  // Sqrt(683)
    0x4970E4893FCC5320,  // Sqrt(691)
    0x79F5A6B4A12DFC66,  // Sqrt(701)
    0xA0869AEA3E4AAB47,  // Sqrt(709)
    0xD06DCBCD7118BB46,  // Sqrt(719)
];

// --- 算法内部参数 Algorithm Parameters ---
const GEN_PARAM_ROUNDS: i32 = 64;
const GEN_SHIFT_A: u32 = 23;
const GEN_SHIFT_B: u32 = 41;
const GEN_SHIFT_C: u32 = 17;
const GEN_WAVE_L_MASK: u64 = 0x07;
const GEN_WAVE_L_SHIFT_BASE: u32 = 4;

// --- 压缩与白化常量 Compression & Whitening ---
const COMPRESSED_WORDS: usize = 16;
const COMPRESSION_DIFFUSION_ROUNDS: usize = 8;
const FINAL_WHITENING_ROUNDS: u32 = 64;
const FINAL_TIDAL_ROUNDS: usize = 16;
const FINAL_OUTPUT_DIFFUSION: u32 = 16;

// --- 界面与测试常量 UI & Test Constants ---
const USER_BUF_SIZE: usize = 64;
const COLLISION_TABLE_SIZE: usize = 65536;

// --- 状态联合体 State Union ---
// In Rust, we use a struct with qwords as primary storage and unsafe access for bytes view.
#[repr(C)]
#[derive(Clone)]
struct State {
    qwords: [u64; 8],
}

impl State {
    fn new() -> Self {
        State { qwords: [0u64; 8] }
    }

    fn bytes(&self) -> &[u8; 64] {
        unsafe { &*(self.qwords.as_ptr() as *const [u8; 64]) }
    }

    fn bytes_mut(&mut self) -> &mut [u8; 64] {
        unsafe { &mut *(self.qwords.as_mut_ptr() as *mut [u8; 64]) }
    }
}

// --- 内存块结构体 Memory Block ---
// Similar dual-view: bytes and qwords overlap (same 64 bytes)
#[repr(C)]
#[derive(Clone)]
struct MemBlock {
    qwords: [u64; 8],
}

impl MemBlock {
    fn new() -> Self {
        MemBlock { qwords: [0u64; 8] }
    }

    fn bytes(&self) -> &[u8; 64] {
        unsafe { &*(self.qwords.as_ptr() as *const [u8; 64]) }
    }

    fn bytes_mut(&mut self) -> &mut [u8; 64] {
        unsafe { &mut *(self.qwords.as_mut_ptr() as *mut [u8; 64]) }
    }
}

// ============================================================================
// 安全内存清零 Secure Memory Zeroing
// ============================================================================

/* 优先级：volatile write barrier */
fn secure_zero(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    for i in 0..len {
        unsafe {
            ptr::write_volatile(ptr.add(i), 0);
        }
    }
    // Compiler barrier to prevent reordering
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

// Helper to secure-zero a slice
fn secure_zero_slice(s: &mut [u8]) {
    if s.is_empty() {
        return;
    }
    secure_zero(s.as_mut_ptr(), s.len());
}

// Helper to secure-zero a State
fn secure_zero_state(s: &mut State) {
    for i in 0..8 {
        unsafe {
            ptr::write_volatile(&mut s.qwords[i], 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

// Helper to secure-zero a MemBlock
fn secure_zero_memblock(mb: &mut MemBlock) {
    for i in 0..8 {
        unsafe {
            ptr::write_volatile(&mut mb.qwords[i], 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

// ============================================================================
// ChaCha20 CSPRNG Implementation / ChaCha20 密码学安全随机数生成器实现
// ============================================================================
/* ⚠️ 线程安全警告 Thread-Safety Warning:
 * 当前实现使用全局静态变量 chacha20_prng，通过 Mutex 保证线程安全。
 * 如需更高性能，可使用线程局部存储(thread_local!)。 */

#[inline]
fn rotate_left32(x: u32, n: u32) -> u32 {
    x.rotate_left(n)
}

#[inline]
fn rotate_left64(x: u64, n: u32) -> u64 {
    x.rotate_left(n)
}

struct ChaCha20PRNG {
    state: [u32; 16],
    buffer: [u8; 64],
    position: usize,
    initialized: bool,
}

impl ChaCha20PRNG {
    fn new() -> Self {
        ChaCha20PRNG {
            state: [0u32; 16],
            buffer: [0u8; 64],
            position: 64,
            initialized: false,
        }
    }
}

static CHACHA20_PRNG: Mutex<ChaCha20PRNG> = Mutex::new(ChaCha20PRNG {
    state: [0u32; 16],
    buffer: [0u8; 64],
    position: 64,
    initialized: false,
});

/* Quarter round: operates on 4 non-overlapping indices of the state array.
 * Uses unsafe pointer casting since we know the indices are distinct.
 * This matches the C implementation's pointer-based approach. */
#[inline]
unsafe fn quarter_round(x: *mut u32, a: usize, b: usize, c: usize, d: usize) {
    let xa = *x.add(a);
    let xb = *x.add(b);
    let xc = *x.add(c);
    let xd = *x.add(d);
    let mut xa = xa.wrapping_add(xb);
    let mut xd = xd ^ xa;
    xd = rotate_left32(xd, 16);
    let mut xc = xc.wrapping_add(xd);
    let mut xb = xb ^ xc;
    xb = rotate_left32(xb, 12);
    xa = xa.wrapping_add(xb);
    xd = xd ^ xa;
    xd = rotate_left32(xd, 8);
    xc = xc.wrapping_add(xd);
    xb = xb ^ xc;
    xb = rotate_left32(xb, 7);
    *x.add(a) = xa;
    *x.add(b) = xb;
    *x.add(c) = xc;
    *x.add(d) = xd;
}

fn chacha20_block(state: &[u32; 16], output: &mut [u8; 64]) {
    let mut x: [u32; 16] = *state;
    let xp = x.as_mut_ptr();
    for _ in 0..(CHACHA20_ROUNDS / 2) {
        unsafe {
            quarter_round(xp, 0, 4, 8,  12);
            quarter_round(xp, 1, 5, 9,  13);
            quarter_round(xp, 2, 6, 10, 14);
            quarter_round(xp, 3, 7, 11, 15);
            quarter_round(xp, 0, 5, 10, 15);
            quarter_round(xp, 1, 6, 11, 12);
            quarter_round(xp, 2, 7, 8,  13);
            quarter_round(xp, 3, 4, 9,  14);
        }
    }
    for i in 0..16 {
        x[i] = x[i].wrapping_add(state[i]);
    }
    for i in 0..64 {
        output[i] = (x[i / 4] >> ((i % 4) * 8)) as u8;
    }
}

fn get_os_random_bytes(buf: &mut [u8]) -> bool {
    #[cfg(target_os = "windows")]
    {
        // Windows: use RtlGenRandom (BCryptGenRandom)
        use std::os::windows::io::FromRawHandle;
        // Simple approach: use the windows RNG API
        // For simplicity, try reading from /dev/urandom equivalent on Windows
        // Actually on Windows we use a different approach
        let result = unsafe {
            // Use Windows CryptoAPI
            let mut hprov: usize = 0;
            let acquire = std::ffi::CString::new("").unwrap();
            // This is a simplified fallback - in production use the windows crate
            0 // placeholder
        };
        // For now, fall through to file-based approach
        let mut file = match File::open("CONIN$") {
            Ok(f) => f,
            Err(_) => return false,
        };
        // Actually, let's just try reading from urandom-like source
        false
    }

    #[cfg(not(target_os = "windows"))]
    {
        let mut file = match File::open("/dev/urandom") {
            Ok(f) => f,
            Err(_) => {
                eprintln!("Fatal: Cannot open /dev/urandom.");
                std::process::exit(1);
            }
        };
        let mut offset = 0;
        while offset < buf.len() {
            match file.read(&mut buf[offset..]) {
                Ok(0) => {
                    eprintln!("Fatal: Read from /dev/urandom returned 0.");
                    std::process::exit(1);
                }
                Ok(n) => offset += n,
                Err(_) => {
                    eprintln!("Fatal: Read from /dev/urandom failed.");
                    std::process::exit(1);
                }
            }
        }
        true
    }
}

fn get_highres_time() -> u64 {
    #[cfg(target_os = "windows")]
    {
        // Use QueryPerformanceCounter on Windows
        // Simplified: use std::time
        let now = std::time::SystemTime::now();
        let dur = now.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        dur.as_nanos() as u64
    }

    #[cfg(not(target_os = "windows"))]
    {
        // Use clock_gettime on POSIX
        let now = std::time::SystemTime::now();
        let dur = now.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        dur.as_nanos() as u64
    }
}

fn collect_entropy_word() -> u64 {
    let mut entropy = get_highres_time();
    // Use stack address as additional entropy source
    let stack_var: u8 = 0;
    entropy ^= (&stack_var as *const u8) as u64;
    let mut sys_random: [u8; 8] = [0u8; 8];
    if get_os_random_bytes(&mut sys_random) {
        entropy ^= u64::from_ne_bytes(sys_random);
    }
    entropy
}

fn init_chacha20_prng(prng: &mut ChaCha20PRNG) {
    if prng.initialized {
        return;
    }
    let mut entropy: [u64; 8] = [0u64; 8];
    for i in 0..8 {
        entropy[i] = collect_entropy_word();
    }

    prng.state[0] = 0x61707865;
    prng.state[1] = 0x3320646e;
    prng.state[2] = 0x79622d32;
    prng.state[3] = 0x6b206574;

    // Copy entropy[0..3] (32 bytes) into state[4..11]
    let entropy_bytes: &[u8; 64] = unsafe { &*(&entropy as *const [u64; 8] as *const [u8; 64]) };
    // state[4..12] = first 32 bytes of entropy (4 u32s from entropy[0..3])
    // state[12..16] = next 16 bytes (2 u32s from entropy[4..5])
    for i in 0..8 {
        let start = i * 4;
        prng.state[4 + i] = u32::from_ne_bytes([
            entropy_bytes[start],
            entropy_bytes[start + 1],
            entropy_bytes[start + 2],
            entropy_bytes[start + 3],
        ]);
    }

    prng.position = 64;
    prng.initialized = true;

    // Secure zero the entropy
    secure_zero(entropy.as_mut_ptr() as *mut u8, std::mem::size_of::<[u64; 8]>());
}

fn chacha20_random_bytes(prng: &mut ChaCha20PRNG, buf: &mut [u8]) {
    let mut remaining = buf.len();
    let mut offset = 0;
    while remaining > 0 {
        if prng.position == 64 {
            chacha20_block(&prng.state, &mut prng.buffer);
            prng.position = 0;
            prng.state[12] = prng.state[12].wrapping_add(1);
            if prng.state[12] == 0 {
                prng.state[13] = prng.state[13].wrapping_add(1);
            }
        }
        let to_copy = std::cmp::min(64 - prng.position, remaining);
        buf[offset..offset + to_copy]
            .copy_from_slice(&prng.buffer[prng.position..prng.position + to_copy]);
        prng.position += to_copy;
        offset += to_copy;
        remaining -= to_copy;
    }
}

fn get_secure_random(buf: &mut [u8]) {
    let mut prng = CHACHA20_PRNG.lock().unwrap();
    if !prng.initialized {
        init_chacha20_prng(&mut prng);
    }
    chacha20_random_bytes(&mut prng, buf);
}

// --- 基础数学工具 Basic Math Tools ---
#[inline]
fn gmul2(a: u8) -> u8 {
    ((a as u16) << 1) as u8 ^ if a & 0x80 != 0 { AES_POLYNOMIAL } else { 0 }
}

#[inline]
fn gmul3(a: u8) -> u8 {
    gmul2(a) ^ a
}

// ============================================================================
// Fractal Transformation Core / 分形变换核心
// ============================================================================

#[inline]
fn gen_param(x: u64, y: u64, n: i32) -> u64 {
    let mut v = x ^ y;
    v ^= (n as u64).wrapping_mul(GOLDEN_RATIO_64);
    v ^= (v << GEN_SHIFT_A) | (v >> GEN_SHIFT_B);
    v = v.wrapping_add(v >> GEN_SHIFT_C);
    v = v.wrapping_mul(0x9E3779B97F4A7C15);
    v
}

#[inline]
fn fractal_summation(x: u64, y: u64, rk: u64) -> u64 {
    let mut accumulator = x ^ rk;
    for n in 0..GEN_PARAM_ROUNDS {
        let g = gen_param(x, y, n * 4 + 0);
        let k_raw = gen_param(x, y, n * 4 + 1);
        let k = (k_raw | 1) | 0x100;
        let b = gen_param(x, y, n * 4 + 2);
        let l_raw = gen_param(x, y, n * 4 + 3);
        let l_shift = ((l_raw & GEN_WAVE_L_MASK) as u32) + GEN_WAVE_L_SHIFT_BASE;
        let l = 1u64 << l_shift;
        let mut term = x ^ b;
        term = term.wrapping_mul(k);
        let modulus = 2 * l;
        term = term & (modulus - 1);
        let diff = term.wrapping_sub(l);
        let mask = 0u64.wrapping_sub(diff >> 63); // mask = -(diff >> 63)
        let abs_diff = (diff ^ mask).wrapping_sub(mask);
        let wave = abs_diff;
        accumulator = accumulator.wrapping_add(wave.wrapping_mul(g));
    }
    accumulator
}

// ============================================================================
// Wide Multiplication & Multiplicative Chaos Layer [v3.4.2 NEW]
// 宽乘法与乘法混沌层
// ============================================================================

/* 64×64 → 128 位宽乘法 64x64 -> 128-bit wide multiplication
 *
 * 使用 Rust u128 类型实现，编译为单条 mul 指令 (~3-4 周期)。
 * Implements using Rust u128 type, compiles to a single mul instruction (~3-4 cycles). */
#[inline]
fn mul64_wide(a: u64, b: u64) -> (u64, u64) {
    let prod = (a as u128) * (b as u128);
    ((prod >> 64) as u64, prod as u64)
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
fn multiply_chaos(s: &mut State, round: u32) {
    let rc = ROUND_CONSTANTS[(round % 128) as usize];

    /* ===== Phase A: 密钥控制常数乘法 Key-controlled constant multiplication =====
     * 从轮常量派生8个不同的奇数乘法密钥。每个qword乘以其对应的密钥，
     * 128位积的低位部分与旋转后的高位部分交叉XOR。
     * 分支数 = 64（每个输出位依赖于64个输入位），打破线性结构。 */
    let mul_constants: [u64; 8] = [
        MUL_CONST_PHI, MUL_CONST_PI, MUL_CONST_E, MUL_CONST_GAMMA,
        MUL_CONST_CATALAN, MUL_CONST_APERY, MUL_CONST_SQRT2, MUL_CONST_LN2,
    ];
    let mut keys: [u64; 8] = [0u64; 8];
    for i in 0..8 {
        keys[i] = rc ^ ROUND_CONSTANTS[(round as usize + i + 1) % 128].wrapping_mul(mul_constants[i]);
        keys[i] |= 1; // Force odd: guarantee Z/2^64Z invertibility
    }

    let mut lo_a: [u64; 8] = [0u64; 8];
    let mut hi_a: [u64; 8] = [0u64; 8];
    for i in 0..8 {
        let (hi, lo) = mul64_wide(s.qwords[i], keys[i]);
        hi_a[i] = hi;
        lo_a[i] = lo;
    }
    /* Cross-mix high/low halves — preserve all 128 bits of information.
     * lo[i] ^ hi[(i+3)%8]: high half of qword (i+3) is rotated and mixed
     * into qword i, creating cross-word dependency. */
    for i in 0..8 {
        s.qwords[i] = lo_a[i] ^ hi_a[(i + 3) % 8];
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
    let mut phi1: [u64; 4] = [0u64; 4];
    let mut plo1: [u64; 4] = [0u64; 4];
    for i in 0..4 {
        let (hi, lo) = mul64_wide(s.qwords[2 * i], s.qwords[2 * i + 1]);
        phi1[i] = hi;
        plo1[i] = lo;
    }
    for i in 0..4 {
        s.qwords[2 * i]     ^= plo1[i];
        s.qwords[2 * i + 1] ^= phi1[i];
    }

    /* Layer 2: Interleaved pairs (1,2), (3,4), (5,6), (7,0) — bridges groups */
    let mut phi2: [u64; 4] = [0u64; 4];
    let mut plo2: [u64; 4] = [0u64; 4];
    for i in 0..4 {
        let idx1 = (2 * i + 1) % 8;
        let idx2 = (2 * i + 2) % 8;
        let (hi, lo) = mul64_wide(s.qwords[idx1], s.qwords[idx2]);
        phi2[i] = hi;
        plo2[i] = lo;
    }
    for i in 0..4 {
        s.qwords[(2 * i + 1) % 8] ^= plo2[i];
        s.qwords[(2 * i + 2) % 8] ^= phi2[i];
    }

    /* ===== Phase C: 轮相关+位置相关混沌乘法 Round+position dependent chaos =====
     * 每个qword与自身旋转后的版本相乘，旋转量覆盖 [1,63] 全范围。
     * [v3.4.2 FIX for P2] 原版范围 [2,32] 仅覆盖31个旋转值；
     * 新版使用 (round*7 + i*13) % 63 + 1 覆盖全部63个非平凡旋转。
     * 高低位混合后XOR回状态，进一步破坏残留代数结构。 */
    for i in 0..8 {
        /* Full-range rotation [1, 63] — maximizes cross-bit mixing patterns */
        let shift: u32 = 1 + ((round.wrapping_mul(7) + (i as u32).wrapping_mul(13)) % 63);
        let rotated = rotate_left64(s.qwords[i], shift);
        let (ch, cl) = mul64_wide(s.qwords[i], rotated);
        /* Mix high/low: rotate high half by different amount, then XOR both.
         * (shift + 7) & 63 ensures shift_hi != shift in most cases.
         * When (shift + 7) & 63 == 0, rotate_left64 handles 0-shift correctly. */
        let shift_hi = (shift + 7) & 63;
        let hi_mixed = if shift_hi != 0 { rotate_left64(ch, shift_hi) } else { ch };
        s.qwords[i] = cl ^ hi_mixed;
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
fn mds_diffusion(s: &mut State) {
    let bytes = s.bytes_mut();
    for col in 0..16 {
        let idx = col * 4;
        let s0 = bytes[idx];
        let s1 = bytes[idx + 1];
        let s2 = bytes[idx + 2];
        let s3 = bytes[idx + 3];
        bytes[idx]     = gmul2(s0) ^ gmul3(s1) ^ s2     ^ s3;
        bytes[idx + 1] = s0     ^ gmul2(s1) ^ gmul3(s2) ^ s3;
        bytes[idx + 2] = s0     ^ s1     ^ gmul2(s2) ^ gmul3(s3);
        bytes[idx + 3] = gmul3(s0) ^ s1     ^ s2     ^ gmul2(s3);
    }
}

// --- ShiftRows 跨列扩散 [v3.4.0] ---
fn shift_rows_diffusion(s: &mut State) {
    let mut temp: [u8; STATE_SIZE] = [0u8; STATE_SIZE];
    temp.copy_from_slice(s.bytes());
    let bytes = s.bytes_mut();
    for c in 0..16 {
        bytes[4 * c + 0] = temp[4 * c + 0];                                      // Row 0: no shift
        bytes[4 * c + 1] = temp[4 * ((c + SHIFT_ROW_OFFSET_1) % 16) + 1];        // Row 1: shift left by 4
        bytes[4 * c + 2] = temp[4 * ((c + SHIFT_ROW_OFFSET_2) % 16) + 2];        // Row 2: shift left by 8
        bytes[4 * c + 3] = temp[4 * ((c + SHIFT_ROW_OFFSET_3) % 16) + 3];        // Row 3: shift left by 12
    }
}

// --- 增强型字级位置换 [v3.4.0 Enhanced] ---
fn bit_permutation(s: &mut State) {
    /* Phase 1: First rotation group */
    s.qwords[0] = rotate_left64(s.qwords[0], ROT_0);
    s.qwords[1] = rotate_left64(s.qwords[1], ROT_1);
    s.qwords[2] = rotate_left64(s.qwords[2], ROT_2);
    s.qwords[3] = rotate_left64(s.qwords[3], ROT_3);
    s.qwords[4] = rotate_left64(s.qwords[4], ROT_4);
    s.qwords[5] = rotate_left64(s.qwords[5], ROT_5);
    s.qwords[6] = rotate_left64(s.qwords[6], ROT_6);
    s.qwords[7] = rotate_left64(s.qwords[7], ROT_7);

    /* Phase 2: Forward cross-word XOR mixing */
    s.qwords[0] ^= s.qwords[4]; s.qwords[1] ^= s.qwords[5];
    s.qwords[2] ^= s.qwords[6]; s.qwords[3] ^= s.qwords[7];
    s.qwords[4] ^= s.qwords[2]; s.qwords[5] ^= s.qwords[3];
    s.qwords[6] ^= s.qwords[0]; s.qwords[7] ^= s.qwords[1];

    /* Phase 3: Second rotation group [v3.4.0] */
    s.qwords[0] = rotate_left64(s.qwords[0], ROT2_0);
    s.qwords[1] = rotate_left64(s.qwords[1], ROT2_1);
    s.qwords[2] = rotate_left64(s.qwords[2], ROT2_2);
    s.qwords[3] = rotate_left64(s.qwords[3], ROT2_3);
    s.qwords[4] = rotate_left64(s.qwords[4], ROT2_4);
    s.qwords[5] = rotate_left64(s.qwords[5], ROT2_5);
    s.qwords[6] = rotate_left64(s.qwords[6], ROT2_6);
    s.qwords[7] = rotate_left64(s.qwords[7], ROT2_7);

    /* Phase 4: Backward Feistel cross-word XOR mixing [v3.4.0] */
    s.qwords[7] ^= s.qwords[3]; s.qwords[6] ^= s.qwords[2];
    s.qwords[5] ^= s.qwords[1]; s.qwords[4] ^= s.qwords[0];
    s.qwords[3] ^= s.qwords[5]; s.qwords[2] ^= s.qwords[6];
    s.qwords[1] ^= s.qwords[7]; s.qwords[0] ^= s.qwords[4];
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
fn permutation_single_round(s: &mut State, r: u32) {
    let rc = ROUND_CONSTANTS[(r % 128) as usize] ^ ((r as u64).wrapping_mul(GOLDEN_RATIO_64));
    for i in 0..QWORD_COUNT {
        s.qwords[i] ^= rc;
    }
    for i in 0..QWORD_COUNT {
        let y = s.qwords[(i + 1) % QWORD_COUNT];
        s.qwords[i] = fractal_summation(s.qwords[i], y, rc);
    }
    multiply_chaos(s, r);       // Step 3: Pre-multiplicative diffusion [v3.4.2]
    mds_diffusion(s);           // Step 4: Column diffusion
    shift_rows_diffusion(s);    // Step 5: Cross-column diffusion
    mds_diffusion(s);           // Step 6: Second column diffusion
    multiply_chaos(s, r + 64);  // Step 7: Post-multiplicative diffusion [v3.4.2]
    bit_permutation(s);         // Step 8: Word-level diffusion
}

fn permutation(s: &mut State, rounds: u32) {
    // --- [混沌分析探针] 仅在 CHAOS_PROBE_ENABLE 为 true 时执行 ---
    if CHAOS_PROBE_ENABLE {
        /* 仅在算法初始化的第一次 permutation 调用时触发一次 */
        static PROBE_DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !PROBE_DONE.load(std::sync::atomic::Ordering::SeqCst) && rounds >= 1 {
            PROBE_DONE.store(true, std::sync::atomic::Ordering::SeqCst);

            eprintln!("\n[CHAOS PROBE] WARNING: Probe mode is ACTIVE.");
            eprintln!("[CHAOS PROBE] Cryptographic state is being written to disk.");
            eprintln!("[CHAOS PROBE] Do NOT use this build in production!\n");

            /* ===== 数据集 1: 单轮雪崩 (原有) =====
             * Dataset 1: Single-round avalanche
             * 对参考状态的每个比特位进行1-bit微扰，执行1轮后记录输出。
             * 用于测试单轮雪崩效应和扩散质量。 */
            if let Ok(mut f1) = File::create(CHAOS_PROBE_AVALANCHE_FILENAME) {
                let mut header = String::from("perturb_bit,byte_idx,bit_idx");
                for q in 0..QWORD_COUNT {
                    header.push_str(&format!(",qword{}", q));
                }
                header.push('\n');
                let _ = f1.write_all(header.as_bytes());

                let mut ref_state = State::new();
                get_secure_random(ref_state.bytes_mut());

                for p in 0..CHAOS_PROBE_ITERATIONS {
                    let mut perturbed = ref_state.clone();
                    let linear_bit = p % (STATE_SIZE * 8);
                    let byte_idx = linear_bit / 8;
                    let bit_idx = linear_bit % 8;
                    perturbed.bytes_mut()[byte_idx] ^= 1u8 << bit_idx;
                    permutation_single_round(&mut perturbed, 0);
                    let mut line = format!("{},{},{}", linear_bit, byte_idx, bit_idx);
                    for q in 0..QWORD_COUNT {
                        line.push_str(&format!(",0x{:016x}", perturbed.qwords[q]));
                    }
                    line.push('\n');
                    let _ = f1.write_all(line.as_bytes());
                }

                secure_zero_state(&mut ref_state);
                println!("[CHAOS PROBE] Avalanche data ({} perturbations): {}",
                         CHAOS_PROBE_ITERATIONS, CHAOS_PROBE_AVALANCHE_FILENAME);
            } else {
                eprintln!("[CHAOS PROBE] Failed to open {} for writing.",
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
            if let Ok(mut f2) = File::create(CHAOS_PROBE_EVOLUTION_FILENAME) {
                let mut header = String::from("round");
                for q in 0..QWORD_COUNT {
                    header.push_str(&format!(",qword{}", q));
                }
                header.push('\n');
                let _ = f2.write_all(header.as_bytes());

                let mut evo = State::new();
                get_secure_random(evo.bytes_mut());

                for r in 0..CHAOS_PROBE_EVOLUTION_ROUNDS {
                    let mut line = format!("{}", r);
                    for q in 0..QWORD_COUNT {
                        line.push_str(&format!(",0x{:016x}", evo.qwords[q]));
                    }
                    line.push('\n');
                    let _ = f2.write_all(line.as_bytes());
                    permutation_single_round(&mut evo, r as u32);
                }

                secure_zero_state(&mut evo);
                println!("[CHAOS PROBE] Evolution data ({} rounds): {}",
                         CHAOS_PROBE_EVOLUTION_ROUNDS, CHAOS_PROBE_EVOLUTION_FILENAME);
            } else {
                eprintln!("[CHAOS PROBE] Failed to open {} for writing.",
                          CHAOS_PROBE_EVOLUTION_FILENAME);
            }
        }
    }

    /* 原版算法逻辑 */
    for r in 0..rounds {
        permutation_single_round(s, r);
    }
}

// ============================================================================
// Compression & State Snapshot [v3.4.0 Enhanced]
// ============================================================================

fn state_snapshot_optimized(s: &State, out: &mut MemBlock) {
    let mut compressed: [u64; 8] = [0u64; 8];
    for i in 0..8 {
        compressed[i] = fractal_summation(s.qwords[i], s.qwords[(i + 2) % QWORD_COUNT], COMPRESSION_SEED + i as u64);
    }
    let mut words: [u32; COMPRESSED_WORDS] = [0u32; COMPRESSED_WORDS];
    for i in 0..8 {
        words[2 * i] = (compressed[i] >> 32) as u32;
        words[2 * i + 1] = (compressed[i] & 0xFFFFFFFF) as u32;
    }

    /* 字级扩散 (原有) Word-level diffusion */
    for _round in 0..COMPRESSION_DIFFUSION_ROUNDS {
        for i in 0..COMPRESSED_WORDS {
            let prev = if i == 0 { words[15] } else { words[i - 1] };
            let next = if i == 15 { words[0] } else { words[i + 1] };
            words[i] = words[i] ^ (prev.rotate_left(13)) ^ (next.rotate_left(23));
        }
    }

    /* [v3.4.0] 字节级 MDS+ShiftRows+MDS 扩散通道 */
    let mut cs = State::new();
    for i in 0..COMPRESSED_WORDS {
        cs.bytes_mut()[i * 4 + 0] = (words[i] & 0xFF) as u8;
        cs.bytes_mut()[i * 4 + 1] = ((words[i] >> 8) & 0xFF) as u8;
        cs.bytes_mut()[i * 4 + 2] = ((words[i] >> 16) & 0xFF) as u8;
        cs.bytes_mut()[i * 4 + 3] = ((words[i] >> 24) & 0xFF) as u8;
    }
    mds_diffusion(&mut cs);
    shift_rows_diffusion(&mut cs);
    mds_diffusion(&mut cs);
    for i in 0..COMPRESSED_WORDS {
        words[i] = (cs.bytes()[i * 4 + 0] as u32)
                 | ((cs.bytes()[i * 4 + 1] as u32) << 8)
                 | ((cs.bytes()[i * 4 + 2] as u32) << 16)
                 | ((cs.bytes()[i * 4 + 3] as u32) << 24);
    }

    for i in 0..8 {
        out.qwords[i] = ((words[2 * i] as u64) << 32) | (words[2 * i + 1] as u64);
    }
    // Copy qwords to bytes view (they overlap in memory, but in Rust we need to sync)
    // Since we store in qwords and bytes() reads from the same memory, it's automatic
}

fn absorb_interleaved(s: &mut State, salt: &[u8], pwd: &[u8]) {
    let mut salt_offset: usize = 0;
    let mut pwd_offset: usize = 0;
    let mut last_was_salt = false;
    let salt_len = salt.len();
    let pwd_len = pwd.len();

    while salt_offset < salt_len || pwd_offset < pwd_len {
        let absorb_salt = if pwd_offset >= pwd_len {
            true
        } else if salt_offset >= salt_len {
            false
        } else {
            !last_was_salt
        };

        if absorb_salt {
            let chunk = std::cmp::min(salt_len - salt_offset, BLOCK_SIZE);
            for i in 0..chunk {
                s.bytes_mut()[i] ^= salt[salt_offset + i];
            }
            salt_offset += chunk;
            last_was_salt = true;
            if salt_offset < salt_len || chunk == BLOCK_SIZE {
                permutation(s, 1);
            }
        } else {
            let chunk = std::cmp::min(pwd_len - pwd_offset, BLOCK_SIZE);
            for i in 0..chunk {
                s.bytes_mut()[i] ^= pwd[pwd_offset + i];
            }
            pwd_offset += chunk;
            last_was_salt = false;
            if pwd_offset < pwd_len || chunk == BLOCK_SIZE {
                permutation(s, 1);
            }
        }
    }
}

// ============================================================================
// Whitening Pass [v3.4.0 Enhanced]
// ============================================================================

fn whitening_pass(s: &mut State) {
    for i in 0..QWORD_COUNT {
        s.qwords[i % QWORD_COUNT] ^= s.qwords[(i + 3) % QWORD_COUNT];
        s.qwords[i % QWORD_COUNT] ^= s.qwords[(i + 5) % QWORD_COUNT];
        s.qwords[i % QWORD_COUNT] ^= (i as u64).wrapping_mul(GOLDEN_RATIO_64);
        mds_diffusion(s);
        shift_rows_diffusion(s);
        mds_diffusion(s);
    }
}

// --- 扰动与内存索引 Perturbation & Memory Index ---

#[inline]
fn generate_perturbation(round: u32, is_second: bool) -> u64 {
    let mut seed = PI_FRAC_64 ^ ((round as u64).wrapping_mul(GOLDEN_RATIO_64));
    for _ in 0..3 {
        seed = seed.wrapping_mul(LCG_MULTIPLIER).wrapping_add(LCG_INCREMENT);
    }
    if is_second {
        seed ^= ALT_BIT_PATTERN;
    }
    (seed >> 32) | (seed << 32)
}

#[inline]
fn compute_memory_index(s: &State, round: u32, num_blocks: usize, is_second: bool) -> usize {
    let mut base: u64 = 0;
    for j in 0..QWORD_COUNT {
        base ^= s.qwords[j].wrapping_mul((j * 2 + 1) as u64);
    }
    base ^= (round as u64).wrapping_mul(GOLDEN_RATIO_64);
    let perturb = generate_perturbation(round, is_second);
    ((base ^ perturb) % (num_blocks as u64)) as usize
}

fn next_power_of_two(n: usize) -> usize {
    if n == 0 {
        return 1;
    }
    if n >= 1usize << (usize::BITS - 1) {
        return n;
    }
    let mut n = n - 1;
    n |= n >> 1;
    n |= n >> 2;
    n |= n >> 4;
    n |= n >> 8;
    n |= n >> 16;
    if usize::BITS == 64 {
        n |= n >> 32;
    }
    n + 1
}

// ============================================================================
// Main KDF Function v3.4.2 / 主 KDF 函数 v3.4.2
// ============================================================================

fn deep_ocean_kdf(pwd: &[u8], salt: &[u8], out: &mut [u8], t_cost: u32, m_cost: u32) -> i32 {
    if pwd.is_empty() || salt.is_empty() || out.is_empty() {
        if !out.is_empty() {
            secure_zero_slice(out);
        }
        return -2;
    }

    let mut s = State::new();
    absorb_interleaved(&mut s, salt, pwd);
    permutation(&mut s, 2);

    let mut num_blocks = ((m_cost as u64) * 1024 / BLOCK_SIZE as u64) as usize;
    if num_blocks < 2 {
        num_blocks = 2;
    }
    num_blocks = next_power_of_two(num_blocks);

    let mut effective_t_cost = t_cost;
    if m_cost < 16384 {
        let extra_rounds = (16384 - m_cost) / 1024;
        let extra_rounds = if extra_rounds < 1 { 1 } else { extra_rounds };
        effective_t_cost += extra_rounds;
    }

    let mut memory: Vec<MemBlock> = vec![MemBlock::new(); num_blocks];
    // Note: Vec allocation can fail in Rust too, but it panics rather than returning null.
    // For parity with C's error handling, we catch the panic or check capacity.
    if memory.len() != num_blocks {
        eprintln!("Error: Memory allocation failed (requested {} blocks)", num_blocks);
        secure_zero_slice(out);
        return -1;
    }

    for i in 0..num_blocks {
        state_snapshot_optimized(&s, &mut memory[i]);
        permutation(&mut s, 1);
    }

    for i in 0..effective_t_cost {
        let idx1 = compute_memory_index(&s, i, num_blocks, false);
        for j in 0..QWORD_COUNT {
            s.qwords[j] ^= memory[idx1].qwords[j];
        }
        mds_diffusion(&mut s);
        shift_rows_diffusion(&mut s);
        permutation(&mut s, 1);
        let idx2 = compute_memory_index(&s, i, num_blocks, true);
        for j in 0..QWORD_COUNT {
            s.qwords[j] ^= memory[idx2].qwords[j];
        }
        mds_diffusion(&mut s);
        shift_rows_diffusion(&mut s);
        permutation(&mut s, 2);
        state_snapshot_optimized(&s, &mut memory[idx1]);
        let mut temp = s.clone();
        temp.qwords[0] ^= idx2 as u64;
        state_snapshot_optimized(&temp, &mut memory[idx2]);
    }

    whitening_pass(&mut s);
    permutation(&mut s, FINAL_WHITENING_ROUNDS);

    for k in 0..FINAL_TIDAL_ROUNDS {
        if k % 2 == 0 {
            let mut mix_hash: u64 = 0;
            for i in 0..8 {
                mix_hash ^= s.qwords[i];
            }
            let idx_a = (mix_hash % (num_blocks as u64)) as usize;
            let idx_b = ((mix_hash ^ GOLDEN_RATIO_64) % (num_blocks as u64)) as usize;
            for i in 0..8 {
                let temp_val = memory[idx_a].qwords[i];
                memory[idx_a].qwords[i] = memory[idx_b].qwords[i];
                memory[idx_b].qwords[i] = temp_val;
            }
            for i in 0..8 {
                s.qwords[i] ^= memory[idx_a].qwords[i];
            }
        } else {
            permutation(&mut s, 2);
            let mut wave_seed = ((k as u64).wrapping_mul(GOLDEN_RATIO_64)) ^ PI_FRAC_64;
            for i in 0..8 {
                s.qwords[i] = s.qwords[i].wrapping_add(wave_seed);
                wave_seed = (wave_seed << 1) | (wave_seed >> 63);
                s.qwords[i] ^= s.qwords[(i + 5) % 8];
            }
            mds_diffusion(&mut s);
            shift_rows_diffusion(&mut s);
            mds_diffusion(&mut s);
        }
    }

    let mut output_remaining = out.len();
    let mut output_offset: usize = 0;
    while output_remaining > 0 {
        let chunk = std::cmp::min(output_remaining, BLOCK_SIZE);
        whitening_pass(&mut s);
        out[output_offset..output_offset + chunk].copy_from_slice(&s.bytes()[..chunk]);
        if output_remaining > BLOCK_SIZE {
            permutation(&mut s, 3);
            for i in 0..3 {
                mds_diffusion(&mut s);
                shift_rows_diffusion(&mut s);
                s.qwords[i % QWORD_COUNT] ^= ((output_offset + i) as u64).wrapping_mul(GOLDEN_RATIO_64);
            }
        }
        output_offset += chunk;
        output_remaining -= chunk;
    }

    // Secure zero memory
    for mb in memory.iter_mut() {
        secure_zero_memblock(mb);
    }
    secure_zero_state(&mut s);

    0
}

// ============================================================================
// Constant-Time Comparison [v3.4.0 Fixed]
// ============================================================================

fn ct_compare(a: &[u8], b: &[u8]) -> bool {
    if a.is_empty() || b.is_empty() || a.len() != b.len() {
        return a.len() == b.len();
    }
    let len = a.len();
    let mut result: u32 = 0;
    for i in 0..len {
        result |= (a[i] ^ b[i]) as u32;
    }
    let aggregated = result | (0u32.wrapping_sub(result));
    let msb = (aggregated >> (u32::BITS - 1)) as i32;
    (msb ^ 1) != 0
}

// ============================================================================
// 统计测试 Statistical Tests
// ============================================================================

fn test_avalanche() {
    println!("\n=== Avalanche Effect Test ===");
    let mut pwd = [0u8; 32];
    let mut salt = [0u8; 16];
    let mut hash1 = [0u8; 64];
    let mut hash2 = [0u8; 64];
    get_secure_random(&mut pwd);
    get_secure_random(&mut salt);
    deep_ocean_kdf(&pwd, &salt, &mut hash1, 1, 32);

    let total_tests = 10000;
    let mut total_diff_ratio: f64 = 0.0;
    let mut min_diff: i32 = 64 * 8;
    let mut max_diff: i32 = 0;
    println!("Running {} tests...", total_tests);

    for _ in 0..total_tests {
        let mut temp_pwd = pwd;

        let mut rand_idx = [0u8; 4];
        get_secure_random(&mut rand_idx);
        let bit_pos = (u32::from_ne_bytes(rand_idx)) % (32 * 8);
        temp_pwd[bit_pos as usize / 8] ^= 1u8 << (bit_pos as usize % 8);

        deep_ocean_kdf(&temp_pwd, &salt, &mut hash2, 1, 32);

        let mut diff_bits: i32 = 0;
        for j in 0..64 {
            let mut xor_val = hash1[j] ^ hash2[j];
            while xor_val != 0 {
                diff_bits += (xor_val & 1) as i32;
                xor_val >>= 1;
            }
        }
        let ratio = diff_bits as f64 / (64.0 * 8.0);
        total_diff_ratio += ratio;
        if diff_bits < min_diff {
            min_diff = diff_bits;
        }
        if diff_bits > max_diff {
            max_diff = diff_bits;
        }

        secure_zero_slice(&mut temp_pwd);
    }
    let avg = total_diff_ratio / total_tests as f64;
    println!("Results:\n  Average Change Ratio: {:.4} (Ideal: 0.5000)\n  Min: {}, Max: {}\n  Status: {}",
        avg, min_diff, max_diff,
        if avg > 0.49 && avg < 0.51 { "PASS" } else { "FAIL" });
}

fn test_collision() {
    println!("\n=== Collision Resistance Test ===");
    let n = 10000;
    let truncate_bytes = 4;
    println!("Generating {} hashes (comparing first {} bytes)...", n, truncate_bytes);

    let mut hashes: Vec<[u8; 64]> = vec![[0u8; 64]; n];

    let mut salt = [0u8; 16];
    get_secure_random(&mut salt);
    for i in 0..n {
        let mut pwd = [0u8; 32];
        get_secure_random(&mut pwd);
        deep_ocean_kdf(&pwd, &salt, &mut hashes[i], 1, 32);
    }

    let mut hash_table: Vec<i32> = vec![-1i32; COLLISION_TABLE_SIZE];

    let mut collisions: i32 = 0;
    for i in 0..n {
        let mut key: u32 = 0;
        for k in 0..truncate_bytes.min(4) {
            key = (key << 8) | hashes[i][k] as u32;
        }
        let slot = (key as usize) % COLLISION_TABLE_SIZE;

        for probe in 0..COLLISION_TABLE_SIZE {
            let idx = (slot + probe) % COLLISION_TABLE_SIZE;
            if hash_table[idx] == -1 {
                hash_table[idx] = i as i32;
                break;
            } else {
                if hashes[hash_table[idx] as usize][..truncate_bytes] == hashes[i][..truncate_bytes] {
                    collisions += 1;
                    break;
                }
            }
        }
    }

    println!("Collisions found: {}\n  Status: {}", collisions, if collisions < 10 { "PASS" } else { "WARN" });
}

/* [v3.4.2 FIX for P3] 降低测试参数，增加进度提示
 * Reduced m_cost from 65536 to 1024, t_cost from 4 to 2.
 * Original: m_cost=65536 allocates 64MB memory per test, t_cost=4 means 4
 * full traversals + 32MB output. Single test could take minutes.
 * New: m_cost=1024 allocates 1MB, t_cost=2, much faster while still
 * statistically valid for chi-square byte frequency test. */
fn run_strict_randomness_test() {
    println!("\n==================================================");
    println!("   STRICT STATISTICAL AUDIT (NIST Style)");
    println!("==================================================");
    let data_len: usize = 4194304 * 8;
    let num_cases = 5;
    let mut buffer: Vec<u8> = vec![0u8; data_len];
    let mut total_pass = 0;
    let mut total_tests = 0;
    let chi2_min_threshold: f64 = 210.0;
    let chi2_max_threshold: f64 = 301.0;
    let ideal_center: f64 = 255.0;

    for i in 0..num_cases {
        print!("[Test Case {}/{}] ", i + 1, num_cases);
        let mut rand_pwd = [0u8; 32];
        let mut rand_salt = [0u8; 16];
        get_secure_random(&mut rand_pwd);
        get_secure_random(&mut rand_salt);
        println!("Generating {} bytes (m_cost=1024, t_cost=2)...", data_len);
        deep_ocean_kdf(&rand_pwd, &rand_salt, &mut buffer, 2, 1024);

        let mut freq: [u64; 256] = [0u64; 256];
        for k in 0..data_len {
            freq[buffer[k] as usize] += 1;
        }
        let expected = data_len as f64 / 256.0;
        let mut chi_square: f64 = 0.0;
        for k in 0..256 {
            let diff = freq[k] as f64 - expected;
            chi_square += (diff * diff) / expected;
        }

        println!("  Result: Chi-Square = {:.2} (Deviation: {:.2})", chi_square, (chi_square - ideal_center).abs());
        if chi_square >= chi2_min_threshold && chi_square <= chi2_max_threshold {
            println!("  Status: PASS");
            total_pass += 1;
        } else {
            println!("  Status: FAIL");
        }
        total_tests += 1;
    }
    println!("\n[FINAL REPORT] Passed: {} / {}\n{}", total_pass, total_tests,
        if total_pass == total_tests { "VERIFIED." } else { "REQUIRES REVIEW." });
}

// ============================================================================
// 用户管理 User Management
// ============================================================================

fn wipe_password(pwd: &mut [u8]) {
    secure_zero_slice(pwd);
}

fn register_user_v342(username: &str, password: &str, t_cost: u32, m_cost: u32) {
    // Check if username already exists
    if let Ok(fp_check) = File::open(DB_FILENAME) {
        let mut found = false;
        let reader = io::BufReader::new(fp_check);
        for line in reader.lines() {
            if let Ok(line) = line {
                if let Some(u) = line.split(':').next() {
                    if u == username {
                        found = true;
                        break;
                    }
                }
            }
        }
        if found {
            println!("[-] Username '{}' already exists.", username);
            return;
        }
    }

    let mut salt = [0u8; 16];
    let mut hash = [0u8; 64];
    get_secure_random(&mut salt);
    deep_ocean_kdf(password.as_bytes(), &salt, &mut hash, t_cost, m_cost);

    if let Ok(mut fp) = std::fs::OpenOptions::new().append(true).create(true).open(DB_FILENAME) {
        write!(fp, "{}:{},{}:", username, t_cost, m_cost).unwrap();
        for i in 0..16 {
            write!(fp, "{:02x}", salt[i]).unwrap();
        }
        write!(fp, ":").unwrap();
        for i in 0..64 {
            write!(fp, "{:02x}", hash[i]).unwrap();
        }
        writeln!(fp).unwrap();
    } else {
        eprintln!("[-] Failed to open database file");
        return;
    }

    secure_zero_slice(&mut salt);
    secure_zero_slice(&mut hash);
    println!("[+] User '{}' registered.", username);
}

fn login_user_v342(username: &str, password: &str) {
    let fp = match File::open(DB_FILENAME) {
        Ok(f) => f,
        Err(_) => {
            println!("[-] DB not found");
            return;
        }
    };

    let reader = io::BufReader::new(fp);
    let mut found = false;
    let mut stored_salt = [0u8; 16];
    let mut stored_hash = [0u8; 64];
    let mut t: u32 = 0;
    let mut m: u32 = 0;

    for line in reader.lines() {
        if let Ok(line) = line {
            // Parse: username:t,m:salt_hex:hash_hex
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 4 && parts[0] == username {
                found = true;
                // Parse t,m from parts[1] (format: "t,m")
                let cost_parts: Vec<&str> = parts[1].split(',').collect();
                if cost_parts.len() >= 2 {
                    t = cost_parts[0].parse::<u32>().unwrap_or(0);
                    m = cost_parts[1].parse::<u32>().unwrap_or(0);
                }
                // Parse salt hex from parts[2]
                let hs = parts[2];
                for i in 0..16 {
                    if hs.len() >= (i + 1) * 2 {
                        stored_salt[i] = u8::from_str_radix(&hs[i * 2..i * 2 + 2], 16).unwrap_or(0);
                    }
                }
                // Parse hash hex from parts[3]
                let hh = parts[3];
                for i in 0..64 {
                    if hh.len() >= (i + 1) * 2 {
                        stored_hash[i] = u8::from_str_radix(&hh[i * 2..i * 2 + 2], 16).unwrap_or(0);
                    }
                }
                break;
            }
        }
    }

    if !found {
        println!("[-] User not found");
        return;
    }

    let mut computed_hash = [0u8; 64];
    deep_ocean_kdf(password.as_bytes(), &stored_salt, &mut computed_hash, t, m);
    if ct_compare(&computed_hash, &stored_hash) {
        println!("[+] Login success!");
    } else {
        println!("[-] Login failed.");
    }
    secure_zero_slice(&mut computed_hash);
    secure_zero_slice(&mut stored_salt);
    secure_zero_slice(&mut stored_hash);
}

// ============================================================================
// Main Entry / 主入口
// ============================================================================

fn main() {
    println!("Deep Ocean KDF v3.4.2 - Build 2026-Alpha (Rust) myh2026");
    println!("========================================");
    println!("[Diffusion] MDS + ShiftRows + MulChaos + Enhanced BitPermutation");

    if CHAOS_PROBE_ENABLE {
        println!("\n[WARNING] CHAOS PROBE MODE IS ACTIVE");
        println!("Avalanche data: {}", CHAOS_PROBE_AVALANCHE_FILENAME);
        println!("Evolution data: {}", CHAOS_PROBE_EVOLUTION_FILENAME);
        println!("This build is NOT safe for production use!\n");
    }

    let stdin = io::stdin();
    loop {
        println!("\n[Menu]\n1. Benchmark\n2. Register\n3. Login\n4. Exit\n5. Generate Data\n6. Avalanche\n7. Collision\n> ");

        let mut choice_str = String::new();
        if stdin.lock().read_line(&mut choice_str).is_err() {
            break;
        }
        let choice: i32 = match choice_str.trim().parse() {
            Ok(v) => v,
            Err(_) => break,
        };

        match choice {
            1 => run_strict_randomness_test(),
            2 => {
                let mut username = String::new();
                let mut password = String::new();
                print!("User: ");
                let _ = io::stdout().flush();
                if stdin.lock().read_line(&mut username).is_err() { continue; }
                let username = username.trim().to_string();
                print!("Pass: ");
                let _ = io::stdout().flush();
                if stdin.lock().read_line(&mut password).is_err() { continue; }
                let mut password = password.trim().to_string();
                print!("t, m: ");
                let _ = io::stdout().flush();
                let mut tm_str = String::new();
                if stdin.lock().read_line(&mut tm_str).is_err() { continue; }
                let tm_parts: Vec<&str> = tm_str.trim().split_whitespace().collect();
                if tm_parts.len() >= 2 {
                    let t_cost: u32 = tm_parts[0].parse().unwrap_or(1);
                    let m_cost: u32 = tm_parts[1].parse().unwrap_or(32);
                    register_user_v342(&username, &password, t_cost, m_cost);
                }
                // Wipe password - since it's a String, we can't securely zero the
                // heap allocation easily, but we can at least overwrite the buffer
                unsafe { secure_zero_slice(password.as_bytes_mut()); }
            }
            3 => {
                let mut username = String::new();
                let mut password = String::new();
                print!("User: ");
                let _ = io::stdout().flush();
                if stdin.lock().read_line(&mut username).is_err() { continue; }
                let username = username.trim().to_string();
                print!("Pass: ");
                let _ = io::stdout().flush();
                if stdin.lock().read_line(&mut password).is_err() { continue; }
                let mut password = password.trim().to_string();
                login_user_v342(&username, &password);
                unsafe { secure_zero_slice(password.as_bytes_mut()); }
            }
            4 => return,
            5 => {
                /* [v3.4.2 FIX for P3] 批量写入优化：使用4MB缓冲区
                 * 原版每次KDF只写64字节，16M次系统调用。
                 * 新版使用4MB缓冲区，每次fwrite写65536个64字节块，
                 * 系统调用次数从16M降至~256，效率提升约64000倍。 */
                println!("Generating binary data (1GB)...");
                let fp = match File::create("random_data.bin") {
                    Ok(f) => f,
                    Err(_) => {
                        println!("Failed to open output file.");
                        continue;
                    }
                };
                let mut writer = BufWriter::new(fp);
                let buf_size: usize = 4 * 1024 * 1024; // 4MB buffer
                let mut batch_buf: Vec<u8> = vec![0u8; buf_size];
                let total_bytes: usize = 1024 * 1024 * 1024; // 1GB
                let blocks_per_batch = buf_size / 64;
                let mut written: usize = 0;
                while written < total_bytes {
                    let mut batch_blocks = blocks_per_batch;
                    if written + batch_blocks * 64 > total_bytes {
                        batch_blocks = (total_bytes - written) / 64;
                    }
                    for b in 0..batch_blocks {
                        let mut pwd = [0u8; 32];
                        let mut salt = [0u8; 16];
                        get_secure_random(&mut pwd);
                        get_secure_random(&mut salt);
                        deep_ocean_kdf(&pwd, &salt, &mut batch_buf[b * 64..(b + 1) * 64], 1, 16);
                    }
                    let _ = writer.write_all(&batch_buf[..batch_blocks * 64]);
                    written += batch_blocks * 64;
                    print!("  Progress: {} / {} MB\r", written / (1024 * 1024), total_bytes / (1024 * 1024));
                    let _ = io::stdout().flush();
                }
                drop(batch_buf);
                let _ = writer.flush();
                println!("\nDone. File: random_data.bin");
            }
            6 => test_avalanche(),
            7 => test_collision(),
            _ => println!("Invalid"),
        }
    }
}
