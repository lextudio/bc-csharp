namespace Org.BouncyCastle.Pqc.Crypto.Saber;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SaberEngine {
	// constant parameters
	public const int SaberEp = 10;

	public const int SaberN = 256;

	private const int SABER_SEEDBYTES = 32;

	private const int SABER_NOISE_SEEDBYTES = 32;

	private const int SABER_KEYBYTES = 32;

	private const int SABER_HASHBYTES = 32;

	// parameters for SABER{n}
	private readonly int SABER_L;

	private readonly int SABER_MU;

	private readonly int SABER_ET;

	private readonly int SABER_POLYCOINBYTES;

	private readonly int SABER_EQ;

	private readonly int SABER_POLYBYTES;

	private readonly int SABER_POLYVECBYTES;

	private readonly int SABER_POLYCOMPRESSEDBYTES;

	private readonly int SABER_POLYVECCOMPRESSEDBYTES;

	private readonly int SABER_SCALEBYTES_KEM;

	private readonly int SABER_INDCPA_PUBLICKEYBYTES;

	private readonly int SABER_INDCPA_SECRETKEYBYTES;

	private readonly int SABER_PUBLICKEYBYTES;

	private readonly int SABER_SECRETKEYBYTES;

	private readonly int SABER_BYTES_CCA_DEC;

	private readonly int defaultKeySize;

	//
	private readonly int h1;

	private readonly int h2;

	private readonly Utils utils;

	private readonly Poly poly;

	public virtual int GetSABER_N() {
		return SaberN;
	}

	public virtual int GetSABER_EP() {
		return SaberEp;
	}

	public virtual int GetSABER_KEYBYTES() {
		return SABER_KEYBYTES;
	}

	public virtual int GetSABER_L() {
		return SABER_L;
	}

	public virtual int GetSABER_ET() {
		return SABER_ET;
	}

	public virtual int GetSABER_POLYBYTES() {
		return SABER_POLYBYTES;
	}

	public virtual int GetSABER_POLYVECBYTES() {
		return SABER_POLYVECBYTES;
	}

	public virtual int GetSABER_SEEDBYTES() {
		return SABER_SEEDBYTES;
	}

	public virtual int GetSABER_POLYCOINBYTES() {
		return SABER_POLYCOINBYTES;
	}

	public virtual int GetSABER_NOISE_SEEDBYTES() {
		return SABER_NOISE_SEEDBYTES;
	}

	public virtual int GetSABER_MU() {
		return SABER_MU;
	}

	public virtual Utils Utils {
		get {
			return utils;
		}
	}

	public virtual int SessionKeySize {
		get {
			return defaultKeySize / 8;
		}
	}

	public virtual int CipherTextSize {
		get {
			return SABER_BYTES_CCA_DEC;
		}
	}

	public virtual int PublicKeySize {
		get {
			return SABER_PUBLICKEYBYTES;
		}
	}

	public virtual int PrivateKeySize {
		get {
			return SABER_SECRETKEYBYTES;
		}
	}

	private readonly bool usingAes;

	protected internal readonly bool usingEffectiveMasking;

	protected internal readonly Symmetric symmetric;

	public SaberEngine(int l, int defaultKeySize, bool usingAES, bool usingEffectiveMasking) {
		this.defaultKeySize = defaultKeySize;
		this.usingAes = usingAES;
		this.usingEffectiveMasking = usingEffectiveMasking;
		this.SABER_L = l;
		if (l == 2) {
			this.SABER_MU = 10;
			this.SABER_ET = 3;
		}
		else if (l == 3) {
			this.SABER_MU = 8;
			this.SABER_ET = 4;
		}
		else {
			this.SABER_MU = 6;
			this.SABER_ET = 6;
		}
		if (usingAES) {
			symmetric = new Symmetric.AesSymmetric();
		}
		else {
			symmetric = new Symmetric.ShakeSymmetric();
		}
		if (usingEffectiveMasking) {
			this.SABER_EQ = 12;
			this.SABER_POLYCOINBYTES = (2 * SaberN / 8);
		}
		else {
			this.SABER_EQ = 13;
			this.SABER_POLYCOINBYTES = (SABER_MU * SaberN / 8);
		}
		this.SABER_POLYBYTES = (SABER_EQ * SaberN / 8);
		this.SABER_POLYVECBYTES = (SABER_L * SABER_POLYBYTES);
		this.SABER_POLYCOMPRESSEDBYTES = (SaberEp * SaberN / 8);
		this.SABER_POLYVECCOMPRESSEDBYTES = (SABER_L * SABER_POLYCOMPRESSEDBYTES);
		this.SABER_SCALEBYTES_KEM = (SABER_ET * SaberN / 8);
		this.SABER_INDCPA_PUBLICKEYBYTES = (SABER_POLYVECCOMPRESSEDBYTES + SABER_SEEDBYTES);
		this.SABER_INDCPA_SECRETKEYBYTES = (SABER_POLYVECBYTES);
		this.SABER_PUBLICKEYBYTES = (SABER_INDCPA_PUBLICKEYBYTES);
		this.SABER_SECRETKEYBYTES = (SABER_INDCPA_SECRETKEYBYTES + SABER_INDCPA_PUBLICKEYBYTES + SABER_HASHBYTES + SABER_KEYBYTES);
		this.SABER_BYTES_CCA_DEC = (SABER_POLYVECCOMPRESSEDBYTES + SABER_SCALEBYTES_KEM);
		this.h1 = (1 << (SABER_EQ - SaberEp - 1));
		this.h2 = ((1 << (SaberEp - 2)) - (1 << (SaberEp - SABER_ET - 1)) + (1 << (SABER_EQ - SaberEp - 1)));
		utils = new Utils(this);
		poly = new Poly(this);
	}

	private void indcpa_kem_keypair(byte[] pk, byte[] sk, SecureRandom random) {
		short[][][] A = Arrays.New<short>(SABER_L, SABER_L, SaberN);
		short[][] s = Arrays.New<short>(SABER_L, SaberN);
		short[][] b = Arrays.New<short>(SABER_L, SaberN);
		byte[] seed_A = new byte[SABER_SEEDBYTES];
		byte[] seed_s = new byte[SABER_NOISE_SEEDBYTES];
		int i;
		int j;
		random.NextBytes(seed_A);
		symmetric.Prf(seed_A, seed_A, SABER_SEEDBYTES, SABER_SEEDBYTES);
		random.NextBytes(seed_s);
		poly.GenMatrix(A, seed_A);
		poly.GenSecret(s, seed_s);
		poly.MatrixVectorMul(A, s, b, 1);
		for (i = 0; i < SABER_L; i++) {
			for (j = 0; j < SaberN; j++) {
				b[i][j] = (short)(((b[i][j] + h1) & 0xffff) >>> (SABER_EQ - SaberEp));
			}
		}
		utils.POLVECq2BS(sk, s);
		utils.POLVECp2BS(pk, b);
		JavaSystem.Arraycopy(seed_A, 0, pk, SABER_POLYVECCOMPRESSEDBYTES, seed_A.Length);
	}

	public virtual int crypto_kem_keypair(byte[] pk, byte[] sk, SecureRandom random) {
		int i;
		indcpa_kem_keypair(pk, sk, random);
		// sk[0:SABER_INDCPA_SECRETKEYBYTES-1] <-- sk
		for (i = 0; i < SABER_INDCPA_PUBLICKEYBYTES; i++) {
			sk[i + SABER_INDCPA_SECRETKEYBYTES] = pk[i];
			// sk[SABER_INDCPA_SECRETKEYBYTES:SABER_INDCPA_SECRETKEYBYTES+SABER_INDCPA_SECRETKEYBYTES-1] <-- pk
		}
		// Then hash(pk) is appended.
		symmetric.Hash_h(sk, pk, SABER_SECRETKEYBYTES - 64);
		// Remaining part of sk contains a pseudo-random number.
		byte[] nonce = new byte[SABER_KEYBYTES];
		random.NextBytes(nonce);
		JavaSystem.Arraycopy(nonce, 0, sk, SABER_SECRETKEYBYTES - SABER_KEYBYTES, nonce.Length);
		// This is output when check in crypto_kem_dec() fails.
		return 0;
	}

	private void indcpa_kem_enc(byte[] m, byte[] seed_sp, byte[] pk, byte[] ciphertext) {
		short[][][] A = Arrays.New<short>(SABER_L, SABER_L, SaberN);
		short[][] sp = Arrays.New<short>(SABER_L, SaberN);
		short[][] bp = Arrays.New<short>(SABER_L, SaberN);
		short[][] b = Arrays.New<short>(SABER_L, SaberN);
		short[] mp = new short[SaberN];
		short[] vp = new short[SaberN];
		int i;
		int j;
		byte[] seed_A = global::Org.BouncyCastle.Utilities.Arrays.CopyOfRange(pk, SABER_POLYVECCOMPRESSEDBYTES, pk.Length);
		poly.GenMatrix(A, seed_A);
		poly.GenSecret(sp, seed_sp);
		poly.MatrixVectorMul(A, sp, bp, 0);
		for (i = 0; i < SABER_L; i++) {
			for (j = 0; j < SaberN; j++) {
				bp[i][j] = (short)(((bp[i][j] + h1) & 0xffff) >>> (SABER_EQ - SaberEp));
			}
		}
		utils.POLVECp2BS(ciphertext, bp);
		utils.BS2POLVECp(pk, b);
		poly.InnerProd(b, sp, vp);
		utils.BS2POLmsg(m, mp);
		for (j = 0; j < SaberN; j++) {
			vp[j] = (short)(((vp[j] - (mp[j] << (SaberEp - 1)) + h1) & 0xffff) >>> (SaberEp - SABER_ET));
		}
		utils.POLT2BS(ciphertext, SABER_POLYVECCOMPRESSEDBYTES, vp);
	}

	public virtual int crypto_kem_enc(byte[] c, byte[] k, byte[] pk, SecureRandom random) {
		byte[] kr = new byte[64];
		// Will contain key, coins
		byte[] buf = new byte[64];
		byte[] nonce = new byte[32];
		random.NextBytes(nonce);
		// BUF[0:31] <-- random message (will be used as the key for client) Note: hash doesnot release system RNG output
		symmetric.Hash_h(nonce, nonce, 0);
		JavaSystem.Arraycopy(nonce, 0, buf, 0, 32);
		// BUF[32:63] <-- Hash(public key);  Multitarget countermeasure for coins + contributory KEM
		symmetric.Hash_h(buf, pk, 32);
		// kr[0:63] <-- Hash(buf[0:63]);
		symmetric.Hash_g(kr, buf);
		// K^ <-- kr[0:31]
		// noiseseed (r) <-- kr[32:63];
		// buf[0:31] contains message; kr[32:63] contains randomness r;
		indcpa_kem_enc(buf, global::Org.BouncyCastle.Utilities.Arrays.CopyOfRange(kr, 32, kr.Length), pk, c);
		symmetric.Hash_h(kr, c, 32);
		// hash concatenation of pre-k and h(c) to k
		//todo support 128 and 192 bit keys
		byte[] temp_k = new byte[32];
		symmetric.Hash_h(temp_k, kr, 0);
		JavaSystem.Arraycopy(temp_k, 0, k, 0, defaultKeySize / 8);
		return 0;
	}

	private void indcpa_kem_dec(byte[] sk, byte[] ciphertext, byte[] m) {
		short[][] s = Arrays.New<short>(SABER_L, SaberN);
		short[][] b = Arrays.New<short>(SABER_L, SaberN);
		short[] v = new short[SaberN];
		short[] cm = new short[SaberN];
		int i;
		utils.BS2POLVECq(sk, 0, s);
		utils.BS2POLVECp(ciphertext, b);
		poly.InnerProd(b, s, v);
		utils.BS2POLT(ciphertext, SABER_POLYVECCOMPRESSEDBYTES, cm);
		for (i = 0; i < SaberN; i++) {
			v[i] = (short)(((v[i] + h2 - (cm[i] << (SaberEp - SABER_ET))) & 0xffff) >> (SaberEp - 1));
		}
		utils.POLmsg2BS(m, v);
	}

	public virtual int crypto_kem_dec(byte[] k, byte[] c, byte[] sk) {
		int i;
		int fail;
		byte[] cmp = new byte[SABER_BYTES_CCA_DEC];
		byte[] buf = new byte[64];
		byte[] kr = new byte[64];
		// Will contain key, coins
		byte[] pk = global::Org.BouncyCastle.Utilities.Arrays.CopyOfRange(sk, SABER_INDCPA_SECRETKEYBYTES, sk.Length);
		indcpa_kem_dec(sk, c, buf);
		// buf[0:31] <-- message
		// Multitarget countermeasure for coins + contributory KEM
		for (i = 0; i < 32; i++) {
			buf[32 + i] = sk[SABER_SECRETKEYBYTES - 64 + i];
		}
		symmetric.Hash_g(kr, buf);
		indcpa_kem_enc(buf, global::Org.BouncyCastle.Utilities.Arrays.CopyOfRange(kr, 32, kr.Length), pk, cmp);
		fail = verify(c, cmp, SABER_BYTES_CCA_DEC);
		// overwrite coins in kr with h(c)
		symmetric.Hash_h(kr, c, 32);
		cmov(kr, sk, SABER_SECRETKEYBYTES - SABER_KEYBYTES, SABER_KEYBYTES, (byte)fail);
		// hash concatenation of pre-k and h(c) to k
		//todo support 128 and 192 bit keys
		byte[] temp_k = new byte[32];
		symmetric.Hash_h(temp_k, kr, 0);
		JavaSystem.Arraycopy(temp_k, 0, k, 0, defaultKeySize / 8);
		return 0;
	}

	/* returns 0 for equal strings, 1 for non-equal strings */
	internal static int verify(byte[] a, byte[] b, int len) {
		long r;
		int i;
		r = 0;
		for (i = 0; i < len; i++) {
			r |= (sbyte)a[i] ^ (sbyte)b[i];
		}
		r = (-r) >>> 63;
		return (int)r;
	}

	/* b = 1 means mov, b = 0 means don't mov*/
	internal static void cmov(byte[] r, byte[] x, int x_offset, int len, byte b) {
		int i;
		b = (byte)(-(sbyte)b);
		for (i = 0; i < len; i++) {
			r[i] = unchecked((byte)(r[i] ^ ((sbyte)b & ((sbyte)x[i + x_offset] ^ (sbyte)r[i]))));
		}
	}
}
