namespace Org.BouncyCastle.Crypto.Signers.MLDsa;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using MLDsaParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>Lightweight ML-DSA (FIPS 204) engine — key generation, signing and verification.</summary>
/// <remarks>
/// <para>
/// Constant-time note. ML-DSA is designed to admit a constant-time implementation,
/// and this engine keeps the secret-sensitive arithmetic branchless and free of
/// secret-indexed memory access: the NTT (<see cref="MergedLayerNtt"/>), the Montgomery/Barrett reductions
/// and <c>conditionalAddQ</c> (<see cref="Reduce"/>), <see cref="Rounding.Decompose"/> and
/// <c>power2RoundAll</c> all operate over public loop bounds with mask-select rather than
/// data-dependent branches, and ML-DSA uses no secret-indexed table lookups.
/// </para><para>
/// The following operations are deliberately variable-time. Each matches the
/// FIPS 204 / pq-crystals reference and its accepted side-channel model — do not "simplify"
/// them into a shape that leaks more:
/// </para><list type="bullet">
/// <item><description>Rejection sampling of <c>s1</c>/<c>s2</c> (<see cref="Poly.UniformEta"/>): the number
/// of SHAKE bytes consumed depends on the secret seed, but only the reject count between
/// accepted coefficients leaks — never an accepted coefficient value. Whether a candidate is accepted
/// is added to the count rather than branched on; only the checks of the count against the slots left
/// depend on it. Matches reference <c>rej_eta</c>.</description></item>
/// <item><description>The Fiat-Shamir-with-aborts loop (<see cref="MLDsaEngine.GenerateSignature"/>): the iteration count
/// and which <c>checkNorm</c>/<c>makeHint</c> bound triggered the restart leak through timing.
/// A rejected attempt discards <c>y</c> and resamples, so this reveals nothing about the long-term key.</description></item>
/// <item><description><see cref="Poly.CheckNorm"/> early-returns on the first out-of-bound coefficient. The absolute
/// value is computed branchlessly first so a secret coefficient's sign never leaks — only the
/// rejection event does, exactly as the reference <c>poly_chknorm</c> intends.</description></item>
/// <item><description><see cref="Rounding.MakeHint"/> branches on its inputs, but the result is the hint bit that
/// ships in the signature — information-equivalent to public output.</description></item>
/// <item><description><see cref="Poly.Challenge"/> (SampleInBall) has a data-dependent rejection loop and <c>c[b]</c>
/// access, but <c>b</c> derives from the public commitment hash c~ (part of the signature / recomputed
/// by the verifier), so no secret is involved.</description></item>
/// </list>
/// The performance refactor of this package (in-place NTT, fused pointwise-accumulate, direct
/// coefficient access, packed <c>decompose</c>) preserves all of the above: it adds no
/// secret-dependent branch, memory index, or variable-latency operation.
/// </remarks>
public partial class MLDsaEngine {
	private readonly SecureRandom random;

	internal readonly ShakeDigest shake256Digest = new ShakeDigest(256, CryptoServicePurpose.Internal);

	public const int DilithiumN = 256;

	public const int DilithiumQ = 8380417;

	public const int DilithiumQinv = 58728449;

	// q^(-1) mod 2^32
	public const int DilithiumD = 13;

	//public final static int DilithiumRootOfUnity = 1753;
	public const int SeedBytes = 32;

	public const int CrhBytes = 64;

	public const int RndBytes = 32;

	public const int TrBytes = 64;

	public const int DilithiumPolyT1PackedBytes = 320;

	public const int DilithiumPolyT0PackedBytes = 416;

	private readonly int DilithiumPolyVecHPackedBytes;

	private readonly int DilithiumPolyZPackedBytes;

	private readonly int DilithiumPolyW1PackedBytes;

	private readonly int DilithiumPolyEtaPackedBytes;

	private readonly int DilithiumK;

	private readonly int DilithiumL;

	private readonly int DilithiumEta;

	private readonly int DilithiumTau;

	private readonly int DilithiumBeta;

	private readonly int DilithiumGamma1;

	private readonly int DilithiumGamma2;

	private readonly int DilithiumOmega;

	private readonly int DilithiumCTilde;

	private readonly int CryptoPublicKeyBytes_;

	//    private final int CryptoSecretKeyBytes;
	private readonly int CryptoBytes;

	private readonly int PolyUniformGamma1NBlocks;

	private readonly global::Org.BouncyCastle.Crypto.Signers.MLDsa.Symmetric symmetric;

	protected internal virtual global::Org.BouncyCastle.Crypto.Signers.MLDsa.Symmetric Symmetric {
		get {
			return symmetric;
		}
	}

	internal virtual int GetDilithiumPolyZPackedBytes() {
		return DilithiumPolyZPackedBytes;
	}

	internal virtual int GetDilithiumPolyW1PackedBytes() {
		return DilithiumPolyW1PackedBytes;
	}

	public virtual int GetDilithiumPolyEtaPackedBytes() {
		return DilithiumPolyEtaPackedBytes;
	}

	public virtual int GetDilithiumK() {
		return DilithiumK;
	}

	public virtual int GetDilithiumL() {
		return DilithiumL;
	}

	internal virtual int GetDilithiumEta() {
		return DilithiumEta;
	}

	internal virtual int GetDilithiumTau() {
		return DilithiumTau;
	}

	internal virtual int GetDilithiumBeta() {
		return DilithiumBeta;
	}

	internal virtual int GetDilithiumGamma1() {
		return DilithiumGamma1;
	}

	internal virtual int GetDilithiumGamma2() {
		return DilithiumGamma2;
	}

	internal virtual int GetDilithiumOmega() {
		return DilithiumOmega;
	}

	internal virtual int GetDilithiumCTilde() {
		return DilithiumCTilde;
	}

	internal virtual int CryptoPublicKeyBytes {
		get {
			return CryptoPublicKeyBytes_;
		}
	}

	internal virtual int GetPolyUniformGamma1NBlocks() {
		return this.PolyUniformGamma1NBlocks;
	}

	public static MLDsaEngine GetInstance(MLDsaParameters mldsaParameters, SecureRandom random) {
		return new MLDsaEngine(mldsaParameters.K, random);
	}

	private MLDsaEngine(int mode, SecureRandom random) {
		switch (mode) {
		case 2:
			this.DilithiumK = 4;
			this.DilithiumL = 4;
			this.DilithiumEta = 2;
			this.DilithiumTau = 39;
			this.DilithiumBeta = 78;
			this.DilithiumGamma1 = (1 << 17);
			this.DilithiumGamma2 = ((DilithiumQ - 1) / 88);
			this.DilithiumOmega = 80;
			this.DilithiumPolyZPackedBytes = 576;
			this.DilithiumPolyW1PackedBytes = 192;
			this.DilithiumPolyEtaPackedBytes = 96;
			this.DilithiumCTilde = 32;
			break;
		case 3:
			this.DilithiumK = 6;
			this.DilithiumL = 5;
			this.DilithiumEta = 4;
			this.DilithiumTau = 49;
			this.DilithiumBeta = 196;
			this.DilithiumGamma1 = (1 << 19);
			this.DilithiumGamma2 = ((DilithiumQ - 1) / 32);
			this.DilithiumOmega = 55;
			this.DilithiumPolyZPackedBytes = 640;
			this.DilithiumPolyW1PackedBytes = 128;
			this.DilithiumPolyEtaPackedBytes = 128;
			this.DilithiumCTilde = 48;
			break;
		case 5:
			this.DilithiumK = 8;
			this.DilithiumL = 7;
			this.DilithiumEta = 2;
			this.DilithiumTau = 60;
			this.DilithiumBeta = 120;
			this.DilithiumGamma1 = (1 << 19);
			this.DilithiumGamma2 = ((DilithiumQ - 1) / 32);
			this.DilithiumOmega = 75;
			this.DilithiumPolyZPackedBytes = 640;
			this.DilithiumPolyW1PackedBytes = 128;
			this.DilithiumPolyEtaPackedBytes = 96;
			this.DilithiumCTilde = 64;
			break;
		default:
			throw new System.ArgumentException("The mode " + mode + "is not supported by Crystals Dilithium!");
		}
		this.symmetric = new global::Org.BouncyCastle.Crypto.Signers.MLDsa.Symmetric.ShakeSymmetric();
		this.random = random;
		this.DilithiumPolyVecHPackedBytes = this.DilithiumOmega + this.DilithiumK;
		this.CryptoPublicKeyBytes_ = SeedBytes + this.DilithiumK * DilithiumPolyT1PackedBytes;
		this.CryptoBytes = DilithiumCTilde + DilithiumL * this.DilithiumPolyZPackedBytes + this.DilithiumPolyVecHPackedBytes;
		if (this.DilithiumGamma1 == (1 << 17)) {
			this.PolyUniformGamma1NBlocks = ((576 + symmetric.stream256BlockBytes - 1) / symmetric.stream256BlockBytes);
		}
		else if (this.DilithiumGamma1 == (1 << 19)) {
			this.PolyUniformGamma1NBlocks = ((640 + symmetric.stream256BlockBytes - 1) / symmetric.stream256BlockBytes);
		}
		else {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("Wrong Dilithium Gamma1!");
		}
	}

	//Internal functions are deterministic. No randomness is sampled inside them
	public virtual byte[][] GenerateKeyPairInternal(byte[] seed) {
		byte[] buf = new byte[2 * SeedBytes + CrhBytes];
		byte[] tr = new byte[TrBytes];
		byte[] rho = new byte[SeedBytes];
		byte[] rhoPrime = new byte[CrhBytes];
		byte[] key = new byte[SeedBytes];
		PolyVecMatrix aMatrix = new PolyVecMatrix(this);
		PolyVec s1 = new PolyVec(this, DilithiumL);
		PolyVec s1hat;
		PolyVec s2 = new PolyVec(this, DilithiumK);
		PolyVec t1 = new PolyVec(this, DilithiumK);
		PolyVec t0 = new PolyVec(this, DilithiumK);
		shake256Digest.BlockUpdate(seed, 0, SeedBytes);
		//Domain separation
		shake256Digest.Update((byte)DilithiumK);
		shake256Digest.Update((byte)DilithiumL);
		shake256Digest.OutputFinal(buf, 0, 2 * SeedBytes + CrhBytes);
		// System.out.print("buf = ");
		// Helper.printByteArray(buf);
		JavaSystem.Arraycopy(buf, 0, rho, 0, SeedBytes);
		JavaSystem.Arraycopy(buf, SeedBytes, rhoPrime, 0, CrhBytes);
		JavaSystem.Arraycopy(buf, SeedBytes + CrhBytes, key, 0, SeedBytes);
		// System.out.println("key = ");
		// Helper.printByteArray(key);
		aMatrix.ExpandMatrix(rho);
		// System.out.print(aMatrix.toString("aMatrix"));
		// System.out.println("rhoPrime = ");
		// Helper.printByteArray(rhoPrime);
		s1.UniformEta(rhoPrime, unchecked((ushort)(unchecked((short)(0)))));
		// System.out.println(s1.toString("s1"));
		s2.UniformEta(rhoPrime, unchecked((ushort)((short)DilithiumL)));
		s1hat = new PolyVec(this, DilithiumL);
		s1.CopyTo(s1hat);
		s1hat.PolyVecNtt();
		aMatrix.PointwiseMontgomery(t1, s1hat);
		// t1 is in (-q, q), the inverse NTT's input range, and so is its inverse NTT with s2 added:
		// conditionalAddQ below gives the representative in [0, q) without a reduction first
		t1.InvNttToMont();
		t1.AddPolyVec(s2);
		t1.ConditionalAddQ();
		t1.Power2Round(t0);
		// System.out.println(t1.toString("t1"));
		// System.out.println(t0.toString("t0"));
		byte[] encT1 = Packing.PackPublicKey(t1, this);
		// System.out.println("pk engine = ");
		// Helper.printByteArray(pk);
		shake256Digest.BlockUpdate(rho, 0, rho.Length);
		shake256Digest.BlockUpdate(encT1, 0, encT1.Length);
		shake256Digest.OutputFinal(tr, 0, TrBytes);
		byte[][] sk = Packing.PackSecretKey(rho, tr, key, t0, s1, s2, this);
		// sk holds rho and key; buf and rhoPrime hold rhoPrime, the seed of s1 and s2
		Arrays.Clear(buf);
		Arrays.Clear(rhoPrime);
		symmetric.Stream256reset();
		s1.Clear();
		s1hat.Clear();
		s2.Clear();
		t0.Clear();
		return new byte[][] { sk[0], sk[1], sk[2], sk[3], sk[4], sk[5], encT1, seed };
	}

	public virtual byte[] DeriveT1(byte[] rho, byte[] key, byte[] tr, byte[] s1Enc, byte[] s2Enc, byte[] t0Enc) {
		PolyVecMatrix aMatrix = new PolyVecMatrix(this);
		PolyVec s1 = new PolyVec(this, DilithiumL);
		PolyVec s1hat;
		PolyVec s2 = new PolyVec(this, DilithiumK);
		PolyVec t1 = new PolyVec(this, DilithiumK);
		PolyVec t0 = new PolyVec(this, DilithiumK);
		Packing.UnpackSecretKey(t0, s1, s2, t0Enc, s1Enc, s2Enc, this);
		// System.out.print("rho = ");
		// Helper.printByteArray(rho);
		// System.out.println("key = ");
		// Helper.printByteArray(key);
		aMatrix.ExpandMatrix(rho);
		s1hat = new PolyVec(this, DilithiumL);
		s1.CopyTo(s1hat);
		s1hat.PolyVecNtt();
		aMatrix.PointwiseMontgomery(t1, s1hat);
		// t1 is in (-q, q), the inverse NTT's input range, and so is its inverse NTT with s2 added:
		// conditionalAddQ below gives the representative in [0, q) without a reduction first
		t1.InvNttToMont();
		t1.AddPolyVec(s2);
		t1.ConditionalAddQ();
		t1.Power2Round(t0);
		byte[] encT1 = Packing.PackPublicKey(t1, this);
		// System.out.println("enc t1 = ");
		// Helper.printByteArray(encT1);
		s1.Clear();
		s1hat.Clear();
		s2.Clear();
		t0.Clear();
		return encT1;
	}

	public virtual byte[] DeriveTr(byte[] rho, byte[] encT1) {
		byte[] tr = new byte[TrBytes];
		shake256Digest.BlockUpdate(rho, 0, rho.Length);
		shake256Digest.BlockUpdate(encT1, 0, encT1.Length);
		shake256Digest.OutputFinal(tr, 0, TrBytes);
		return tr;
	}

	public virtual ShakeDigest Shake256Digest {
		get {
			return new ShakeDigest(shake256Digest);
		}
	}

	public virtual void InitSign(byte[] tr, bool isPreHash, byte[] ctx) {
		shake256Digest.BlockUpdate(tr, 0, TrBytes);
		AbsorbCtx(isPreHash, ctx);
	}

	public virtual void InitVerify(byte[] rho, byte[] encT1, bool isPreHash, byte[] ctx) {
		byte[] mu = new byte[TrBytes];
		shake256Digest.BlockUpdate(rho, 0, rho.Length);
		shake256Digest.BlockUpdate(encT1, 0, encT1.Length);
		shake256Digest.OutputFinal(mu, 0, TrBytes);
		shake256Digest.BlockUpdate(mu, 0, TrBytes);
		AbsorbCtx(isPreHash, ctx);
	}

	internal virtual void AbsorbCtx(bool isPreHash, byte[] ctx) {
		if (ctx != null) {
			shake256Digest.Update(isPreHash ? unchecked((byte)(1)) : unchecked((byte)(0)));
			shake256Digest.Update((byte)ctx.Length);
			shake256Digest.BlockUpdate(ctx, 0, ctx.Length);
		}
	}

	public virtual byte[] SignInternal(byte[] msg, int msglen, byte[] rho, byte[] key, byte[] t0Enc, byte[] s1Enc, byte[] s2Enc, byte[] rnd) {
		ShakeDigest shake256 = new ShakeDigest(shake256Digest);
		shake256.BlockUpdate(msg, 0, msglen);
		return GenerateSignature(GenerateMu(shake256), shake256, rho, key, t0Enc, s1Enc, s2Enc, rnd);
	}

	public virtual byte[] GenerateMu(ShakeDigest shake256Digest) {
		byte[] mu = new byte[CrhBytes];
		shake256Digest.OutputFinal(mu, 0, CrhBytes);
		return mu;
	}

	/// <summary>Sign mu, with at most 1000 attempts.</summary>
	/// <returns>
	/// the signature, or null if none of the 1000 attempts passed the checks. This should not happen
	/// with a valid key; <c>MLDSASigner</c> and <c>HashMLDSASigner</c> throw a CryptoException instead.
	/// </returns>
	public virtual byte[] GenerateSignature(byte[] mu, ShakeDigest shake256Digest, byte[] rho, byte[] key, byte[] t0Enc, byte[] s1Enc, byte[] s2Enc, byte[] rnd) {
		byte[] outSig = new byte[CryptoBytes];
		byte[] rhoPrime = new byte[CrhBytes];
		short nonce = 0;
		PolyVec s1 = new PolyVec(this, DilithiumL);
		PolyVec y = new PolyVec(this, DilithiumL);
		PolyVec z = new PolyVec(this, DilithiumL);
		PolyVec t0 = new PolyVec(this, DilithiumK);
		PolyVec s2 = new PolyVec(this, DilithiumK);
		PolyVec w1 = new PolyVec(this, DilithiumK);
		PolyVec w0 = new PolyVec(this, DilithiumK);
		PolyVec h = new PolyVec(this, DilithiumK);
		Poly cp = new Poly(this);
		PolyVecMatrix aMatrix = new PolyVecMatrix(this);
		Packing.UnpackSecretKey(t0, s1, s2, t0Enc, s1Enc, s2Enc, this);
		byte[] keyMu = Arrays.CopyOf(key, SeedBytes + RndBytes + CrhBytes);
		JavaSystem.Arraycopy(rnd, 0, keyMu, SeedBytes, RndBytes);
		JavaSystem.Arraycopy(mu, 0, keyMu, SeedBytes + RndBytes, CrhBytes);
		shake256Digest.BlockUpdate(keyMu, 0, SeedBytes + RndBytes + CrhBytes);
		shake256Digest.OutputFinal(rhoPrime, 0, CrhBytes);
		aMatrix.ExpandMatrix(rho);
		s1.PolyVecNtt();
		s2.PolyVecNtt();
		t0.PolyVecNtt();
		bool signed = false;
		int count = 0;
		while (count < 1000) {
			count++;
			// Sample intermediate vector
			y.UniformGamma1(rhoPrime, unchecked((ushort)(nonce++)));
			y.CopyTo(z);
			z.PolyVecNtt();
			// Matrix-vector multiplication. w1 is in (-q, q), the inverse NTT's input range, and so is
			// its inverse NTT: conditionalAddQ below gives the representative in [0, q) without a
			// reduction first
			aMatrix.PointwiseMontgomery(w1, z);
			w1.InvNttToMont();
			// Decompose w and call the random oracle
			w1.ConditionalAddQ();
			w1.Decompose(w0);
			w1.PackW1(this, outSig, 0);
			shake256Digest.BlockUpdate(mu, 0, CrhBytes);
			shake256Digest.BlockUpdate(outSig, 0, DilithiumK * DilithiumPolyW1PackedBytes);
			shake256Digest.OutputFinal(outSig, 0, DilithiumCTilde);
			cp.Challenge(outSig, 0, DilithiumCTilde);
			cp.PolyNtt();
			// c * s1 and c * s2 have coefficients of at most tau * 11 in absolute value whatever the
			// encoded s1 and s2 (beta for a valid key), and c * t0 of at most tau * 2^12. The inverse NTT
			// ends with a Montgomery multiplication by 41978, so its results are within q / 2 + 20,989
			// of 0, where these values have no other representative: they come out exact, and z, w0 and
			// h below are within 2^22 of 0, where a reduction would leave them unchanged.
			// Compute z, reject if it reveals secret
			z.PointwisePolyMontgomery(cp, s1);
			z.InvNttToMont();
			z.AddPolyVec(y);
			if (z.CheckNorm(DilithiumGamma1 - DilithiumBeta)) {
				continue;
			}
			h.PointwisePolyMontgomery(cp, s2);
			h.InvNttToMont();
			w0.Subtract(h);
			if (w0.CheckNorm(DilithiumGamma2 - DilithiumBeta)) {
				continue;
			}
			h.PointwisePolyMontgomery(cp, t0);
			h.InvNttToMont();
			if (h.CheckNorm(DilithiumGamma2)) {
				continue;
			}
			w0.AddPolyVec(h);
			w0.ConditionalAddQ();
			int n = h.MakeHint(w0, w1);
			if (n > DilithiumOmega) {
				continue;
			}
			Packing.PackSignature(outSig, z, h, this);
			signed = true;
			break;
		}
		// Everything here but the matrix, w1, cp and outSig holds secret data, or data from which secret data
		// can be computed: y and z give c * s1, for example.
		Arrays.Clear(keyMu);
		Arrays.Clear(rhoPrime);
		symmetric.Stream256reset();
		s1.Clear();
		s2.Clear();
		t0.Clear();
		y.Clear();
		z.Clear();
		w0.Clear();
		h.Clear();
		return signed ? outSig : null;
	}

	public virtual bool VerifyInternalMuSignature(byte[] mu, byte[] sig, int siglen, ShakeDigest shake256Digest, byte[] rho, byte[] encT1) {
		byte[] buf = new byte[JavaMath.Max(CrhBytes + DilithiumK * DilithiumPolyW1PackedBytes, DilithiumCTilde)];
		// Mu
		JavaSystem.Arraycopy(mu, 0, buf, 0, mu.Length);
		return DoVerifyInternal(buf, sig, siglen, shake256Digest, rho, encT1);
	}

	public virtual bool VerifyInternal(byte[] sig, int siglen, ShakeDigest shake256Digest, byte[] rho, byte[] encT1) {
		byte[] buf = new byte[JavaMath.Max(CrhBytes + DilithiumK * DilithiumPolyW1PackedBytes, DilithiumCTilde)];
		// Mu
		shake256Digest.DoFinal(buf, 0);
		return DoVerifyInternal(buf, sig, siglen, shake256Digest, rho, encT1);
	}

	private bool DoVerifyInternal(byte[] buf, byte[] sig, int siglen, ShakeDigest shake256Digest, byte[] rho, byte[] encT1) {
		if (siglen != CryptoBytes) {
			return false;
		}
		PolyVec h = new PolyVec(this, DilithiumK);
		PolyVec z = new PolyVec(this, DilithiumL);
		if (!Packing.UnpackSignature(z, h, sig, this)) {
			return false;
		}
		if (z.CheckNorm(GetDilithiumGamma1() - GetDilithiumBeta())) {
			return false;
		}
		Poly cp = new Poly(this);
		PolyVecMatrix aMatrix = new PolyVecMatrix(this);
		PolyVec t1 = new PolyVec(this, DilithiumK);
		PolyVec w1 = new PolyVec(this, DilithiumK);
		t1 = Packing.UnpackPublicKey(t1, encT1, this);
		// Matrix-vector multiplication; compute Az - c2^dt1
		cp.Challenge(sig, 0, DilithiumCTilde);
		aMatrix.ExpandMatrix(rho);
		z.PolyVecNtt();
		aMatrix.PointwiseMontgomery(w1, z);
		cp.PolyNtt();
		t1.ShiftLeft();
		t1.PolyVecNtt();
		t1.PointwisePolyMontgomery(cp, t1);
		w1.Subtract(t1);
		w1.Reduce();
		w1.InvNttToMont();
		w1.ConditionalAddQ();
		w1.UseHint(w1, h);
		w1.PackW1(this, buf, CrhBytes);
		shake256Digest.BlockUpdate(buf, 0, CrhBytes + DilithiumK * DilithiumPolyW1PackedBytes);
		shake256Digest.OutputFinal(buf, 0, DilithiumCTilde);
		return Arrays.ConstantTimeAreEqual(DilithiumCTilde, sig, 0, buf, 0);
	}

	public virtual byte[][] GenerateKeyPair() {
		byte[] seedBuf = new byte[SeedBytes];
		random.NextBytes(seedBuf);
		return GenerateKeyPairInternal(seedBuf);
	}
}
