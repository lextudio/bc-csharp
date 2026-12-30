namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

internal partial class DilithiumEngine {
	private readonly SecureRandom random;

	private readonly ShakeDigest shake256Digest = new ShakeDigest(256);

	public const int DilithiumN = 256;

	public const int DilithiumQ = 8380417;

	public const int DilithiumQinv = 58728449;

	// q^(-1) mod 2^32
	public const int DilithiumD = 13;

	public const int DilithiumRootOfUnity = 1753;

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

	private readonly int DilithiumMode;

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

	private readonly int CryptoSecretKeyBytes_;

	private readonly int CryptoBytes_;

	private readonly int PolyUniformGamma1NBlocks;

	private readonly global::Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.Symmetric symmetric;

	protected internal virtual global::Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.Symmetric Symmetric {
		get {
			return symmetric;
		}
	}

	internal virtual int GetDilithiumPolyVecHPackedBytes() {
		return DilithiumPolyVecHPackedBytes;
	}

	internal virtual int GetDilithiumPolyZPackedBytes() {
		return DilithiumPolyZPackedBytes;
	}

	internal virtual int GetDilithiumPolyW1PackedBytes() {
		return DilithiumPolyW1PackedBytes;
	}

	internal virtual int GetDilithiumPolyEtaPackedBytes() {
		return DilithiumPolyEtaPackedBytes;
	}

	internal virtual int GetDilithiumMode() {
		return DilithiumMode;
	}

	internal virtual int GetDilithiumK() {
		return DilithiumK;
	}

	internal virtual int GetDilithiumL() {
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

	internal virtual int CryptoSecretKeyBytes {
		get {
			return CryptoSecretKeyBytes_;
		}
	}

	internal virtual int CryptoBytes {
		get {
			return CryptoBytes_;
		}
	}

	internal virtual int GetPolyUniformGamma1NBlocks() {
		return this.PolyUniformGamma1NBlocks;
	}

	internal virtual ShakeDigest GetShake256Digest() {
		return this.shake256Digest;
	}

	internal DilithiumEngine(int mode, SecureRandom random, bool usingAes) {
		this.DilithiumMode = mode;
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
		if (usingAes) {
			symmetric = new global::Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.Symmetric.AesSymmetric();
		}
		else {
			symmetric = new global::Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.Symmetric.ShakeSymmetric();
		}
		this.random = random;
		this.DilithiumPolyVecHPackedBytes = this.DilithiumOmega + this.DilithiumK;
		this.CryptoPublicKeyBytes_ = SeedBytes + this.DilithiumK * DilithiumPolyT1PackedBytes;
		this.CryptoSecretKeyBytes_ = (2 * SeedBytes + TrBytes + DilithiumL * this.DilithiumPolyEtaPackedBytes + DilithiumK * this.DilithiumPolyEtaPackedBytes + DilithiumK * DilithiumPolyT0PackedBytes);
		this.CryptoBytes_ = DilithiumCTilde + DilithiumL * this.DilithiumPolyZPackedBytes + this.DilithiumPolyVecHPackedBytes;
		if (this.DilithiumGamma1 == (1 << 17)) {
			this.PolyUniformGamma1NBlocks = ((576 + symmetric.Stream256BlockBytes - 1) / symmetric.Stream256BlockBytes);
		}
		else if (this.DilithiumGamma1 == (1 << 19)) {
			this.PolyUniformGamma1NBlocks = ((640 + symmetric.Stream256BlockBytes - 1) / symmetric.Stream256BlockBytes);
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
		PolyVecL s1 = new PolyVecL(this);
		PolyVecL s1hat;
		PolyVecK s2 = new PolyVecK(this);
		PolyVecK t1 = new PolyVecK(this);
		PolyVecK t0 = new PolyVecK(this);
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
		s1.UniformEta(rhoPrime, unchecked((short)(0)));
		// System.out.println(s1.toString("s1"));
		s2.UniformEta(rhoPrime, (short)DilithiumL);
		s1hat = new PolyVecL(this);
		s1.CopyPolyVecL(s1hat);
		s1hat.PolyVecNtt();
		// System.out.println(s1hat.toString("s1hat"));
		aMatrix.PointwiseMontgomery(t1, s1hat);
		// System.out.println(t1.toString("t1"));
		t1.Reduce();
		t1.InvNttToMont();
		t1.AddPolyVecK(s2);
		// System.out.println(s2.toString("s2"));
		// System.out.println(t1.toString("t1"));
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
		return new byte[][] { sk[0], sk[1], sk[2], sk[3], sk[4], sk[5], encT1 };
	}

	public virtual byte[] SignSignatureInternal(byte[] msg, int msglen, byte[] rho, byte[] key, byte[] tr, byte[] t0Enc, byte[] s1Enc, byte[] s2Enc, byte[] rnd) {
		int n;
		byte[] outSig = new byte[CryptoBytes_ + msglen];
		byte[] mu = new byte[CrhBytes];
		byte[] rhoPrime = new byte[CrhBytes];
		short nonce = 0;
		PolyVecL s1 = new PolyVecL(this);
		PolyVecL y = new PolyVecL(this);
		PolyVecL z = new PolyVecL(this);
		PolyVecK t0 = new PolyVecK(this);
		PolyVecK s2 = new PolyVecK(this);
		PolyVecK w1 = new PolyVecK(this);
		PolyVecK w0 = new PolyVecK(this);
		PolyVecK h = new PolyVecK(this);
		Poly cp = new Poly(this);
		PolyVecMatrix aMatrix = new PolyVecMatrix(this);
		Packing.UnpackSecretKey(t0, s1, s2, t0Enc, s1Enc, s2Enc, this);
		this.shake256Digest.BlockUpdate(tr, 0, TrBytes);
		this.shake256Digest.BlockUpdate(msg, 0, msglen);
		this.shake256Digest.OutputFinal(mu, 0, CrhBytes);
		byte[] keyMu = Arrays.CopyOf(key, SeedBytes + RndBytes + CrhBytes);
		JavaSystem.Arraycopy(rnd, 0, keyMu, SeedBytes, RndBytes);
		JavaSystem.Arraycopy(mu, 0, keyMu, SeedBytes + RndBytes, CrhBytes);
		shake256Digest.BlockUpdate(keyMu, 0, SeedBytes + RndBytes + CrhBytes);
		shake256Digest.OutputFinal(rhoPrime, 0, CrhBytes);
		aMatrix.ExpandMatrix(rho);
		s1.PolyVecNtt();
		s2.PolyVecNtt();
		t0.PolyVecNtt();
		int count = 0;
		while (count < 1000) {
			count++;
			// Sample intermediate vector
			y.UniformGamma1(rhoPrime, nonce++);
			y.CopyPolyVecL(z);
			z.PolyVecNtt();
			// Matrix-vector multiplication
			aMatrix.PointwiseMontgomery(w1, z);
			w1.Reduce();
			w1.InvNttToMont();
			// Decompose w and call the random oracle
			w1.ConditionalAddQ();
			w1.Decompose(w0);
			JavaSystem.Arraycopy(w1.PackW1(), 0, outSig, 0, DilithiumK * DilithiumPolyW1PackedBytes);
			shake256Digest.BlockUpdate(mu, 0, CrhBytes);
			shake256Digest.BlockUpdate(outSig, 0, DilithiumK * DilithiumPolyW1PackedBytes);
			shake256Digest.OutputFinal(outSig, 0, DilithiumCTilde);
			cp.Challenge(Arrays.CopyOfRange(outSig, 0, DilithiumCTilde));
			// uses only the first DilithiumCTilde bytes of sig
			cp.PolyNtt();
			// Compute z, reject if it reveals secret
			z.PointwisePolyMontgomery(cp, s1);
			z.InvNttToMont();
			z.AddPolyVecL(y);
			z.Reduce();
			if (z.CheckNorm(DilithiumGamma1 - DilithiumBeta)) {
				continue;
			}
			h.PointwisePolyMontgomery(cp, s2);
			h.InvNttToMont();
			w0.Subtract(h);
			w0.Reduce();
			if (w0.CheckNorm(DilithiumGamma2 - DilithiumBeta)) {
				continue;
			}
			h.PointwisePolyMontgomery(cp, t0);
			h.InvNttToMont();
			h.Reduce();
			if (h.CheckNorm(DilithiumGamma2)) {
				continue;
			}
			w0.AddPolyVecK(h);
			w0.ConditionalAddQ();
			n = h.MakeHint(w0, w1);
			if (n > DilithiumOmega) {
				continue;
			}
			return Packing.PackSignature(outSig, z, h, this);
		}
		return null;
	}

	public virtual bool SignVerifyInternal(byte[] sig, int siglen, byte[] msg, int msglen, byte[] rho, byte[] encT1) {
		byte[] buf;
		byte[] mu = new byte[CrhBytes];
		byte[] c;
		byte[] c2 = new byte[DilithiumCTilde];
		Poly cp = new Poly(this);
		PolyVecMatrix aMatrix = new PolyVecMatrix(this);
		PolyVecL z = new PolyVecL(this);
		PolyVecK t1 = new PolyVecK(this);
		PolyVecK w1 = new PolyVecK(this);
		PolyVecK h = new PolyVecK(this);
		if (siglen != CryptoBytes_) {
			return false;
		}
		// System.out.println("publickey = ");
		// Helper.printByteArray(publicKey);
		t1 = Packing.UnpackPublicKey(t1, encT1, this);
		// System.out.println(t1.toString("t1"));
		// System.out.println("rho = ");
		// Helper.printByteArray(rho);
		if (!Packing.UnpackSignature(z, h, sig, this)) {
			return false;
		}
		c = Arrays.CopyOfRange(sig, 0, DilithiumCTilde);
		// System.out.println(z.toString("z"));
		// System.out.println(h.toString("h"));
		if (z.CheckNorm(GetDilithiumGamma1() - GetDilithiumBeta())) {
			return false;
		}
		// Compute crh(crh(rho, t1), msg)
		shake256Digest.BlockUpdate(rho, 0, rho.Length);
		shake256Digest.BlockUpdate(encT1, 0, encT1.Length);
		shake256Digest.OutputFinal(mu, 0, TrBytes);
		// System.out.println("mu before = ");
		// Helper.printByteArray(mu);
		shake256Digest.BlockUpdate(mu, 0, TrBytes);
		shake256Digest.BlockUpdate(msg, 0, msglen);
		shake256Digest.DoFinal(mu, 0);
		// System.out.println("mu after = ");
		// Helper.printByteArray(mu);
		// Matrix-vector multiplication; compute Az - c2^dt1
		cp.Challenge(Arrays.CopyOfRange(c, 0, DilithiumCTilde));
		// use only first DilithiumCTilde of c.
		// System.out.println("cp = ");
		// System.out.println(cp.toString());
		aMatrix.ExpandMatrix(rho);
		// System.out.println(aMatrix.toString("aMatrix = "));
		z.PolyVecNtt();
		aMatrix.PointwiseMontgomery(w1, z);
		cp.PolyNtt();
		// System.out.println("cp = ");
		// System.out.println(cp.toString());
		t1.ShiftLeft();
		t1.PolyVecNtt();
		t1.PointwisePolyMontgomery(cp, t1);
		// System.out.println(t1.toString("t1"));
		w1.Subtract(t1);
		w1.Reduce();
		w1.InvNttToMont();
		// System.out.println(w1.toString("w1 before caddq"));
		// Reconstruct w1
		w1.ConditionalAddQ();
		// System.out.println(w1.toString("w1 before hint"));
		w1.UseHint(w1, h);
		// System.out.println(w1.toString("w1"));
		buf = w1.PackW1();
		// System.out.println("buf = ");
		// Helper.printByteArray(buf);
		// System.out.println("mu = ");
		// Helper.printByteArray(mu);
		ShakeDigest shakeDigest256 = new ShakeDigest(256);
		shakeDigest256.BlockUpdate(mu, 0, CrhBytes);
		shakeDigest256.BlockUpdate(buf, 0, DilithiumK * DilithiumPolyW1PackedBytes);
		shakeDigest256.OutputFinal(c2, 0, DilithiumCTilde);
		// System.out.println("c = ");
		// Helper.printByteArray(c);
		// System.out.println("c2 = ");
		// Helper.printByteArray(c2);
		return Arrays.ConstantTimeAreEqual(c, c2);
	}

	public virtual byte[][] GenerateKeyPair() {
		byte[] seedBuf = new byte[SeedBytes];
		random.NextBytes(seedBuf);
		return GenerateKeyPairInternal(seedBuf);
	}

	public virtual byte[] SignSignature(byte[] msg, int msglen, byte[] rho, byte[] key, byte[] tr, byte[] t0Enc, byte[] s1Enc, byte[] s2Enc) {
		byte[] rnd = new byte[RndBytes];
		if (random != null) {
			random.NextBytes(rnd);
		}
		return SignSignatureInternal(msg, msglen, rho, key, tr, t0Enc, s1Enc, s2Enc, rnd);
	}

	public virtual byte[] Sign(byte[] msg, int mlen, byte[] rho, byte[] key, byte[] tr, byte[] t0, byte[] s1, byte[] s2) {
		return SignSignature(msg, mlen, rho, key, tr, t0, s1, s2);
	}

	public virtual bool SignVerify(byte[] sig, int siglen, byte[] msg, int msglen, byte[] rho, byte[] encT1) {
		//TODO: add domain separation
		// M' <- BytesToBits( IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) || ctx ) || M
		return SignVerifyInternal(sig, siglen, msg, msglen, rho, encT1);
	}

	public virtual bool SignOpen(byte[] msg, byte[] signedMsg, int signedMsglen, byte[] rho, byte[] t1) {
		//TODO: add domain separation
		// M' <- BytesToBits( IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) || ctx ) || M
		return SignVerify(signedMsg, signedMsglen, msg, msg.Length, rho, t1);
	}
}
