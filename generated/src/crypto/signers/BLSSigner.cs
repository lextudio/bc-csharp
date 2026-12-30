namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bls12_381BasicScheme = Org.BouncyCastle.Crypto.Bls.Bls12_381BasicScheme;
using Bls12_381G1 = Org.BouncyCastle.Crypto.Bls.Bls12_381G1;
using Bls12_381G2HashToCurve = Org.BouncyCastle.Crypto.Bls.Bls12_381G2HashToCurve;
using Bls12_381G2Point = Org.BouncyCastle.Crypto.Bls.Bls12_381G2Point;
using Bls12_381Pairing = Org.BouncyCastle.Crypto.Bls.Bls12_381Pairing;
using Bls12_381Serialization = Org.BouncyCastle.Crypto.Bls.Bls12_381Serialization;
using Bls12_381SubgroupCheck = Org.BouncyCastle.Crypto.Bls.Bls12_381SubgroupCheck;
using BlsPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.BlsPrivateKeyParameters;
using BlsPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.BlsPublicKeyParameters;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Fp12Element = Org.BouncyCastle.Crypto.Bls.Fp12Element;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ISigner = Org.BouncyCastle.Crypto.ISigner;

/*
 * Generic BLS12-381 signer implementing the BC {@link Signer} interface.
 * <p>
 * Signs and verifies under a configurable BLS hash-to-curve domain
 * separation tag, defaulting to the BasicScheme DST
 * {@code BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_}. The
 * {@link #BLSSigner(byte[])} constructor lets callers select the
 * ProofOfPossession DST
 * ({@link BLS12_381ProofOfPossession#DST}) for Eth2 interop, or supply any
 * other RFC 9380 DST.
 * <p>
 * Note that the MessageAugmentation suite is intentionally NOT supported
 * here, since its hash input is {@code pk || msg} — the pubkey must be
 * available at sign time, which doesn't fit the {@link Signer}
 * "sk + buffered message" contract cleanly. Callers wanting AUG should
 * use {@link org.bouncycastle.crypto.bls.BLS12_381MessageAugmentation}
 * directly.
 * <p>
 * Produces and accepts 96-byte Zcash-format compressed G2 signatures, the
 * same encoding used by Eth2 / IETF draft-irtf-cfrg-bls-signature.
 */
public partial class BlsSigner : ISigner {
	private readonly byte[] dst;

	private readonly BlsSigner.WipingBuffer buffer = new BlsSigner.WipingBuffer();

	private bool forSigning;

	private BlsPrivateKeyParameters privateKey;

	private BlsPublicKeyParameters publicKey;

	/*
	 * Construct a signer with the BasicScheme DST
	 * ({@code BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_}).
	 */
	public BlsSigner() : this(Bls12_381BasicScheme.DST) {
	}

	/*
	 * Construct a signer with an explicit hash-to-curve DST. For Eth2
	 * interop pass {@link BLS12_381ProofOfPossession#DST}.
	 */
	public BlsSigner(byte[] dst) {
		if (dst == null) {
			throw new System.ArgumentException("dst must not be null");
		}
		this.dst = Arrays.Clone(dst);
	}

	public virtual void Init(bool forSigning, ICipherParameters param) {
		this.forSigning = forSigning;
		if (forSigning) {
			if (!(param is BlsPrivateKeyParameters)) {
				throw new System.ArgumentException("signing requires a BLSPrivateKeyParameters");
			}
			this.privateKey = (BlsPrivateKeyParameters)param;
			this.publicKey = null;
		}
		else {
			if (!(param is BlsPublicKeyParameters)) {
				throw new System.ArgumentException("verification requires a BLSPublicKeyParameters");
			}
			this.privateKey = null;
			this.publicKey = (BlsPublicKeyParameters)param;
		}
		Reset();
	}

	public virtual void Update(byte b) {
		buffer.Write(b);
	}

	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		if (@in == null) {
			throw new System.ArgumentNullException(null, "input must not be null");
		}
		buffer.Write(@in, off, len);
	}

	public virtual byte[] GenerateSignature() {
		if (!forSigning || privateKey == null) {
			throw new System.InvalidOperationException("BLSSigner not initialised for signing");
		}
		byte[] msg = buffer.Snapshot();
		byte[] sk = privateKey.GetEncoded();
		try {
			Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(dst);
			Bls12_381G2Point q = h.HashToCurve(msg);
			Bls12_381G2Point sig = q.ConstantTimeMultiply(sk);
			return Bls12_381Serialization.CompressG2(sig);
		}
		finally {
			Arrays.Fill(sk, unchecked((byte)(0)));
			// Wipe the snapshot copy in addition to the resetting the
			// backing buffer — hashToCurve has already read every byte
			// through the SHA-256 expand_message_xmd, so the array is
			// safe to zero at this point. See WipingBuffer's doc for
			// why the snapshot is needed at all.
			Arrays.Fill(msg, unchecked((byte)(0)));
			Reset();
		}
	}

	public virtual bool VerifySignature(byte[] signature) {
		if (forSigning || publicKey == null) {
			throw new System.InvalidOperationException("BLSSigner not initialised for verification");
		}
		try {
			Bls12_381G2Point sig;
			try {
				sig = Bls12_381Serialization.DecompressG2(signature);
			}
			catch (System.ArgumentException malformed) {
				return false;
			}
			ECPoint pk = publicKey.GetPublicPoint();
			if (sig.IsInfinity() || !Bls12_381SubgroupCheck.IsInG2Subgroup(sig)) {
				return false;
			}
			byte[] msg = buffer.Snapshot();
			try {
				Bls12_381G2HashToCurve h = new Bls12_381G2HashToCurve(dst);
				Bls12_381G2Point q = h.HashToCurve(msg);
				ECCurve curve = Bls12_381G1.CreateCurve();
				ECPoint g1 = Bls12_381G1.GetGenerator(curve);
				// e(g1, sig) == e(pk, H(msg))   <=>   e(g1, sig) * e(-pk, H(msg)) == 1
				Fp12Element acc = Bls12_381Pairing.MultiPair(new ECPoint[] { g1, pk.Negate() }, new Bls12_381G2Point[] { sig, q });
				return Fp12Element.ONE.Equals(acc);
			}
			finally {
				Arrays.Fill(msg, unchecked((byte)(0)));
			}
		}
		finally {
			Reset();
		}
	}

	public virtual void Reset() {
		buffer.WipeAndReset();
	}

	/*
	 * Wipe-aware byte buffer backing the {@link Signer#update update}
	 * contract — bytes accumulate here between {@link #init} /
	 * {@link #reset} cycles.
	 * <p>
	 * <b>Wipe scope</b> (W3 in the review):
	 * <ul>
	 *   <li>On {@link #wipeAndReset}: zero positions {@code 0..count} of
	 *       the current backing array, then reset {@code count}. Called
	 *       from the signer's {@code reset()}.</li>
	 *   <li>On internal capacity growth: zero the old backing array
	 *       before releasing it to GC, so the doubling-resize pattern
	 *       doesn't leave a chain of obsolete buffers each holding a
	 *       prefix of the message.</li>
	 *   <li>On {@link #snapshot}: returns a fresh defensive copy that
	 *       the signer's {@code finally} block zeroes after the
	 *       hash-to-curve consumes it. The copy is unavoidable because
	 *       {@code hashToCurve} takes a {@code byte[]}, not a
	 *       {@code (byte[], offset, length)} triple.</li>
	 * </ul>
	 * <p>
	 * <b>What this does NOT cover.</b> The wipe is best-effort. Message
	 * bytes still flow through the SHA-256 block buffer inside
	 * {@code expand_message_xmd}; the JVM may relocate arrays during GC,
	 * leaving spectral copies behind; and reflection / native debuggers
	 * can observe live bytes anyway. The replacement of the previous
	 * {@link java.io.ByteArrayOutputStream}-derived buffer was driven by
	 * the doubling-resize gap above — the prior class overstated wipe
	 * coverage in its docstring. In typical BLS use the message is not
	 * secret (consensus signing roots, transaction bodies), so a strict
	 * wipe is not load-bearing for the signer; this class minimises
	 * residence as a defence-in-depth measure for callers who choose to
	 * sign sensitive data.
	 * <p>
	 * Not thread-safe — the BC {@link Signer} contract is per-instance,
	 * per-thread.
	 */
	internal sealed partial class WipingBuffer {
		internal byte[] buf = new byte[64];

		internal int count;

		internal void Write(byte b) {
			EnsureCapacity(LongSize(count, 1));
			buf[count++] = b;
		}

		internal void Write(byte[] @in, int off, int len) {
			if (@in == null) {
				throw new System.ArgumentNullException(null, "input array must not be null");
			}
			if (off < 0 || len < 0 || ((long)off + (long)len) > (long)@in.Length) {
				throw new System.IndexOutOfRangeException("off=" + off + " len=" + len + " in.length=" + @in.Length);
			}
			EnsureCapacity(LongSize(count, len));
			JavaSystem.Arraycopy(@in, off, buf, count, len);
			count += len;
		}

		/*
		 * @return a fresh copy of bytes {@code 0..count}. The caller is
		 * responsible for wiping the returned array once consumed.
		 */
		internal byte[] Snapshot() {
			byte[] @out = new byte[count];
			JavaSystem.Arraycopy(buf, 0, @out, 0, count);
			return @out;
		}

		internal void WipeAndReset() {
			Arrays.Fill(buf, 0, count, unchecked((byte)(0)));
			count = 0;
		}

		/*
		 * Compute {@code current + delta} as a {@code long} to detect
		 * {@code int} overflow at the {@code count + len} boundary.
		 * Casting through {@code long} avoids the silent wrap-around
		 * that {@code int + int} would produce for ~2GB messages, which
		 * would translate to negative-capacity arguments later.
		 */
		internal static long LongSize(int current, int delta) {
			return (long)current + (long)delta;
		}

		internal void EnsureCapacity(long needed) {
			if (needed <= buf.Length) {
				return;
			}
			if (needed > unchecked((long)(Integer.MAX_VALUE - 8))) {
				throw new System.OutOfMemoryException("BLSSigner buffer would exceed maximum array size");
			}
			int newCap = buf.Length;
			while ((long)newCap < needed) {
				long doubled = (long)newCap << 1;
				if (doubled > unchecked((long)(Integer.MAX_VALUE - 8))) {
					newCap = Integer.MAX_VALUE - 8;
					break;
				}
				newCap = (int)doubled;
			}
			byte[] grown = new byte[newCap];
			JavaSystem.Arraycopy(buf, 0, grown, 0, count);
			// Wipe BEFORE releasing the old buffer to GC: this is the
			// load-bearing part of W3. Without it, every doubling-grow
			// leaves another stale buffer in the heap.
			Arrays.Fill(buf, 0, count, unchecked((byte)(0)));
			buf = grown;
		}
	}
}
