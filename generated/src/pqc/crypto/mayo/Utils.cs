namespace Org.BouncyCastle.Pqc.Crypto.Mayo;

using Org.BouncyCastle.Sharpen;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Gf16 = Org.BouncyCastle.Math.Raw.Gf16;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

internal partial class Utils {
	/// <summary>
	/// Bytes of SHAKE256 output squeezed after the encoded target t to seed the linear term
	/// Lambda: a 16-byte AES-128 key followed by a 16-byte IV.
	/// </summary>
	internal const int LAMBDA_SEED_BYTES = 32;

	public static void UnpackMVecs(byte[] @in, int inOff, long[] @out, int outOff, int vecs, int m) {
		int mVecLimbs = (m + 15) >> 4;
		int bytesToCopy = m >> 1;
		// Number of bytes to copy per vector
		// bytes of the last limb used, 1 to 8 as m is even (MayoParameters rejects an odd m)
		int lastblockLen = 8 - (mVecLimbs << 3) + bytesToCopy;
		int last = mVecLimbs - 1;
		// Process vectors in reverse order
		for (int i = vecs - 1, outOff2 = outOff + i * mVecLimbs, inOff2 = inOff + i * bytesToCopy; i >= 0; i--, outOff2 -= mVecLimbs, inOff2 -= bytesToCopy) {
			// The whole limbs, then whatever part of a limb the vector's tail occupies.
			Pack.LittleEndianToLong(@in, inOff2, @out, outOff2, last);
			@out[outOff2 + last] = Pack.LittleEndianToLong_Low(@in, inOff2 + (last << 3), lastblockLen);
		}
	}

	/// <summary>Packs m-vectors from an array of 64-bit limbs into a packed byte array.</summary>
	/// <param name="in">the input long array containing the m-vectors</param>
	/// <param name="out">the output byte array that will contain the packed data</param>
	/// <param name="vecs">the number of vectors</param>
	/// <param name="m">the m parameter (used to compute m_vec_limbs and copy lengths)</param>
	public static void PackMVecs(long[] @in, byte[] @out, int outOff, int vecs, int m) {
		int mVecLimbs = (m + 15) >> 4;
		int bytesToCopy = m >> 1;
		// Number of bytes per vector to write
		// Between one and eight, and never zero, for the reason given in unpackMVecs.
		int lastBlockLen = 8 - (mVecLimbs << 3) + bytesToCopy;
		int last = mVecLimbs - 1;
		// Process each vector in order
		for (int i = 0, inOff = 0; i < vecs; i++, outOff += bytesToCopy, inOff += mVecLimbs) {
			// The whole limbs, then whatever part of a limb the vector's tail occupies.
			Pack.LongToLittleEndian(@in, inOff, last, @out, outOff);
			Pack.LongToLittleEndian_Low(@in[inOff + last], @out, outOff + (last << 3), lastBlockLen);
		}
	}

	/// <summary>
	/// Expands a compact secret key (mayo.c mayo_expand_sk): S = SHAKE256(seed_sk) is the public
	/// seed followed by the encoded oil space, which is decoded into O, and the public seed opens
	/// the keystream P1 and P2 are unpacked from, positioned at P1's first m-vector.
	/// </summary>
	/// <param name="p">Mayo parameters</param>
	/// <param name="seed_sk">the compact secret key</param>
	/// <param name="O">buffer of v * o, holding the decoded oil space on return</param>
	/// <returns>the keystream P1 and P2 are unpacked from</returns>
	/// <remarks>
	/// S is secret, and it is nothing to the caller: it is built here, read here, and cleared here
	/// however this method leaves, so it is neither reachable nor uncleared once it has returned.
	/// That is why it is not a parameter, and it is the only difference in this respect from the
	/// overload below, whose caller does have a use for S - the key generator passes the buffer it
	/// assembles the public key in, the public seed being the first thing that key carries. What
	/// the returned stream keeps of S is the public seed alone, in the AES key schedule its
	/// constructor built: that seed is what the public key publishes, so holding it is not holding
	/// a secret. O is the caller's, and it clears it.
	/// </remarks>
	internal static MVecKeystream ExpandSkStreamed(MayoParameters p, byte[] seed_sk, byte[] O) {
		byte[] S = new byte[p.PkSeedBytes + p.GetOBytes()];
		try {
			return ExpandSkStreamed(p, seed_sk, S, O);
		}
		finally {
			Arrays.Fill(S, unchecked((byte)(0)));
		}
	}

	/// <summary>
	/// Expands a compact secret key as the overload above does, but takes the buffer S is built
	/// in from the caller, for a caller that has a use for S: the key generator passes the public
	/// key it is assembling, whose first field is that same public seed.
	/// </summary>
	/// <param name="p">Mayo parameters</param>
	/// <param name="seed_sk">the compact secret key</param>
	/// <param name="seed_pk">
	/// buffer of at least pk_seed_bytes + O_bytes, holding S at its head on return;
	///                the caller owns it, and its tail is secret until the caller overwrites or
	///                clears it
	/// </param>
	/// <param name="O">buffer of v * o, holding the decoded oil space on return</param>
	/// <returns>the keystream P1 and P2 are unpacked from</returns>
	internal static MVecKeystream ExpandSkStreamed(MayoParameters p, byte[] seed_sk, byte[] seed_pk, byte[] O) {
		int pkSeedBytes = p.PkSeedBytes;
		ShakeDigest shake = new ShakeDigest(256);
		shake.BlockUpdate(seed_sk, 0, seed_sk.Length);
		shake.OutputFinal(seed_pk, 0, pkSeedBytes + p.GetOBytes());
		Gf16.Decode(seed_pk, pkSeedBytes, O, 0, O.Length);
		return new MVecKeystream(p, seed_pk);
	}

	/// <summary>
	/// Expands the linear term Lambda from the 32 bytes that follow the encoded target in the
	/// SHAKE256 stream, and unpacks it into an array of 64-bit limbs.
	/// </summary>
	/// <param name="p">Mayo parameters</param>
	/// <param name="seed">buffer holding the 32-byte Lambda seed</param>
	/// <param name="seedOff">offset of the seed within <c>seed</c></param>
	/// <param name="lambda">output limbs, at least <c>n * m_vec_limbs</c> of them</param>
	/// <remarks>
	/// <para>
	/// The seed is split into a 16-byte AES-128 key and a 16-byte IV, so all 256 bits feed every
	/// byte of the keystream. Block j is AES-128(key, IV xor j) with the 32-bit block index written
	/// big-endian into the last four bytes of the IV and exclusive-ored in. That is not what
	/// CTR mode computes: a CTR counter is added to the IV with carry propagation, and the
	/// two coincide only when the IV's low bytes are zero. <see cref="MVecKeystream"/> can therefore be a
	/// plain CTR keystream (its IV is all zeros) while Lambda, whose IV is 16 seed bytes, cannot -
	/// hence the counter block is built here and encrypted with a bare AES engine.
	///
	/// </para><para>
	/// The counter is exclusive-ored into the seed's own IV half and taken back out around each
	/// block rather than into a copy of it, so the IV never exists anywhere but in the caller's
	/// buffer and that buffer is left exactly as it was found - however this method leaves, which
	/// is what the finally around the block is for. Both callers hand it a buffer they go on to
	/// use: signing's holds the encoded target and clears it at the end of the signature,
	/// verification's is compared against nothing but is read again.</para>
	/// </remarks>
	internal static void DeriveLambda(MayoParameters p, byte[] seed, int seedOff, long[] lambda) {
		int n = p.N;
		int m = p.M;
		int nbytes = n * (m >> 1);
		IBlockCipher aesEngine = AesEngine.NewInstance();
		aesEngine.Init(true, new KeyParameter(seed, seedOff, 16));
		int blockSize = aesEngine.GetBlockSize();
		// 16 bytes for AES
		// whole blocks, so the last is encrypted in place; the padding is never read
		byte[] ks = new byte[((nbytes + blockSize - 1) / blockSize) * blockSize];
		LambdaKeystream(aesEngine, seed, seedOff + 16, ks, nbytes);
		UnpackMVecs(ks, 0, lambda, 0, n, m);
		Arrays.Fill(ks, unchecked((byte)(0)));
	}

	/// <summary>
	/// The counter-block loop <c>deriveLambda</c> expands Lambda with: block j of <c>ks</c> is
	/// <c>aesEngine</c> applied to the sixteen bytes at <c>ivOff</c>, with j exclusive-ored into
	/// the last four of them big-endian and taken back out again straight afterwards.
	/// </summary>
	/// <param name="aesEngine">a block cipher already keyed for encryption</param>
	/// <param name="seed">the buffer holding the IV, which this leaves exactly as it found it</param>
	/// <param name="ivOff">the offset of the sixteen-byte IV within <c>seed</c></param>
	/// <param name="ks">the keystream, whole blocks of it</param>
	/// <param name="nbytes">how much of <c>ks</c> is wanted; the last block is filled either way</param>
	/// <remarks>
	/// The counter goes into the caller's own IV rather than into a copy of it, so the IV exists
	/// nowhere but there, and the finally is what makes taking it back out unconditional. It is a
	/// method of its own so that the finally stays next to the exclusive-or it undoes: inlined,
	/// the two would sit either side of the unpack and the clear that follow them in
	/// <c>deriveLambda</c>, and the pairing is the whole of what makes the borrowing safe.
	/// </remarks>
	internal static void LambdaKeystream(IBlockCipher aesEngine, byte[] seed, int ivOff, byte[] ks, int nbytes) {
		int blockSize = aesEngine.GetBlockSize();
		for (int ctr = 0, offset = 0; offset < nbytes; ctr++, offset += blockSize) {
			XorCounter(seed, ivOff, ctr);
			try {
				aesEngine.ProcessBlock(seed, ivOff, ks, offset);
			}
			finally {
				XorCounter(seed, ivOff, ctr);
			}
		}
	}

	/// <summary>
	/// Exclusive-ors the 32-bit block index into the last four bytes of the IV, big-endian.
	/// Its own inverse, which is how <c>lambdaKeystream</c> takes it back out again.
	/// </summary>
	private static void XorCounter(byte[] seed, int ivOff, int ctr) {
		seed[ivOff + 12] ^= (byte)(ctr >>> 24);
		seed[ivOff + 13] ^= (byte)(ctr >>> 16);
		seed[ivOff + 14] ^= (byte)(ctr >>> 8);
		seed[ivOff + 15] ^= (byte)ctr;
	}
}
