namespace Org.BouncyCastle.Math.EC.Rfc9380;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IXof = Org.BouncyCastle.Crypto.IXof;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;
using X25519Field = Org.BouncyCastle.Math.EC.Rfc7748.X25519Field;
using X448Field = Org.BouncyCastle.Math.EC.Rfc7748.X448Field;

/// <summary>
/// The <c>hash_to_field</c> function of <see href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</see> (section 5),
/// as instantiated by the suites in this package.
/// </summary>
internal abstract partial class HashToField {
	// The digest size of SHA-512
	private const int DigestSize = 64;

	// L == ceil((ceil(log2(p)) + k) / 8), where p == 2^255 - 19 and k == 128
	private const int L25519 = 48;

	// The size of an encoded element of GF(2^255 - 19)
	private const int FieldBytes25519 = 32;

	// L == ceil((ceil(log2(p)) + k) / 8), where p == 2^448 - 2^224 - 1 and k == 224
	private const int L448 = 84;

	// The size of an encoded element of GF(2^448 - 2^224 - 1)
	private const int FieldBytes448 = 56;

	// The size of the hash that replaces a DST longer than 255 bytes: ceil(2 * k / 8), where k == 224
	private const int HashedDstSize448 = 56;

	// "H2C-OVERSIZE-DST-"
	private static readonly byte[] OversizeDstPrefix = new byte[] { 0x48, 0x32, 0x43, 0x2d, 0x4f, 0x56, 0x45, 0x52, 0x53, 0x49, 0x5a, 0x45, 0x2d, 0x44, 0x53, 0x54, 0x2d };

	// Z_pad for expand_message_xmd: a (zero) input block of the digest
	private static readonly byte[] ZPad = new byte[128];

	/// <summary>
	/// Hash a message to elements of GF(2^255 - 19), as for the curve25519 and edwards25519 suites
	/// (<c>expand_message_xmd</c> with SHA-512, L == 48).
	/// </summary>
	/// <param name="dst">the domain separation tag, which cannot be empty.</param>
	/// <param name="m">the message.</param>
	/// <param name="mOff">the offset into <c>m</c> at which the message starts.</param>
	/// <param name="mLen">the length of the message.</param>
	/// <param name="count">the number of field elements.</param>
	/// <returns>
	/// the field elements, one after the other, each fully reduced and encoded as 32 bytes (little-endian).
	/// </returns>
	internal static byte[] ForCurve25519(byte[] dst, byte[] m, int mOff, int mLen, int count) {
		IDigest d = CreateDigest();
		byte[] dstPrime = CreateDstPrime(d, dst, DigestSize);
		d.BlockUpdate(ZPad, 0, ZPad.Length);
		d.BlockUpdate(m, mOff, mLen);
		byte[] uniformBytes = ExpandMessageXmd(d, dstPrime, count * L25519);
		try {
			return Reduce25519(uniformBytes, count);
		}
		finally {
			Arrays.Clear(uniformBytes);
		}
	}

	/// <summary>
	/// Hash a message to elements of GF(2^448 - 2^224 - 1), as for the curve448 and edwards448 suites
	/// (<c>expand_message_xof</c> with SHAKE256, L == 84).
	/// </summary>
	/// <param name="dst">the domain separation tag, which cannot be empty.</param>
	/// <param name="m">the message.</param>
	/// <param name="mOff">the offset into <c>m</c> at which the message starts.</param>
	/// <param name="mLen">the length of the message.</param>
	/// <param name="count">the number of field elements.</param>
	/// <returns>
	/// the field elements, one after the other, each fully reduced and encoded as 56 bytes (little-endian).
	/// </returns>
	internal static byte[] ForCurve448(byte[] dst, byte[] m, int mOff, int mLen, int count) {
		IXof d = new ShakeDigest(256);
		byte[] dstPrime = CreateDstPrime(d, dst, HashedDstSize448);
		d.BlockUpdate(m, mOff, mLen);
		byte[] uniformBytes = ExpandMessageXof(d, dstPrime, count * L448);
		try {
			return Reduce448(uniformBytes, count);
		}
		finally {
			Arrays.Clear(uniformBytes);
		}
	}

	private static IDigest CreateDigest() {
		Sha512Digest d = new Sha512Digest();
		if (d.GetDigestSize() != DigestSize || d.ByteLength != ZPad.Length) {
			throw new System.InvalidOperationException();
		}
		return d;
	}

	private static byte[] CreateDstPrime(IDigest d, byte[] dst, int hashedDstSize) {
		int dstLen = dst.Length;
		if (dstLen < 1) {
			throw new System.ArgumentException("'dst' cannot be empty");
		}
		byte[] dstPrime;
		if (dstLen > 255) {
			dstLen = hashedDstSize;
			dstPrime = new byte[dstLen + 1];
			d.BlockUpdate(OversizeDstPrefix, 0, OversizeDstPrefix.Length);
			d.BlockUpdate(dst, 0, dst.Length);
			if (d is IXof) {
				((IXof)d).OutputFinal(dstPrime, 0, dstLen);
			}
			else {
				d.DoFinal(dstPrime, 0);
			}
		}
		else {
			dstPrime = new byte[dstLen + 1];
			JavaSystem.Arraycopy(dst, 0, dstPrime, 0, dstLen);
		}
		dstPrime[dstLen] = (byte)dstLen;
		return dstPrime;
	}

	// Each element is OS2IP of L25519 bytes, reduced. Not private so that tests can reach arbitrary values.
	internal static byte[] Reduce25519(byte[] uniformBytes, int count) {
		byte[] fes = new byte[count * FieldBytes25519];
		int[] z = X25519Field.Create();
		for (int i = 0; i < count; ++i) {
			Decode25519(uniformBytes, i * L25519, z);
			X25519Field.Normalize(z);
			X25519Field.Encode(z, fes, i * FieldBytes25519);
		}
		return fes;
	}

	private static void Decode25519(byte[] bs, int off, int[] z) {
		// OS2IP of L25519 bytes, reduced using 2^255 == 19 and 2^256 == 38 (mod p)
		int[] n = new int[16];
		for (int i = 0; i < L25519 / 4; ++i) {
			n[L25519 / 4 - 1 - i] = Pack.BigEndianToInt(bs, off + i * 4);
		}
		int[] t = X25519Field.Create();
		X25519Field.Decode255((uint[])(object)(n), 0, z, 0);
		X25519Field.Decode255((uint[])(object)(n), 8, t, 0);
		X25519Field.Mul(t, 38, t);
		t[0] += 19 * (n[7] >>> 31);
		X25519Field.Add(z, t, z);
		Arrays.Clear(n);
	}

	private static void Decode448(byte[] bs, int off, uint[] z) {
		int[] z_ = ((int[])(object)z);
		// OS2IP of L448 bytes, n == n0 + 2^448 * n1, reduced using 2^448 == 2^224 + 1 (mod p)
		byte[] n0 = new byte[56];
		for (int i = 0; i < 56; ++i) {
			n0[i] = bs[off + L448 - 1 - i];
		}
		// n1 + 2^224 * n1
		byte[] n1 = new byte[56];
		for (int i = 0; i < 28; ++i) {
			n1[i] = n1[28 + i] = bs[off + L448 - 57 - i];
		}
		int[] t = ((int[])(object)X448Field.Create());
		X448Field.Decode448(n0, (uint[])(object)(z_));
		X448Field.Decode448(n1, (uint[])(object)(t));
		X448Field.Add((uint[])(object)(z_), (uint[])(object)(t), (uint[])(object)(z_));
		Arrays.Clear(n0);
		Arrays.Clear(n1);
	}

	private static byte[] ExpandMessageXmd(IDigest d, byte[] dstPrime, int lenInBytes) {
		// The digest has already been updated with Z_pad || msg. The result may be longer than requested.
		//        assert 0 < lenInBytes && lenInBytes <= 255 * DIGEST_SIZE;
		int ell = (lenInBytes + (DigestSize - 1)) / DigestSize;
		byte[] b_0 = new byte[DigestSize];
		byte[] uniformBytes = new byte[ell * DigestSize];
		d.Update((byte)(lenInBytes >>> 8));
		d.Update((byte)lenInBytes);
		d.Update(unchecked((byte)(0x00)));
		d.BlockUpdate(dstPrime, 0, dstPrime.Length);
		d.DoFinal(b_0, 0);
		d.BlockUpdate(b_0, 0, DigestSize);
		d.Update(unchecked((byte)(0x01)));
		d.BlockUpdate(dstPrime, 0, dstPrime.Length);
		d.DoFinal(uniformBytes, 0);
		for (int i = 2; i <= ell; ++i) {
			int off = (i - 1) * DigestSize;
			Bytes.Xor(DigestSize, b_0, 0, uniformBytes, off - DigestSize, uniformBytes, off);
			d.BlockUpdate(uniformBytes, off, DigestSize);
			d.Update((byte)i);
			d.BlockUpdate(dstPrime, 0, dstPrime.Length);
			d.DoFinal(uniformBytes, off);
		}
		Arrays.Clear(b_0);
		return uniformBytes;
	}

	private static byte[] ExpandMessageXof(IXof d, byte[] dstPrime, int lenInBytes) {
		// The XOF has already been updated with msg
		//        assert 0 < lenInBytes && lenInBytes <= 65535;
		byte[] uniformBytes = new byte[lenInBytes];
		d.Update((byte)(lenInBytes >>> 8));
		d.Update((byte)lenInBytes);
		d.BlockUpdate(dstPrime, 0, dstPrime.Length);
		d.OutputFinal(uniformBytes, 0, lenInBytes);
		return uniformBytes;
	}

	// Each element is OS2IP of L448 bytes, reduced. Not private so that tests can reach arbitrary values.
	internal static byte[] Reduce448(byte[] uniformBytes, int count) {
		byte[] fes = new byte[count * FieldBytes448];
		int[] z = ((int[])(object)X448Field.Create());
		for (int i = 0; i < count; ++i) {
			Decode448(uniformBytes, i * L448, (uint[])(object)(z));
			X448Field.Normalize((uint[])(object)(z));
			X448Field.Encode((uint[])(object)(z), fes, i * FieldBytes448);
		}
		return fes;
	}
}
