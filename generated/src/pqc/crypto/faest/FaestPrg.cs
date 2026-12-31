namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;

/// <summary>AES-CTR pseudo-random generator matching <c>faest-ref/aes.c</c> <c>prg()</c>.</summary>
/// <remarks>
/// <para>
/// Layout of the 16-byte counter block:
/// <code>
///   [counter (4 LE bytes)][middle (8 bytes)][tweak base (4 LE bytes)]
/// </code>
/// On entry the IV is copied verbatim, then <c>tweak</c> is added as a 32-bit
/// little-endian value to the last 4 bytes (<c>add_to_upper_word</c>). Each
/// AES output block then increments the first 4 bytes (<c>aes_increment_iv</c>)
/// — the lower 32-bit counter — while the rest of the block stays
/// fixed. AES key length is selected by <c>lambda</c>: 128 / 192 / 256 bit.
/// </para><para>
/// Side-channel note: uses BC's <see cref="AesEngine"/>. Each <c>init()</c>
/// call clones the S-box into a fresh array, which BC documents
/// (<c>AESEngine.java:460</c>) as introducing enough cache-line noise to
/// defeat standard cache-monitoring attacks on the secret seed material.
/// Replacing this with the in-package bit-serial <c>FaestAES.encrypt</c> was
/// measured at &gt;700&amp;times; slower because the PRG is called thousands of
/// times during BAVC/VOLE tree expansion; the cache-clone mitigation is
/// preferred.
/// </para><para>
/// faest-ref source of truth: <c>prg</c>, aes.c:307.</para>
/// </remarks>
internal sealed partial class FaestPrg {
	private FaestPrg() {
	}

	/// <summary>
	/// Run AES-CTR with key <c>key[keyOff..keyOff+lambda/8]</c> starting at
	/// counter <c>iv + tweak (in upper word)</c>, producing <c>outLen</c>
	/// bytes into <c>out[outOff..]</c>.
	/// </summary>
	internal static void Prg(byte[] key, int keyOff, byte[] iv, int ivOff, long tweak, int lambda, byte[] @out, int outOff, int outLen) {
		byte[] ctr = new byte[FaestParameters.IvSize];
		JavaSystem.Arraycopy(iv, ivOff, ctr, 0, FaestParameters.IvSize);
		AddToUpperWord(ctr, tweak);
		byte[] aesKey = new byte[lambda / 8];
		JavaSystem.Arraycopy(key, keyOff, aesKey, 0, lambda / 8);
		AesEngine aes = new AesEngine();
		aes.Init(true, new KeyParameter(aesKey));
		byte[] block = new byte[16];
		int produced = 0;
		while (produced + 16 <= outLen) {
			aes.ProcessBlock(ctr, 0, @out, outOff + produced);
			produced += 16;
			IncrementLow32(ctr);
		}
		if (produced < outLen) {
			aes.ProcessBlock(ctr, 0, block, 0);
			JavaSystem.Arraycopy(block, 0, @out, outOff + produced, outLen - produced);
		}
	}

	/// <summary>
	/// Add <c>tweak</c> (treated as unsigned 32-bit) to the last 4 bytes of
	/// <c>iv</c> interpreted little-endian. faest-ref: aes.c:300.
	/// </summary>
	private static void AddToUpperWord(byte[] iv, long tweak) {
		int off = FaestParameters.IvSize - 4;
		int v = (iv[off] & 0xff) | ((iv[off + 1] & 0xff) << 8) | ((iv[off + 2] & 0xff) << 16) | ((iv[off + 3] & 0xff) << 24);
		v = (int)(v + tweak);
		iv[off] = (byte)v;
		iv[off + 1] = (byte)(v >>> 8);
		iv[off + 2] = (byte)(v >>> 16);
		iv[off + 3] = (byte)(v >>> 24);
	}

	/// <summary>
	/// Increment the first 4 bytes of <c>iv</c> treated as a little-endian
	/// 32-bit counter. faest-ref: aes.c:51.
	/// </summary>
	private static void IncrementLow32(byte[] iv) {
		int v = (iv[0] & 0xff) | ((iv[1] & 0xff) << 8) | ((iv[2] & 0xff) << 16) | ((iv[3] & 0xff) << 24);
		v++;
		iv[0] = (byte)v;
		iv[1] = (byte)(v >>> 8);
		iv[2] = (byte)(v >>> 16);
		iv[3] = (byte)(v >>> 24);
	}
}
