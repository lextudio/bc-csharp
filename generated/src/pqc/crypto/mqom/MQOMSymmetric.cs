namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using RijndaelEngine = Org.BouncyCastle.Crypto.Engines.RijndaelEngine;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>
/// Symmetric primitives for MQOM v2.1: block-cipher Enc, XOF, TweakSalt,
/// LinOrtho, SeedDerive, SeedCommit and PRG. Selects the right pair of
/// primitives for the security level:
/// </summary>
/// <remarks>
/// <code>
///   lambda  Enc                         XOF
///   128     AES-128                     SHAKE-128
///   192     Rijndael-256-256 truncated  SHAKE-256
///   256     Rijndael-256-256            SHAKE-256
/// </code>
///
/// <para>For lambda = 192 the Enc primitive is defined as
/// <c>Truncate_192(Enc_256(key || 0^64, ptx || 0^64))</c> -- the input
/// key and plaintext are zero-padded to 32 bytes, the ciphertext is
/// truncated back to 24 bytes.
///
/// </para><para>Cipher contexts (key-scheduled engines) are returned as opaque
/// <c>Object</c>s; pass them back through <c>encEncrypt</c> /
/// <c>seedDerive</c> / <c>seedCommit</c> unchanged.
///
/// </para><para>Instances are NOT thread-safe — scratch buffers are reused across the
/// symmetric subroutines. <see cref="MqomEngine"/> owns one symmetric instance per
/// engine, and engines are not shared across threads (each
/// <c>MQOMEngine.getInstance</c> call constructs a fresh one).</para>
/// </remarks>
internal sealed partial class MqomSymmetric {
	private readonly MqomParameters @params;

	private readonly int seedSize;

	private readonly int saltSize;

	private readonly int digestSize;

	private readonly int securityBits;

	// Per-instance scratch reused across hot-path calls. See class-level
	// thread-safety note above.
	//
	// Only buffers holding *public* derivatives are kept as instance scratch;
	// sensitive ones (linortho applied to secret seeds, Cat3 plaintext / ciphertext
	// pad blocks) are allocated per-call so witness-derived material does not
	// outlive a single primitive invocation.
	private readonly byte[] scratchKey;

	private readonly byte[] scratchTweakedSalt;

	internal MqomSymmetric(MqomParameters @params) {
		this.@params = @params;
		this.seedSize = @params.SeedSize;
		this.saltSize = @params.SaltSize;
		this.digestSize = @params.DigestSize;
		this.securityBits = @params.SecurityBits;
		int blockBytes = (securityBits == 128) ? 16 : 32;
		this.scratchKey = new byte[blockBytes];
		this.scratchTweakedSalt = new byte[saltSize];
	}

	internal int GetSeedSize() {
		return seedSize;
	}

	internal int GetSaltSize() {
		return saltSize;
	}

	internal int GetDigestSize() {
		return digestSize;
	}

	internal MqomParameters GetParameters() {
		return @params;
	}

	/* ============================ XOF ================================ */
	internal ShakeDigest NewXof() {
		return new ShakeDigest((securityBits == 128) ? 128 : 256);
	}

	internal void XofUpdateTag(ShakeDigest xof, int tag) {
		xof.Update((byte)(tag & 0xFF));
	}

	internal void XofSqueeze(ShakeDigest xof, byte[] @out, int outOff, int len) {
		xof.OutputFinal(@out, outOff, len);
	}

	/* ============================ TweakSalt ========================== */
	internal void TweakSalt(byte[] salt, byte[] tweakedSalt, int sel, int e, int j) {
		JavaSystem.Arraycopy(salt, 0, tweakedSalt, 0, saltSize);
		tweakedSalt[0] ^= (byte)((sel + 4 * e) & 0xFF);
		tweakedSalt[1] ^= (byte)(j & 0xFF);
		tweakedSalt[2] ^= (byte)((j >>> 8) & 0xFF);
	}

	/* ============================ LinOrtho =========================== */
	internal void LinOrtho(byte[] seed, int seedOff, byte[] @out, int outOff) {
		int h = seedSize / 2;
		for (int i = 0; i < h; i++) {
			@out[outOff + i] = (byte)(((sbyte)seed[seedOff + h + i] ^ (sbyte)seed[seedOff + i]) & 0xFF);
		}
		for (int i = 0; i < h; i++) {
			@out[outOff + h + i] = seed[seedOff + i];
		}
	}

	/* ============================ Enc ================================ */
	/// <summary>
	/// Schedule a fresh cipher context from the given seedSize-byte key.
	/// The key bytes are read into a reusable scratch buffer; BC's AES /
	/// Rijndael engines copy the key into their internal round-key tables on
	/// <c>init()</c>, so the scratch buffer is safe to reuse on the next call.
	/// </summary>
	internal object EncKeySched(byte[] key, int keyOff) {
		JavaSystem.Arraycopy(key, keyOff, scratchKey, 0, seedSize);
		if (securityBits != 128 && seedSize < scratchKey.Length) {
			// Zero-pad Cat3's 24-byte key out to the 32-byte Rijndael block.
			for (int i = seedSize; i < scratchKey.Length; i++) {
				scratchKey[i] = 0;
			}
		}
		IBlockCipher engine = (securityBits == 128) ? (IBlockCipher)AesEngine.NewInstance() : new RijndaelEngine(256);
		engine.Init(true, new KeyParameter(scratchKey));
		return engine;
	}

	/// <summary>
	/// Encrypt one seedSize-byte block under the keyed context. For lambda = 192
	/// the input is zero-padded to 32 bytes, encrypted with Rijndael-256-256,
	/// and the output is truncated to 24 bytes (reusing instance scratch).
	/// </summary>
	internal void EncEncrypt(object ctx, byte[] pt, int ptOff, byte[] ct, int ctOff) {
		if (securityBits != 192) {
			((IBlockCipher)ctx).ProcessBlock(pt, ptOff, ct, ctOff);
			return;
		}
		// securityBits == 192: pad-encrypt-truncate.
		//
		// padPt holds the secret plaintext block (a witness-derived seed for the
		// most common callers) so it is allocated per call rather than reused as
		// instance scratch — the buffer dies with the stack frame and does not
		// linger in the engine's heap state.
		byte[] padPt = new byte[32];
		byte[] padCt = new byte[32];
		JavaSystem.Arraycopy(pt, ptOff, padPt, 0, 24);
		((IBlockCipher)ctx).ProcessBlock(padPt, 0, padCt, 0);
		JavaSystem.Arraycopy(padCt, 0, ct, ctOff, 24);
	}

	/* ============================ SeedDerive ========================= */
	internal void SeedDerive(object ctx, byte[] seed, int seedOff, byte[] @out, int outOff) {
		// linortho holds a permutation of the (secret) seed bytes — allocate
		// per-call so it does not survive in the engine's heap state.
		byte[] linortho = new byte[seedSize];
		LinOrtho(seed, seedOff, linortho, 0);
		EncEncrypt(ctx, seed, seedOff, @out, outOff);
		for (int i = 0; i < seedSize; i++) {
			@out[outOff + i] = (byte)(((sbyte)@out[outOff + i] ^ (sbyte)linortho[i]) & 0xFF);
		}
	}

	/* ============================ SeedCommit ========================= */
	internal void SeedCommit(byte[] salt, int e, byte[] seed, int seedOff, byte[] @out, int outOff) {
		// Stand-alone form: schedule two contexts here. Used only by callers
		// that don't keep their own per-execution context pair (currently none).
		byte[] tweakedSalt1 = new byte[saltSize];
		TweakSalt(salt, tweakedSalt1, 0, e, 0);
		byte[] tweakedSalt2 = new byte[saltSize];
		JavaSystem.Arraycopy(tweakedSalt1, 0, tweakedSalt2, 0, saltSize);
		tweakedSalt2[0] = unchecked((byte)(tweakedSalt2[0] ^ (0x01)));
		object ctx1 = EncKeySched(tweakedSalt1, 0);
		object ctx2 = EncKeySched(tweakedSalt2, 0);
		SeedCommit(ctx1, ctx2, seed, seedOff, @out, outOff);
	}

	internal void SeedCommit(object ctx1, object ctx2, byte[] seed, int seedOff, byte[] @out, int outOff) {
		byte[] linortho = new byte[seedSize];
		LinOrtho(seed, seedOff, linortho, 0);
		EncEncrypt(ctx1, seed, seedOff, @out, outOff);
		for (int i = 0; i < seedSize; i++) {
			@out[outOff + i] = (byte)(((sbyte)@out[outOff + i] ^ (sbyte)linortho[i]) & 0xFF);
		}
		EncEncrypt(ctx2, seed, seedOff, @out, outOff + seedSize);
		for (int i = 0; i < seedSize; i++) {
			@out[outOff + seedSize + i] = (byte)(((sbyte)@out[outOff + seedSize + i] ^ (sbyte)linortho[i]) & 0xFF);
		}
	}

	/* ============================ PRG ================================ */
	internal void Prg(byte[] salt, int e, byte[] seed, int seedOff, int nbytes, byte[] @out, int outOff) {
		byte[] linortho = new byte[seedSize];
		LinOrtho(seed, seedOff, linortho, 0);
		int nblocks = nbytes / seedSize;
		int idx = 0;
		for (int i = 0; i < nblocks; i++) {
			TweakSalt(salt, scratchTweakedSalt, 3, e, i);
			object engine = EncKeySched(scratchTweakedSalt, 0);
			EncEncrypt(engine, seed, seedOff, @out, outOff + idx);
			for (int k = 0; k < seedSize; k++) {
				@out[outOff + idx + k] = (byte)(((sbyte)@out[outOff + idx + k] ^ (sbyte)linortho[k]) & 0xFF);
			}
			idx += seedSize;
		}
		int rem = nbytes - nblocks * seedSize;
		if (rem != 0) {
			TweakSalt(salt, scratchTweakedSalt, 3, e, nblocks);
			object engine = EncKeySched(scratchTweakedSalt, 0);
			byte[] block = new byte[seedSize];
			EncEncrypt(engine, seed, seedOff, block, 0);
			for (int k = 0; k < seedSize; k++) {
				block[k] = (byte)(((sbyte)block[k] ^ (sbyte)linortho[k]) & 0xFF);
			}
			JavaSystem.Arraycopy(block, 0, @out, outOff + idx, rem);
		}
	}
}
