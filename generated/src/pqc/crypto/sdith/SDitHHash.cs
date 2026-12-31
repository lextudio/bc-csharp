namespace Org.BouncyCastle.Pqc.Crypto.Sdith;

using Org.BouncyCastle.Sharpen;
using Sha3Digest = Org.BouncyCastle.Crypto.Digests.Sha3Digest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>
/// Domain-separated SHA3 / SHAKE wrappers for SDitH, matching the reference
/// hash-sha3.c and rng.c. Each hash absorbs a single one-byte prefix
/// (HASH_COM=0, HASH_H1=1, HASH_H2=2, HASH_TREE=3) before any payload.
/// </summary>
/// <remarks>
/// For category 1 the hash is SHA3-256 and the XOF is SHAKE128 — this matches
/// the cat1 settings used by the shipped KAT vectors. The class wires those in
/// as static factories; the digest sizes are exposed via the SDitHParameters
/// the engine carries.
/// </remarks>
internal sealed partial class SDitHHash {
	internal const byte HASH_COM = 0;

	internal const byte HASH_H1 = 1;

	internal const byte HASH_H2 = 2;

	internal const byte HASH_TREE = 3;

	private readonly Sha3Digest digest;

	private SDitHHash(int bitLength, byte prefix) {
		this.digest = new Sha3Digest(bitLength);
		this.digest.Update(prefix);
	}

	internal static SDitHHash Sha3(int bitLength, byte prefix) {
		return new SDitHHash(bitLength, prefix);
	}

	internal static ShakeDigest Shake(int bitLength) {
		return new ShakeDigest(bitLength);
	}

	internal void Update(byte b) {
		digest.Update(b);
	}

	internal void Update(byte[] @in, int off, int len) {
		digest.BlockUpdate(@in, off, len);
	}

	internal void Update(byte[] @in) {
		digest.BlockUpdate(@in, 0, @in.Length);
	}

	internal int GetDigestSize() {
		return digest.GetDigestSize();
	}

	internal void DoFinal(byte[] @out, int off) {
		digest.DoFinal(@out, off);
	}

	internal static void OneShot(int bitLength, byte prefix, byte[] data, int dataOff, int dataLen, byte[] @out, int outOff) {
		SDitHHash h = new SDitHHash(bitLength, prefix);
		h.Update(data, dataOff, dataLen);
		h.DoFinal(@out, outOff);
	}

	internal static void ShakeOneShot(int shakeBits, byte[] seed, int seedOff, int seedLen, byte[] @out, int outOff, int outLen) {
		ShakeDigest xof = new ShakeDigest(shakeBits);
		xof.BlockUpdate(seed, seedOff, seedLen);
		xof.OutputFinal(@out, outOff, outLen);
	}
}
