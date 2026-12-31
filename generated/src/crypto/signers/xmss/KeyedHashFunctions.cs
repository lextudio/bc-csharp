namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IXof = Org.BouncyCastle.Crypto.IXof;

/// <summary>
/// Crypto functions for XMSS: the keyed hash functions F, H, H_msg and PRF of RFC 8391 sec. 4.1.2,
/// and the PRFkeygen SP 800-208 sec. 5 adds to them for deriving WOTS+ private keys (sec. 6.2).
/// </summary>
/// <remarks>
/// <para>
/// Each of them hashes <c>toByte(i, len) || key || in</c> under its own domain separator i,
/// where len is n for the RFC 8391 parameter sets (sec. 5.1) and for SP 800-208's SHA-256 and
/// SHAKE256/256 ones (sec. 5.1 and 5.3), but 4 for its two n = 24 families, SHA-256/192 and
/// SHAKE256/192 (sec. 5.2 and 5.4) - so the prefix is not always n bytes, and n = 24 is where it is
/// not. BC 1.87 and earlier hashed toByte(i, 24) there, which no other implementation does; a key from
/// those releases is still built with that legacy prefix so that it goes on signing under the public
/// key it was published with, and <see cref="WotsPlusParameters"/> is where the choice is made.
/// </para><para>
/// That concatenation carries no length prefix - so it is unambiguous only because every argument has
/// the fixed length RFC 8391 sec. 4.1.2 gives it: F an n-byte key and an n-byte string, H an n-byte
/// key and a 2n-byte string, H_msg a 3n-byte key and a message of any length, PRF an n-byte key and a
/// 32-byte index, PRFkeygen an n-byte key and the n + 32 bytes of SEED || ADRS (SP 800-208 sec. 6.2),
/// where n is the digestSize this instance was built with.
/// </para><para>
/// Those lengths are guaranteed by the call sites rather than checked here. This class is
/// package-private and built in exactly one place - <see cref="WotsPlus"/>, with n taken from the owning
/// key's parameters - so the set of callers is closed: every key argument is a return value of one of
/// these functions, a <c>new byte[n]</c> field of WOTSPlus, or key material one of the key parameter
/// classes has already pinned to n; every in is freshly allocated at the size wanted; every PRF
/// address is an <see cref="XmssAddress"/> encoding or a toBytesBigEndian(x, 32), both always 32
/// bytes, and every PRFkeygen input is a buffer WOTSPlus allocates at n + 32. A new call site has to keep that true: a wrong length is not rejected here, it silently
/// hashes to something else.
/// </para><para>
/// Each of them comes in the form its callers want rather than in both: F and H write into an array
/// the caller owns, PRF does either, H_msg only allocates. That follows the tree walk - an h=10 key
/// generation takes 1029120 WOTS+ chain steps and 68607 interior nodes, and every F, H and bitmask
/// on those two paths is read once into a buffer that already exists, while the PRF results that
/// are not - a one-time key's seed, a chain's starting secret key, a signature's randomness - are
/// each somebody's return value. A form nothing calls is not kept for symmetry.
/// </para><para>
/// The buffer forms write digestSize bytes at the offset they are given, and take it, in the same
/// way as everything above, that the buffer holds that many from there; a short one fails inside
/// the digest's own doFinal or the arraycopy rather than here, which is at least loud. They are not
/// a second implementation of anything: coreDigest's body is the buffer form, and the allocating
/// one is that form into an array it has just made, so what gets hashed cannot depend on which of
/// the two a call site picked.
/// </para><para>
/// coreDigest also takes it that digestSize is at most the underlying digest's own output size, which
/// likewise nothing checks - the admissible (digest, n) pairs are fixed by <see cref="WotsPlusOid"/>, and
/// one breaking that would leave the tail of the result zero rather than throw. The same bound is
/// what keeps digestSize inside the toByte table below, whose width is the largest n that fixes;
/// one above it fails there instead, on the offset, which is at least loud.</para>
/// </remarks>
internal sealed partial class KeyedHashFunctions {
	/// <summary>
	/// The largest tree digest size <see cref="WotsPlusOid"/> admits, that being SHA-512's and SHAKE256's
	/// 64; the others are 32 and, for the two SP 800-208 parameter sets, 24.
	/// </summary>
	private const int MAX_TREE_DIGEST_SIZE = 64;

	/// <summary>
	/// toByte(i, len) for the five domain separators, as the constants they are rather than as
	/// something rebuilt per hash: each is len - 1 zero bytes followed by i, because i is 0..4. One
	/// table serves every prefix length, because toByte(i, len) is then the last len bytes of
	/// toByte(i, MAX_TREE_DIGEST_SIZE) - so coreDigest hashes that tail in place.
	/// </summary>
	/// <remarks>
	/// coreDigest had been calling XMSSUtil.toBytesBigEndian(i, n) instead, which is an n-byte
	/// array plus an eight-byte write of seven zeros and one value byte, on every F, H, H_msg and
	/// PRF - one per chain step of every leaf's len chains, plus the L-tree and the tree hash above
	/// them, so a key generation at h=10 made millions. The table is only ever read, so sharing it
	/// says nothing about threads.
	/// </remarks>
	private static readonly byte[][] TO_BYTE;

	private readonly IDigest digest;

	private readonly int digestSize;

	private readonly int prefixSize;

	/// <param name="treeDigest">the tree digest.</param>
	/// <param name="digestSize">the security parameter n, in bytes.</param>
	/// <param name="prefixSize">
	/// the length of the toByte(i, len) domain separator prefix, in bytes: see
	///                   <c>WOTSPlusParameters.getHashPrefixSize()</c>.
	/// </param>
	internal KeyedHashFunctions(DerObjectIdentifier treeDigest, int digestSize, int prefixSize) {
		this.digest = DigestUtil.GetDigest(treeDigest);
		this.digestSize = digestSize;
		this.prefixSize = prefixSize;
	}

	private byte[] CoreDigest(int fixedValue, byte[] key, byte[] index) {
		byte[] @out = new byte[digestSize];
		CoreDigest(fixedValue, key, index, @out, 0);
		return @out;
	}

	private void CoreDigest(int fixedValue, byte[] key, byte[] index, byte[] @out, int outOff) {
		/* the domain separator, toByte(fixedValue, prefixSize) */
		digest.BlockUpdate(TO_BYTE[fixedValue], MAX_TREE_DIGEST_SIZE - prefixSize, prefixSize);
		/* add key */
		digest.BlockUpdate(key, 0, key.Length);
		/* add index */
		digest.BlockUpdate(index, 0, index.Length);
		if (digest is IXof) {
			((IXof)digest).OutputFinal(@out, outOff, digestSize);
		}
		else if (digestSize < digest.GetDigestSize()) {
			byte[] full = new byte[digest.GetDigestSize()];
			digest.DoFinal(full, 0);
			JavaSystem.Arraycopy(full, 0, @out, outOff, digestSize);
		}
		else {
			digest.DoFinal(@out, outOff);
		}
	}

	internal void F(byte[] key, byte[] @in, byte[] @out) {
		CoreDigest(0, key, @in, @out, 0);
	}

	internal void H(byte[] key, byte[] @in, byte[] @out) {
		CoreDigest(1, key, @in, @out, 0);
	}

	internal byte[] HMsg(byte[] key, byte[] @in) {
		return CoreDigest(2, key, @in);
	}

	internal byte[] PRF(byte[] key, byte[] address) {
		return CoreDigest(3, key, address);
	}

	internal void PRF(byte[] key, byte[] address, byte[] @out) {
		CoreDigest(3, key, address, @out, 0);
	}

	internal void PRF(byte[] key, byte[] address, byte[] @out, int outOff) {
		CoreDigest(3, key, address, @out, outOff);
	}

	/// <summary>
	/// PRFkeygen(KEY, M) of SP 800-208 sec. 5, domain separator 4 under the same prefix as the four
	/// functions above, for the WOTS+ private key derivation of sec. 6.2.
	/// </summary>
	internal void PRFkeygen(byte[] key, byte[] @in, byte[] @out) {
		CoreDigest(4, key, @in, @out, 0);
	}

	static KeyedHashFunctions() {
		TO_BYTE = Arrays.New<byte>(5, MAX_TREE_DIGEST_SIZE);
		{
			for (int i = 0; i != TO_BYTE.Length; i++) {
				TO_BYTE[i][MAX_TREE_DIGEST_SIZE - 1] = (byte)i;
			}
		}
	}
}
